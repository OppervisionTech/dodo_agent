use anyhow::Result;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

mod health;
mod updater;

const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// What the command line asks for. The agent takes no options besides these;
/// everything else comes from the config file (AEGIS_CONFIG).
#[derive(Debug, PartialEq)]
enum CliAction {
    Run,
    ScriptRunner,
    Version,
    Help,
    Unknown(String),
}

fn parse_cli<I: IntoIterator<Item = String>>(args: I) -> CliAction {
    match args.into_iter().nth(1).as_deref() {
        None => CliAction::Run,
        Some("--version" | "-V") => CliAction::Version,
        Some("--script-runner") => CliAction::ScriptRunner,
        Some("--help" | "-h") => CliAction::Help,
        Some(other) => CliAction::Unknown(other.to_string()),
    }
}

fn usage() -> String {
    format!(
        "aegis-agent {AGENT_VERSION} ({variant})\n\n\
         Usage: aegis-agent [--version | --help | --script-runner]\n\n\
         Configuration is read from $AEGIS_CONFIG (default /etc/aegis/agent.yaml).\n\
         The API key for certificate enrollment is read from $DODO_API_KEY.\n",
        variant = agent_variant()
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    match parse_cli(std::env::args()) {
        CliAction::Run => {}
        CliAction::ScriptRunner => {
            tracing_subscriber::fmt().with_env_filter("info").init();
            #[cfg(unix)]
            if let Err(e) = agent_command::serve_script_runner().await {
                eprintln!("aegis-agent --script-runner: {e}");
                std::process::exit(1);
            }
            return Ok(());
        }
        CliAction::Version => {
            println!("aegis-agent {AGENT_VERSION} ({})", agent_variant());
            return Ok(());
        }
        CliAction::Help => {
            print!("{}", usage());
            return Ok(());
        }
        CliAction::Unknown(arg) => {
            eprintln!("aegis-agent: unknown argument '{arg}'\n\n{}", usage());
            std::process::exit(2);
        }
    }

    // Determine variant at compile time
    let variant = agent_variant();

    // Enforce mutually exclusive features at compile time
    #[cfg(all(feature = "linux", feature = "windows"))]
    compile_error!("features 'linux' and 'windows' are mutually exclusive");
    #[cfg(all(feature = "linux", feature = "lite"))]
    compile_error!("features 'linux' and 'lite' are mutually exclusive");
    #[cfg(all(feature = "windows", feature = "lite"))]
    compile_error!("features 'windows' and 'lite' are mutually exclusive");

    // Load config
    let config_path =
        std::env::var("AEGIS_CONFIG").unwrap_or_else(|_| "/etc/aegis/agent.yaml".to_string());
    let config = agent_config::loader::load_or_default(&config_path)?;

    // Initialize logging
    init_tracing(&config.logging);
    info!(
        version = AGENT_VERSION,
        variant = variant,
        config_path = config_path,
        "DoDo AegisOps Agent starting"
    );

    // Initialize platform
    let platform = agent_platform::create_platform();
    let platform_info = platform.info()?;
    info!(
        hostname = %platform_info.hostname,
        os = %platform_info.os_family,
        arch = %platform_info.architecture,
        "platform detected"
    );

    // Load or generate agent_id
    let agent_id = load_or_create_agent_id(&config.agent_id_path)?;
    info!(agent_id = %agent_id, "agent identity loaded");

    // Initialize agent state
    let agent_state = Arc::new(agent_core::AgentState::new(
        agent_id,
        AGENT_VERSION.to_string(),
        variant.to_string(),
        platform_info.hostname.clone(),
        platform_info.machine_id.clone(),
        platform_info.os_family.clone(),
    ));

    agent_collectors::helpers::set_agent_tags(config.env.clone(), config.version.clone());

    // Initialize redaction engine
    let redaction_engine = Arc::new(
        agent_core::RedactionEngine::new(&config.redaction_patterns)
            .expect("failed to compile redaction patterns"),
    );

    // Platform capabilities
    let capabilities = platform.capabilities().unwrap_or_else(|e| {
        warn!(error = %e, "failed to detect platform capabilities");
        agent_platform::PlatformCapabilities {
            ebpf_available: false,
            container_detected: false,
            cloud_detected: false,
            kernel_version_major: 0,
            kernel_version_minor: 0,
        }
    });

    if capabilities.container_detected {
        info!("running inside a container");
    }

    // Create cancellation token for graceful shutdown
    let cancel_token = CancellationToken::new();

    // Health probes: /healthz from now on, /readyz once startup completes.
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if config.health.enabled {
        tokio::spawn(health::serve(
            config.health.listen.clone(),
            ready.clone(),
            cancel_token.clone(),
        ));
    }

    // Build collector registry
    let platform_arc: Arc<dyn agent_platform::Platform> = Arc::from(platform);
    let mut registry = agent_core::CollectorRegistry::new();

    // Register collectors based on config
    register_collectors(
        &mut registry,
        &config,
        platform_arc.clone(),
        agent_state.clone(),
        redaction_engine.clone(),
    );

    let active_names: Vec<String> = registry
        .collectors()
        .iter()
        .map(|c| c.name().to_string())
        .collect();
    info!(
        collectors = ?active_names,
        count = active_names.len(),
        "collectors registered"
    );

    // Update agent state with active collectors
    {
        let mut ac = agent_state.active_collectors.write().unwrap_or_else(|e| {
            tracing::error!("active_collectors lock poisoned, recovering: {}", e);
            e.into_inner()
        });
        *ac = active_names;
    }

    // Set initial config hash
    {
        let hash = agent_config::loader::config_hash(&config);
        let mut ch = agent_state.config_hash.write().unwrap_or_else(|e| {
            tracing::error!("config_hash lock poisoned, recovering: {}", e);
            e.into_inner()
        });
        *ch = hash;
    }

    // Create channels
    let (envelope_tx, envelope_rx) = tokio::sync::mpsc::channel(10_000);
    let (batch_tx, mut batch_rx) = tokio::sync::mpsc::channel(100);

    // Batcher config
    let batcher_config = agent_core::BatcherConfig {
        flush_interval_ms: config.buffer.flush_interval_ms,
        max_batch_size: config.buffer.max_batch_size,
    };

    // Spawn scheduler (takes AgentState by value, not Arc)
    let scheduler_token = cancel_token.clone();
    let scheduler_state = (*agent_state).clone();
    let scheduler_handle = tokio::spawn(async move {
        if let Err(e) =
            agent_core::scheduler::run(registry, envelope_tx, scheduler_token, scheduler_state)
                .await
        {
            tracing::error!(error = %e, "scheduler exited with error");
        }
    });

    // Spawn batcher
    let batcher_token = cancel_token.clone();
    let batcher_handle = tokio::spawn(async move {
        if let Err(e) =
            agent_core::batcher::run(envelope_rx, batch_tx, batcher_config, batcher_token).await
        {
            tracing::error!(error = %e, "batcher exited with error");
        }
    });

    // Auto-enroll mTLS certificates if missing or expiring soon.
    // Runs before transport init so that certs are on disk when the gRPC channel opens.
    // Retried a few times in-process: the enrollment endpoint's key check depends
    // on an upstream call with a tight timeout budget, so transient failures are
    // common and usually resolve within a couple of attempts — without a retry
    // here, the agent would proceed with no certs and buffer every undeliverable
    // batch to disk indefinitely.
    let agent_jwt: agent_transport::SharedToken = Default::default();

    if config.tls.enabled {
        let api_key = std::env::var("DODO_API_KEY").unwrap_or_default();
        let certs_dir = std::path::Path::new(&config.tls.client_cert_path)
            .parent()
            .and_then(|p| p.to_str())
            .unwrap_or("/var/lib/aegis/certs")
            .to_string();
        enroll_with_retry(
            &config.enrollment_endpoint,
            &api_key,
            &agent_state.agent_id,
            &agent_state.host_id,
            &config.tls.client_cert_path,
            &certs_dir,
            &agent_jwt,
        )
        .await?;
    }

    // Enrollment attempted and pipeline about to start: report ready.
    ready.store(true, std::sync::atomic::Ordering::Relaxed);

    // Spawn batch consumer (transport layer)
    let transport_config = agent_transport::TransportConfig {
        endpoint_address: config.endpoint.address.clone(),
        timeout_ms: config.endpoint.timeout_ms,
        retry_max: config.endpoint.retry_max,
        retry_backoff_ms: config.endpoint.retry_backoff_ms,
        tls_enabled: config.tls.enabled,
        ca_cert_path: config.tls.ca_cert_path.clone(),
        client_cert_path: config.tls.client_cert_path.clone(),
        client_key_path: config.tls.client_key_path.clone(),
        verify_server: config.tls.verify_server,
        api_key: std::env::var("DODO_API_KEY").ok().filter(|k| !k.is_empty()),
        agent_jwt: agent_jwt.clone(),
    };

    // Periodically refresh the short-lived agent JWT (independent of cert
    // renewal — see agent_transport::enrollment::refresh_token for why).
    if config.tls.enabled && !config.enrollment_endpoint.is_empty() {
        let refresh_endpoint = config.enrollment_endpoint.clone();
        let refresh_api_key = std::env::var("DODO_API_KEY").unwrap_or_default();
        let refresh_certs_dir = std::path::Path::new(&config.tls.client_key_path)
            .parent()
            .ok_or_else(|| anyhow::anyhow!("client_key_path has no parent"))?
            .to_string_lossy()
            .to_string();
        let refresh_agent_id = agent_state.agent_id.clone();
        let refresh_token = agent_jwt.clone();
        let refresh_cancel = cancel_token.clone();
        tokio::spawn(async move {
            run_token_refresh(
                refresh_endpoint,
                refresh_certs_dir,
                refresh_api_key,
                refresh_agent_id,
                refresh_token,
                refresh_cancel,
            )
            .await;
        });
    }

    let buffer_config = agent_transport::buffer::BufferConfig {
        path: config.buffer.path.clone(),
        max_size_bytes: config.buffer.max_size_bytes,
        drain_rate_per_second: 1,
    };

    // Spawn command channel (bidirectional gRPC stream for receiving platform commands)
    // timeout_ms = 0 → no per-call deadline; the stream must stay open indefinitely.
    let mut cmd_transport_config = transport_config.clone();
    cmd_transport_config.timeout_ms = 0;
    let cmd_agent_id = agent_state.agent_id.clone();
    // Self-update (binary installs only; DODO_UPDATE_URL opts in).
    if let Some(update_cfg) = updater::UpdaterConfig::from_env() {
        tokio::spawn(updater::run(
            update_cfg,
            AGENT_VERSION,
            cancel_token.clone(),
        ));
    }

    let cmd_cancel = cancel_token.clone();
    let command_channel_handle = tokio::spawn(async move {
        let channel = agent_command::CommandChannel::new(cmd_agent_id, cmd_transport_config);
        channel.run(cmd_cancel).await;
    });

    let transport_token = cancel_token.clone();
    let transport_state = agent_state.clone();
    let transport_handle = tokio::spawn(async move {
        run_transport(
            &mut batch_rx,
            transport_config,
            buffer_config,
            transport_token,
            transport_state,
        )
        .await;
    });

    // Spawn config watcher
    let config_watcher_token = cancel_token.clone();
    let (config_tx, _config_rx) = tokio::sync::watch::channel(config.clone());
    let initial_hash = agent_config::loader::config_hash(&config);
    let watcher_config_path = config_path.clone();
    let watcher_poll_interval = config.config_pull_interval_seconds;
    let config_watcher_handle = tokio::spawn(async move {
        let mut watcher = agent_config::watcher::ConfigWatcher::new(
            watcher_config_path,
            watcher_poll_interval,
            initial_hash,
        );
        watcher.run(config_tx, config_watcher_token).await;
    });

    // Spawn eBPF manager (Linux only)
    #[cfg(feature = "linux")]
    let ebpf_handle = {
        let ebpf_token = cancel_token.clone();
        tokio::spawn(async move {
            let mut manager = agent_ebpf::EbpfManager::new();
            if agent_ebpf::EbpfManager::is_available() {
                let (ebpf_tx, _ebpf_rx) = tokio::sync::mpsc::channel(10_000);
                if let Err(e) = manager.start(ebpf_tx, ebpf_token).await {
                    warn!(error = %e, "eBPF failed to start, continuing without it");
                }
            } else {
                info!("eBPF not available, using polling-only mode");
                ebpf_token.cancelled().await;
            }
        })
    };

    // Wait for shutdown signal
    let shutdown_reason = agent_core::wait_for_shutdown().await;
    info!(reason = ?shutdown_reason, "shutdown signal received");

    // Begin graceful shutdown sequence
    info!("initiating graceful shutdown...");

    // 1. Stop accepting new work
    cancel_token.cancel();

    // 2. Wait for components (with timeout)
    let shutdown_timeout = std::time::Duration::from_secs(10);
    let shutdown_result = tokio::time::timeout(shutdown_timeout, async {
        // Wait for scheduler to finish current collections
        let _ = scheduler_handle.await;
        info!("scheduler stopped");

        // Wait for batcher to flush
        let _ = batcher_handle.await;
        info!("batcher flushed");

        // Wait for transport to finish sending
        let _ = transport_handle.await;
        info!("transport stopped");

        // Wait for command channel
        let _ = command_channel_handle.await;
        info!("command channel stopped");

        // Wait for config watcher
        let _ = config_watcher_handle.await;

        // Wait for eBPF
        #[cfg(feature = "linux")]
        {
            let _ = ebpf_handle.await;
            info!("eBPF programs unloaded");
        }
    })
    .await;

    match shutdown_result {
        Ok(()) => {
            info!(
                uptime_s = agent_state.uptime_seconds(),
                envelopes_sent = agent_state
                    .envelopes_sent
                    .load(std::sync::atomic::Ordering::Relaxed),
                "agent shutdown complete"
            );
        }
        Err(_) => {
            error!("shutdown timeout exceeded (10s), forcing exit");
            std::process::exit(1);
        }
    }

    Ok(())
}

fn agent_variant() -> &'static str {
    #[cfg(feature = "linux")]
    return "linux";
    #[cfg(feature = "windows")]
    return "windows";
    #[cfg(feature = "lite")]
    return "lite";
    #[cfg(not(any(feature = "linux", feature = "windows", feature = "lite")))]
    return "unknown";
}

fn init_tracing(logging_config: &agent_config::LoggingLocalConfig) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&logging_config.level));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_thread_ids(true)
        .json()
        .init();
}

fn load_or_create_agent_id(path: &str) -> Result<String> {
    // Try to read existing agent_id
    if let Ok(id) = std::fs::read_to_string(path) {
        let id = id.trim().to_string();
        if !id.is_empty() {
            return Ok(id);
        }
    }

    // Generate new UUID v4
    let id = uuid::Uuid::new_v4().to_string();

    // Ensure parent directory exists
    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }

    // Write to disk
    std::fs::write(path, &id)?;
    info!(agent_id = %id, path = path, "generated new agent_id");
    Ok(id)
}

fn register_collectors(
    registry: &mut agent_core::CollectorRegistry,
    config: &agent_config::LocalAgentConfig,
    platform: Arc<dyn agent_platform::Platform>,
    agent_state: Arc<agent_core::AgentState>,
    redaction_engine: Arc<agent_core::RedactionEngine>,
) {
    for cc in &config.collectors {
        if !cc.enabled {
            continue;
        }

        match cc.name.as_str() {
            "cpu" => {
                registry.register(Box::new(agent_collectors::CpuCollector::new(
                    platform.clone(),
                )));
            }
            "memory" => {
                registry.register(Box::new(agent_collectors::MemoryCollector::new(
                    platform.clone(),
                )));
            }
            "disk" => {
                registry.register(Box::new(agent_collectors::DiskCollector::new(
                    platform.clone(),
                )));
            }
            "network" => {
                registry.register(Box::new(agent_collectors::NetworkCollector::new(
                    platform.clone(),
                )));
            }
            "process" => {
                registry.register(Box::new(agent_collectors::ProcessCollector::new(
                    platform.clone(),
                    redaction_engine.clone(),
                    Some(10),
                )));
            }
            "security" => {
                let monitored_files = cc
                    .parameters
                    .get("monitored_files")
                    .map(|s| s.split(',').map(|s| s.trim().to_string()).collect());
                // Port alert noise: seen ports persist next to agent_id, a
                // learning baseline (default 24h) and allowlisted ports or
                // (process, port) pairs stay quiet.
                let list = |k: &str, d: &str| -> Vec<String> {
                    cc.parameters
                        .get(k)
                        .map(String::as_str)
                        .unwrap_or(d)
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                };
                let state_path = cc
                    .parameters
                    .get("seen_ports_path")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|| {
                        std::path::Path::new(&config.agent_id_path)
                            .with_file_name("seen_ports.json")
                    });
                let learning_hours: u64 = cc
                    .parameters
                    .get("port_learning_hours")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(24);
                let policy = agent_collectors::PortPolicy {
                    state_path: Some(state_path),
                    learning: std::time::Duration::from_secs(learning_hours * 3600),
                    allow_ports: list("port_allowlist", "22,80,443")
                        .iter()
                        .filter_map(|s| s.parse().ok())
                        .collect(),
                    // "name:port" pairs; empty by default (a name alone is spoofable).
                    allow_process_ports: list("process_port_allowlist", "")
                        .iter()
                        .filter_map(|s| {
                            let (name, port) = s.rsplit_once(':')?;
                            Some((name.to_string(), port.parse().ok()?))
                        })
                        .collect(),
                };
                registry.register(Box::new(
                    agent_collectors::SecurityCollector::new(platform.clone(), monitored_files)
                        .with_port_policy(policy),
                ));
            }
            "certs" => {
                let scan_paths = cc
                    .parameters
                    .get("scan_paths")
                    .map(|s| s.split(',').map(|s| s.trim().to_string()).collect());
                registry.register(Box::new(agent_collectors::CertsCollector::new(
                    platform.clone(),
                    scan_paths,
                )));
            }
            "logs" => {
                let log_paths: Vec<String> = cc
                    .parameters
                    .get("paths")
                    .map(|s| s.split(',').map(|s| s.trim().to_string()).collect())
                    .unwrap_or_default();
                let max_lines = cc
                    .parameters
                    .get("max_lines_per_sec")
                    .and_then(|s| s.parse().ok());
                registry.register(Box::new(agent_collectors::LogsCollector::new(
                    platform.clone(),
                    log_paths,
                    max_lines,
                )));
            }
            "otel" => {
                let rate_limit = cc.parameters.get("rate_limit").and_then(|s| s.parse().ok());
                registry.register(Box::new(agent_collectors::OtelCollector::new(rate_limit)));
            }
            "kubernetes" => {
                registry.register(Box::new(agent_collectors::KubernetesCollector::new(
                    platform.clone(),
                )));
            }
            "inventory" => {
                registry.register(Box::new(agent_collectors::InventoryCollector::new(
                    platform.clone(),
                )));
            }
            "self_metrics" => {
                registry.register(Box::new(agent_collectors::SelfMetricsCollector::new(
                    platform.clone(),
                    agent_state.clone(),
                    None,
                )));
            }
            "heartbeat" => {
                registry.register(Box::new(agent_collectors::HeartbeatCollector::new(
                    agent_state.clone(),
                )));
            }
            #[cfg(feature = "docker")]
            "docker" => {
                registry.register(Box::new(agent_collectors::DockerCollector::new(
                    agent_state.host_id.clone(),
                )));
            }
            #[cfg(feature = "postgres")]
            "postgres" => {
                registry.register(Box::new(agent_collectors::PostgresCollector::new(
                    agent_state.host_id.clone(),
                )));
            }
            #[cfg(feature = "mongodb")]
            "mongodb" => {
                registry.register(Box::new(agent_collectors::MongodbCollector::new(
                    agent_state.host_id.clone(),
                )));
            }
            #[cfg(feature = "nginx")]
            "nginx" => {
                registry.register(Box::new(agent_collectors::NginxCollector::new(
                    agent_state.host_id.clone(),
                    agent_state.hostname.clone(),
                )));
            }
            #[cfg(feature = "mysql-collector")]
            "mysql" => {
                registry.register(Box::new(agent_collectors::MysqlCollector::new(
                    agent_state.host_id.clone(),
                    agent_state.hostname.clone(),
                )));
            }
            #[cfg(feature = "kafka-collector")]
            "kafka" => {
                registry.register(Box::new(agent_collectors::KafkaCollector::new(
                    agent_state.host_id.clone(),
                )));
            }
            #[cfg(feature = "redis-collector")]
            "redis" => {
                registry.register(Box::new(agent_collectors::RedisCollector::new(
                    agent_state.host_id.clone(),
                )));
            }
            unknown => {
                warn!(collector = unknown, "unknown collector name, skipping");
            }
        }
    }
}

/// Retries mTLS enrollment a few times with exponential backoff before
/// giving up. The enrollment endpoint's key check depends on an upstream
/// portal call with a tight timeout budget, so a single failed attempt is
/// not a reliable signal that the key is actually invalid — worse, the
/// ingestor caches ANY verify failure (including its own timeouts) as a
/// negative result in Redis for `INGESTOR_AUTH_NEGATIVE_CACHE_TTL`
/// (30s default — see dodo_ingestor/internal/auth/apikey.go). That poisons
/// the key for real for 30s regardless of retries, so the total retry
/// window here is deliberately kept comfortably above 30s to guarantee at
/// least one attempt lands after the negative cache entry expires.
async fn enroll_with_retry(
    enrollment_endpoint: &str,
    api_key: &str,
    agent_id: &str,
    host_id: &str,
    client_cert_path: &str,
    certs_dir: &str,
    token: &agent_transport::SharedToken,
) -> Result<()> {
    const MAX_ATTEMPTS: u32 = 6;
    const BASE_BACKOFF_MS: u64 = 2000;
    const MAX_BACKOFF_MS: u64 = 15000;

    for attempt in 1..=MAX_ATTEMPTS {
        match agent_transport::enrollment::enroll_if_needed(
            enrollment_endpoint,
            api_key,
            agent_id,
            host_id,
            client_cert_path,
            certs_dir,
            token,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(e) if attempt < MAX_ATTEMPTS => {
                let backoff_ms = (BASE_BACKOFF_MS * 2u64.pow(attempt - 1)).min(MAX_BACKOFF_MS);
                warn!(
                    error = %e,
                    attempt,
                    max = MAX_ATTEMPTS,
                    backoff_ms,
                    "certificate enrollment failed — retrying"
                );
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
            }
            Err(e) => {
                warn!(
                    error = %e,
                    attempt,
                    "certificate enrollment failed — refusing startup"
                );
                return Err(e);
            }
        }
    }
    anyhow::bail!("enrollment exhausted")
}

/// Keeps `token` populated with a live agent JWT for as long as the agent
/// runs. Runs independently of certificate enrollment/renewal: the mTLS
/// cert is valid for ~90 days, but the JWT Kong's jwt plugin requires on the
/// ingestor route is capped at 1h server-side, so it needs its own much
/// tighter refresh cycle (see agent_transport::enrollment::refresh_token).
///
/// Refreshes immediately on startup — enrollment only calls the portal (and
/// so only sets an initial token) when the cert actually needed renewal,
/// which on a warm restart it usually won't, leaving `token` empty until
/// this loop's first iteration.
async fn run_token_refresh(
    enrollment_endpoint: String,
    certs_dir: String,
    api_key: String,
    agent_id: String,
    token: agent_transport::SharedToken,
    cancel: tokio_util::sync::CancellationToken,
) {
    if api_key.is_empty() {
        warn!("agent JWT refresh disabled — DODO_API_KEY not set");
        return;
    }

    const RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_secs(30);

    loop {
        let sleep_for = match agent_transport::enrollment::refresh_token(
            &enrollment_endpoint,
            &api_key,
            &agent_id,
            &certs_dir,
            &token,
        )
        .await
        {
            Ok(interval) => interval,
            Err(e) => {
                warn!(error = %e, "agent JWT refresh failed — retrying shortly");
                RETRY_BACKOFF
            }
        };

        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(sleep_for) => {}
        }
    }
}

/// Write a failed batch to the disk buffer off the async workers.
async fn buffer_write(
    buffer: &Arc<agent_transport::buffer::DiskBuffer>,
    batch: Vec<agent_core::Envelope>,
    agent_state: &agent_core::AgentState,
) -> agent_transport::TransportResult<usize> {
    let writer = Arc::clone(buffer);
    let written = tokio::task::spawn_blocking(move || writer.write(&batch))
        .await
        .unwrap_or_else(|e| {
            Err(agent_transport::TransportError::Buffer(format!(
                "buffer task failed: {e}"
            )))
        })?;
    agent_state
        .buffer_used_bytes
        .store(buffer.used_bytes(), std::sync::atomic::Ordering::Relaxed);
    Ok(written)
}

async fn run_transport(
    batch_rx: &mut tokio::sync::mpsc::Receiver<Vec<agent_core::Envelope>>,
    transport_config: agent_transport::TransportConfig,
    buffer_config: agent_transport::buffer::BufferConfig,
    cancel_token: CancellationToken,
    agent_state: Arc<agent_core::AgentState>,
) {
    let grpc_client = agent_transport::grpc_client::GrpcClient::new(transport_config);

    // Initialize disk buffer (for offline resilience)
    // File I/O (fsync) runs on the blocking pool: on the async worker it froze
    // the transport loop, then the batcher and collectors behind it.
    let disk_buffer = match agent_transport::buffer::DiskBuffer::new(&buffer_config) {
        Ok(buf) => Some(Arc::new(buf)),
        Err(e) => {
            warn!(error = %e, "failed to initialize disk buffer");
            None
        }
    };

    // Tick immediately at startup, then continue retrying without requiring a
    // process restart. Peek never removes durable records before an ACK.
    let mut disk_retry = tokio::time::interval(std::time::Duration::from_secs(5));
    disk_retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = cancel_token.cancelled() => {
                info!("transport shutting down, draining remaining batches");
                // Cancellation is shared with the batcher. An empty queue does
                // not mean its final flush has happened: wait until the batcher
                // drops its sender, including batches produced after we began
                // shutdown. main() bounds the entire shutdown to ten seconds.
                let mut drained = 0u64;
                let mut failed = 0u64;
                while let Some(batch) = batch_rx.recv().await {
                    let batch_size = batch.len();
                    match grpc_client.submit_batch(batch.clone(), &agent_state).await {
                        Ok(result) => {
                            drained += result.accepted as u64;
                            record_delivery(&agent_state, &result);
                        }
                        Err(e) => {
                            warn!(error = %e, batch_size = batch_size, "shutdown batch send failed, buffering to disk");
                            failed += batch_size as u64;
                            agent_state.envelopes_failed.fetch_add(batch_size as u64, std::sync::atomic::Ordering::Relaxed);
                            // Buffer to disk if available
                            if let Some(ref buf) = disk_buffer {
                                if let Err(be) = buffer_write(buf, batch, &agent_state).await {
                                    error!(error = %be, "failed to write to disk buffer during shutdown");
                                }
                            }
                        }
                    }
                }
                info!(drained = drained, failed = failed, "transport shutdown drain complete");
                grpc_client.disconnect().await;
                return;
            }
            _ = disk_retry.tick() => {
                if let Some(ref buffer) = disk_buffer {
                    let reader = Arc::clone(buffer);
                    let peeked = tokio::task::spawn_blocking(move || reader.peek(500))
                        .await
                        .unwrap_or_else(|e| Err(agent_transport::TransportError::Buffer(format!("buffer task failed: {e}"))));
                    match peeked {
                        Ok(pending) if !pending.envelopes.is_empty() => {
                            match grpc_client.submit_batch(pending.envelopes.clone(), &agent_state).await {
                                Ok(result) => {
                                    record_delivery(&agent_state, &result);
                                    let acker = Arc::clone(buffer);
                                    let acked = tokio::task::spawn_blocking(move || acker.acknowledge(&pending))
                                        .await
                                        .unwrap_or_else(|e| Err(agent_transport::TransportError::Buffer(format!("buffer task failed: {e}"))));
                                    if let Err(error) = acked { warn!(error=%error,"disk acknowledgement failed; records remain replayable"); }
                                    agent_state.buffer_used_bytes.store(buffer.used_bytes(),std::sync::atomic::Ordering::Relaxed);
                                }
                                Err(error) => warn!(error=%error,"disk replay failed; retaining unacknowledged records"),
                            }
                        }
                        Err(error) => warn!(error=%error,"disk replay read failed; retaining records"),
                        _ => {}
                    }
                }
            }
            Some(batch) = batch_rx.recv() => {
                let batch_size = batch.len();
                match grpc_client.submit_batch(batch.clone(), &agent_state).await {
                    Ok(result) => {
                        record_delivery(&agent_state, &result);
                    }
                    Err(e) => {
                        warn!(error = %e, batch_size = batch_size, "batch send failed, buffering to disk");
                        agent_state.envelopes_failed.fetch_add(
                            batch_size as u64,
                            std::sync::atomic::Ordering::Relaxed,
                        );
                        // Buffer to disk
                        if let Some(ref buf) = disk_buffer {
                            if let Err(be) = buffer_write(buf, batch, &agent_state).await {
                                error!(error = %be, "failed to write to disk buffer");
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn no_args_runs_the_agent() {
        assert_eq!(parse_cli(args(&["aegis-agent"])), CliAction::Run);
    }

    #[test]
    fn version_and_help_flags() {
        assert_eq!(
            parse_cli(args(&["aegis-agent", "--version"])),
            CliAction::Version
        );
        assert_eq!(parse_cli(args(&["aegis-agent", "-V"])), CliAction::Version);
        assert_eq!(parse_cli(args(&["aegis-agent", "--help"])), CliAction::Help);
        assert_eq!(parse_cli(args(&["aegis-agent", "-h"])), CliAction::Help);
    }

    #[test]
    fn unknown_argument_is_rejected() {
        assert_eq!(
            parse_cli(args(&["aegis-agent", "--mode"])),
            CliAction::Unknown("--mode".to_string())
        );
    }
}
fn record_delivery(state: &agent_core::AgentState, result: &agent_transport::SubmitResult) {
    state
        .envelopes_sent
        .fetch_add(result.accepted as u64, std::sync::atomic::Ordering::Relaxed);
    state
        .envelopes_failed
        .fetch_add(result.rejected as u64, std::sync::atomic::Ordering::Relaxed);
    if result.rejected > 0 {
        warn!(
            accepted = result.accepted,
            rejected = result.rejected,
            "upstream rejected acknowledged envelopes; not retrying accepted subset"
        );
    }
}

#[cfg(test)]
#[path = "../tests/support/network.rs"]
mod test_network;

#[cfg(test)]
mod tests {
    use super::*;
    use agent_core::{Envelope, SignalType};
    use agent_transport::{
        buffer::{BufferConfig, DiskBuffer},
        proto::{SubmitBatchRequest, SubmitBatchResponse},
        TransportConfig,
    };
    use prost::Message;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn state() -> Arc<agent_core::AgentState> {
        Arc::new(agent_core::AgentState::new(
            "agent".into(),
            "version".into(),
            "linux".into(),
            "host".into(),
            "machine".into(),
            "linux".into(),
        ))
    }
    fn envelope() -> Envelope {
        Envelope {
            signal_type: SignalType::Metric,
            payload: vec![42],
            timestamp_unix_ns: 1,
            buffered: false,
            retry_count: 0,
        }
    }
    fn buffer(directory: &test_network::Directory) -> BufferConfig {
        BufferConfig {
            path: directory.0.join("buffer").to_str().unwrap().into(),
            max_size_bytes: 4096,
            drain_rate_per_second: 1,
        }
    }
    fn transport(address: &str) -> TransportConfig {
        TransportConfig {
            endpoint_address: address.into(),
            tls_enabled: false,
            retry_max: 0,
            timeout_ms: 2000,
            ..Default::default()
        }
    }
    async fn wait_for(mut condition: impl FnMut() -> bool) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !condition() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn identity_persists_and_acknowledged_rejections_are_counted_separately() {
        let directory = test_network::Directory::new();
        let path = directory.0.join("nested/agent-id");
        let first = load_or_create_agent_id(path.to_str().unwrap()).unwrap();
        assert!(uuid::Uuid::parse_str(&first).is_ok());
        assert_eq!(
            load_or_create_agent_id(path.to_str().unwrap()).unwrap(),
            first
        );
        std::fs::write(&path, " \n").unwrap();
        assert_ne!(
            load_or_create_agent_id(path.to_str().unwrap()).unwrap(),
            first
        );
        assert!(load_or_create_agent_id(directory.0.to_str().unwrap()).is_err());
        assert!(matches!(
            agent_variant(),
            "linux" | "windows" | "lite" | "unknown"
        ));
        let state = state();
        record_delivery(
            &state,
            &agent_transport::SubmitResult {
                accepted: 2,
                rejected: 1,
                errors: vec![],
            },
        );
        assert_eq!(state.envelopes_sent.load(Ordering::Relaxed), 2);
        assert_eq!(state.envelopes_failed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn configured_collectors_honor_enabled_flags_and_paths_without_collecting_host_data() {
        let names = [
            "cpu",
            "memory",
            "disk",
            "network",
            "process",
            "security",
            "certs",
            "logs",
            "kubernetes",
            "inventory",
            "self_metrics",
            "heartbeat",
        ];
        let collectors = names
            .iter()
            .map(|name| agent_config::CollectorLocalConfig {
                name: (*name).into(),
                enabled: true,
                interval_seconds: 1,
                parameters: [
                    ("monitored_files", "/fixture/one,/fixture/two"),
                    ("scan_paths", "/fixture/certs"),
                    ("paths", "/fixture/log"),
                    ("max_lines_per_sec", "5"),
                ]
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
            })
            .collect();
        let mut config = agent_config::LocalAgentConfig {
            collectors,
            ..Default::default()
        };
        config.collectors.push(agent_config::CollectorLocalConfig {
            name: "ignored".into(),
            enabled: true,
            interval_seconds: 1,
            parameters: Default::default(),
        });
        config.collectors.push(agent_config::CollectorLocalConfig {
            name: "cpu".into(),
            enabled: false,
            interval_seconds: 1,
            parameters: Default::default(),
        });
        let mut registry = agent_core::CollectorRegistry::new();
        register_collectors(
            &mut registry,
            &config,
            Arc::new(agent_platform::common::MockPlatform::new()),
            state(),
            Arc::new(agent_core::RedactionEngine::new(&[]).unwrap()),
        );
        assert_eq!(
            registry
                .collectors()
                .iter()
                .map(|c| c.name())
                .collect::<Vec<_>>(),
            names
        );
    }

    #[tokio::test]
    async fn offline_batch_survives_shutdown_and_replays_after_restart() {
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        let unavailable = test_network::grpc(|_| (14, vec![])).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(10);
        let cancel = CancellationToken::new();
        let agent_state = state();
        let task_state = agent_state.clone();
        let task_cancel = cancel.clone();
        let task_config = config.clone();
        let endpoint = unavailable.address.clone();
        let task = tokio::spawn(async move {
            run_transport(
                &mut rx,
                transport(&endpoint),
                task_config,
                task_cancel,
                task_state,
            )
            .await
        });
        tx.send(vec![envelope()]).await.unwrap();
        wait_for(|| agent_state.buffer_used_bytes.load(Ordering::Relaxed) > 0).await;
        drop(tx);
        cancel.cancel();
        task.await.unwrap();
        assert_eq!(agent_state.envelopes_failed.load(Ordering::Relaxed), 1);
        let disk = DiskBuffer::new(&config).unwrap();
        assert_eq!(disk.peek(10).unwrap().envelopes.len(), 1);

        let delivered = Arc::new(AtomicUsize::new(0));
        let observed = delivered.clone();
        let server = test_network::grpc(move |request| {
            let batch = SubmitBatchRequest::decode(&request.body()[5..]).unwrap();
            assert!(batch.envelopes[0].buffered);
            observed.fetch_add(batch.envelopes.len(), Ordering::SeqCst);
            (
                0,
                SubmitBatchResponse {
                    accepted: batch.envelopes.len() as u32,
                    rejected: 0,
                    errors: vec![],
                }
                .encode_to_vec(),
            )
        })
        .await;
        let (_tx, mut rx) = tokio::sync::mpsc::channel(10);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task_state = agent_state.clone();
        let endpoint = server.address.clone();
        let task = tokio::spawn(async move {
            run_transport(
                &mut rx,
                transport(&endpoint),
                config,
                task_cancel,
                task_state,
            )
            .await
        });
        wait_for(|| {
            agent_state.envelopes_sent.load(Ordering::Relaxed) == 1
                && agent_state.buffer_used_bytes.load(Ordering::Relaxed) == 0
        })
        .await;
        drop(_tx);
        cancel.cancel();
        task.await.unwrap();
        assert_eq!(delivered.load(Ordering::SeqCst), 1);
        assert!(disk.peek(10).unwrap().envelopes.is_empty());
    }

    #[tokio::test]
    async fn shutdown_waits_for_the_batchers_late_flush_and_preserves_failed_delivery() {
        for fails in [false, true] {
            let directory = test_network::Directory::new();
            let config = buffer(&directory);
            let calls = Arc::new(AtomicUsize::new(0));
            let observed = calls.clone();
            let server = test_network::grpc(move |request| {
                let batch = SubmitBatchRequest::decode(&request.body()[5..]).unwrap();
                assert_eq!(batch.envelopes.len(), 1);
                assert_eq!(batch.envelopes[0].payload, vec![42]);
                observed.fetch_add(1, Ordering::SeqCst);
                if fails {
                    return (14, vec![]);
                }
                (
                    0,
                    SubmitBatchResponse {
                        accepted: 1,
                        rejected: 0,
                        errors: vec![],
                    }
                    .encode_to_vec(),
                )
            })
            .await;

            let (envelope_tx, envelope_rx) = tokio::sync::mpsc::channel(10);
            let (batch_tx, mut batch_rx) = tokio::sync::mpsc::channel(10);
            let batcher_cancel = CancellationToken::new();
            let batcher_token = batcher_cancel.clone();
            let batcher_task = tokio::spawn(agent_core::batcher::run(
                envelope_rx,
                batch_tx,
                agent_core::BatcherConfig {
                    flush_interval_ms: 60_000,
                    max_batch_size: 10,
                },
                batcher_token,
            ));
            envelope_tx.send(envelope()).await.unwrap();
            wait_for(|| envelope_tx.capacity() == 10).await;

            // Deliver cancellation to transport first, reproducing the valid
            // scheduling order where the batcher has not yet run its final
            // flush. Its batch queue is still empty at this point.
            let cancel = CancellationToken::new();
            cancel.cancel();
            let agent_state = state();
            let task_state = agent_state.clone();
            let task_config = config.clone();
            let endpoint = server.address.clone();
            let mut transport_task = tokio::spawn(async move {
                run_transport(
                    &mut batch_rx,
                    transport(&endpoint),
                    task_config,
                    cancel,
                    task_state,
                )
                .await
            });
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(20), &mut transport_task)
                    .await
                    .is_err(),
                "transport must wait for the batcher's final flush"
            );

            batcher_cancel.cancel();
            drop(envelope_tx);
            tokio::time::timeout(std::time::Duration::from_secs(3), async {
                batcher_task.await.unwrap().unwrap();
                transport_task.await.unwrap();
            })
            .await
            .expect("shutdown must finish once the batcher closes its sender");

            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                agent_state.envelopes_sent.load(Ordering::Relaxed),
                if fails { 0 } else { 1 }
            );
            assert_eq!(
                agent_state.envelopes_failed.load(Ordering::Relaxed),
                if fails { 1 } else { 0 }
            );
            let disk = DiskBuffer::new(&config).unwrap();
            assert_eq!(
                disk.peek(10).unwrap().envelopes.len(),
                if fails { 1 } else { 0 }
            );
        }
    }

    #[tokio::test]
    async fn shutdown_drains_batches_and_reports_failures_even_without_a_usable_buffer() {
        for fails in [false, true] {
            let directory = test_network::Directory::new();
            let mut config = buffer(&directory);
            if fails {
                std::fs::write(directory.0.join("blocked"), "file").unwrap();
                config.path = directory.0.join("blocked/buffer").to_str().unwrap().into();
            }
            let server = test_network::grpc(move |request| {
                if fails {
                    return (14, vec![]);
                }
                let batch = SubmitBatchRequest::decode(&request.body()[5..]).unwrap();
                (
                    0,
                    SubmitBatchResponse {
                        accepted: batch.envelopes.len() as u32,
                        rejected: 0,
                        errors: vec![],
                    }
                    .encode_to_vec(),
                )
            })
            .await;
            let (tx, mut rx) = tokio::sync::mpsc::channel(10);
            tx.send(vec![envelope()]).await.unwrap();
            tx.send(vec![envelope()]).await.unwrap();
            drop(tx);
            let cancel = CancellationToken::new();
            cancel.cancel();
            let agent_state = state();
            run_transport(
                &mut rx,
                transport(&server.address),
                config,
                cancel,
                agent_state.clone(),
            )
            .await;
            assert_eq!(
                agent_state.envelopes_sent.load(Ordering::Relaxed),
                if fails { 0 } else { 2 }
            );
            assert_eq!(
                agent_state.envelopes_failed.load(Ordering::Relaxed),
                if fails { 2 } else { 0 }
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn enrollment_retry_is_bounded_and_refresh_can_be_cancelled_on_error() {
        let directory = test_network::Directory::new();
        let token = agent_transport::SharedToken::default();
        enroll_with_retry(
            "",
            "",
            "agent",
            "host",
            "missing",
            directory.0.to_str().unwrap(),
            &token,
        )
        .await
        .unwrap();
        std::fs::write(directory.0.join("agent-key.pem"), "invalid key").unwrap();
        assert!(enroll_with_retry(
            "http://127.0.0.1:1/v1/enroll",
            "synthetic-key",
            "agent",
            "host",
            "missing",
            directory.0.to_str().unwrap(),
            &token
        )
        .await
        .is_err());
        let cancel = CancellationToken::new();
        cancel.cancel();
        run_token_refresh(
            "http://127.0.0.1:1/v1/enroll".into(),
            directory.0.to_str().unwrap().into(),
            "synthetic-key".into(),
            "agent".into(),
            token.clone(),
            cancel.clone(),
        )
        .await;
        run_token_refresh(
            String::new(),
            String::new(),
            String::new(),
            "agent".into(),
            token,
            cancel,
        )
        .await;
    }

    #[tokio::test]
    async fn periodic_refresh_populates_token_immediately_and_stops_on_shutdown() {
        let directory = test_network::Directory::new();
        let certificate = rcgen::Certificate::from_params(rcgen::CertificateParams::default())
            .unwrap()
            .serialize_pem()
            .unwrap();
        let server = test_network::http(move |request| {
            let response = if request.uri().path() == "/v1/enroll" {
                serde_json::json!({"ca_cert_pem":certificate,"agent_cert_pem":certificate,
                    "expires_at":"future","agent_jwt":"enrolled-token"})
            } else {
                serde_json::json!({"agent_jwt":"refreshed-token","agent_jwt_expires_at":"future"})
            };
            (200, serde_json::to_vec(&response).unwrap())
        })
        .await;
        let endpoint = format!("http://{}/v1/enroll", server.address);
        let token = agent_transport::SharedToken::default();
        enroll_with_retry(
            &endpoint,
            "synthetic-key",
            "agent",
            "host",
            directory.0.join("agent.pem").to_str().unwrap(),
            directory.0.to_str().unwrap(),
            &token,
        )
        .await
        .unwrap();
        assert_eq!(token.read().unwrap().as_deref(), Some("enrolled-token"));
        *token.write().unwrap() = None;
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_token_refresh(
            endpoint,
            directory.0.to_str().unwrap().into(),
            "synthetic-key".into(),
            "agent".into(),
            token.clone(),
            cancel.clone(),
        ));
        wait_for(|| token.read().unwrap().as_deref() == Some("refreshed-token")).await;
        cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }
}
