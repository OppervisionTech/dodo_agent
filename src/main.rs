use anyhow::Result;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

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

/// Closes the agent's state directories to every user but their owner (0700),
/// so a root container that is compromised cannot leave a setuid binary that a
/// local user of the node can reach (mFDVq41C). Only the state tree is touched
/// (see `agent_platform::common::state_dirs_to_harden`); a failure only warns,
/// since the agent works with the directories as they are.
#[cfg(unix)]
fn harden_state_dirs(config: &agent_config::LocalAgentConfig) {
    use agent_platform::common::{harden_state_dir, state_dirs_to_harden, StateDirOutcome};
    use std::path::Path;

    let parent = |path: &str| Path::new(path).parent().map(Path::to_path_buf);
    let candidates: Vec<std::path::PathBuf> = [
        parent(&config.agent_id_path),
        parent(&config.tls.client_cert_path),
        Some(std::path::PathBuf::from(&config.buffer.path)),
        parent(&config.buffer.path),
        parent(agent_platform::common::FALLBACK_HOST_ID_PATH),
    ]
    .into_iter()
    .flatten()
    .collect();
    let candidates: Vec<&Path> = candidates.iter().map(std::path::PathBuf::as_path).collect();
    for dir in state_dirs_to_harden(&candidates) {
        match harden_state_dir(&dir) {
            Ok(StateDirOutcome::Hardened(old_mode)) => {
                info!(path = %dir.display(), old_mode = format!("{old_mode:o}"), "state directory closed to 0700");
            }
            Ok(StateDirOutcome::NotOwned) => {
                warn!(path = %dir.display(), "state directory belongs to another user: left as it is");
            }
            Ok(StateDirOutcome::AlreadyPrivate | StateDirOutcome::Missing) => {}
            Err(error) => {
                warn!(path = %dir.display(), error = %error, "could not close the state directory to 0700");
            }
        }
    }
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
    let log_level = init_tracing(&config.logging);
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

    #[cfg(unix)]
    harden_state_dirs(&config);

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
    let readiness = Arc::new(std::sync::atomic::AtomicU8::new(
        health::Readiness::Starting as u8,
    ));
    // One listener for the whole run: polled during a refused boot, then below.
    let shutdown = agent_core::wait_for_shutdown();
    tokio::pin!(shutdown);
    if config.health.enabled {
        tokio::spawn(health::serve(
            config.health.listen.clone(),
            readiness.clone(),
            cancel_token.clone(),
        ));
    }

    let platform_arc: Arc<dyn agent_platform::Platform> = Arc::from(platform);
    let collector_context = CollectorContext {
        platform: platform_arc,
        agent_state: agent_state.clone(),
        agent_id_path: config.agent_id_path.clone(),
    };

    // Create channels
    let (envelope_tx, envelope_rx) = tokio::sync::mpsc::channel(10_000);
    let (batch_tx, mut batch_rx) = tokio::sync::mpsc::channel(100);

    // Batcher config
    let batcher_config = agent_core::BatcherConfig {
        flush_interval_ms: config.buffer.flush_interval_ms,
        max_batch_size: config.buffer.max_batch_size,
    };

    // Config watcher: the boot config is the first effective config (HU280).
    let mut watcher = agent_config::watcher::ConfigWatcher::new(
        config_path.clone(),
        config.config_pull_interval_seconds,
        config.clone(),
    )?;
    let (config_tx, mut config_rx) = tokio::sync::watch::channel(watcher.effective().clone());

    // Collectors: started from the boot config, then kept in line with every
    // config the watcher publishes, without a restart (HU280).
    let mut runtime = CollectorRuntime::start(
        watcher.effective(),
        collector_context,
        envelope_tx,
        cancel_token.clone(),
        log_level,
    )
    .await?;
    let active_names = agent_state
        .active_collectors
        .read()
        .map(|active| active.clone())
        .unwrap_or_default();
    info!(
        collectors = ?active_names,
        count = active_names.len(),
        "collectors registered"
    );
    let scheduler_token = cancel_token.clone();
    let scheduler_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = scheduler_token.cancelled() => break,
                changed = config_rx.changed() => {
                    if changed.is_err() {
                        scheduler_token.cancelled().await;
                        break;
                    }
                    let update = config_rx.borrow_and_update().clone();
                    match runtime.apply(&update).await {
                        Ok(report) => info!(
                            hash = %update.hash,
                            started = ?report.started,
                            stopped = ?report.stopped,
                            kept = ?report.kept,
                            retimed = ?report.retimed,
                            "config reload applied"
                        ),
                        Err(e) => warn!(
                            error = %e,
                            "config reload not applied; keeping the running collectors"
                        ),
                    }
                }
            }
        }
        runtime.shutdown().await;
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
        if let Err(e) = enroll_with_retry(
            &config.enrollment_endpoint,
            &api_key,
            &agent_state.agent_id,
            &agent_state.host_id,
            &config.tls.client_cert_path,
            &certs_dir,
            &agent_jwt,
        )
        .await
        {
            if !agent_transport::enrollment::is_refusal(&e) {
                return Err(e);
            }
            // Exiting would only have the supervisor ask again every few
            // seconds (HU307).
            readiness.store(
                health::Readiness::Refused as u8,
                std::sync::atomic::Ordering::Relaxed,
            );
            error!(
                error = %e,
                "enrollment refused: staying up without sending, asking again from every 30 s to every 15 min"
            );
            tokio::select! {
                _ = enroll_after_refusal(
                    &config.enrollment_endpoint,
                    &api_key,
                    &agent_state.agent_id,
                    &agent_state.host_id,
                    &config.tls.client_cert_path,
                    &certs_dir,
                    &agent_jwt,
                    agent_transport::retry::REFUSAL_CURVE,
                ) => {}
                reason = &mut shutdown => {
                    info!(reason = ?reason, "shutdown signal received while refused");
                    cancel_token.cancel();
                    return Ok(());
                }
            }
        }
    }

    // Enrollment attempted and pipeline about to start: report ready.
    readiness.store(
        health::Readiness::Ready as u8,
        std::sync::atomic::Ordering::Relaxed,
    );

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
        credentials: Default::default(),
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
        let refresh_credentials = transport_config.credentials.clone();
        let refresh_cancel = cancel_token.clone();
        tokio::spawn(async move {
            run_token_refresh(
                refresh_endpoint,
                refresh_certs_dir,
                refresh_api_key,
                refresh_agent_id,
                refresh_token,
                refresh_credentials,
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
    let config_watcher_handle = tokio::spawn(async move {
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
    let shutdown_reason = shutdown.await;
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

/// Changes the log level at runtime (HU280 D7).
type LogLevelHandle =
    tracing_subscriber::reload::Handle<tracing_subscriber::EnvFilter, tracing_subscriber::Registry>;

/// JSON logs at `logging.level`. With `RUST_LOG` set, it decides the level and
/// no reload handle is returned: a config change cannot override it.
fn init_tracing(logging_config: &agent_config::LoggingLocalConfig) -> Option<LogLevelHandle> {
    use tracing_subscriber::prelude::*;
    match tracing_subscriber::EnvFilter::try_from_default_env() {
        Ok(filter) => {
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_target(true)
                        .with_thread_ids(true)
                        .json(),
                )
                .init();
            None
        }
        Err(_) => {
            let (filter, handle) = tracing_subscriber::reload::Layer::new(
                tracing_subscriber::EnvFilter::new(&logging_config.level),
            );
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_target(true)
                        .with_thread_ids(true)
                        .json(),
                )
                .init();
            Some(handle)
        }
    }
}

fn set_log_level(handle: &LogLevelHandle, level: &str) -> Result<(), String> {
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .map_err(|e| format!("invalid logging.level: {e}"))?;
    handle.reload(filter).map_err(|e| e.to_string())
}

fn load_or_create_agent_id(path: &str) -> Result<String> {
    Ok(agent_platform::common::read_or_create_agent_id(path)?)
}

/// Build the collector for one config entry; `None` for an unknown name.
fn build_collector(
    cc: &agent_config::CollectorLocalConfig,
    ctx: &CollectorContext,
    redaction_engine: &Arc<agent_core::RedactionEngine>,
) -> Option<Box<dyn agent_core::Collector>> {
    let platform = &ctx.platform;
    let agent_state = &ctx.agent_state;
    match cc.name.as_str() {
        "cpu" => {
            return Some(Box::new(agent_collectors::CpuCollector::new(
                platform.clone(),
            )));
        }
        "memory" => {
            return Some(Box::new(agent_collectors::MemoryCollector::new(
                platform.clone(),
            )));
        }
        "disk" => {
            return Some(Box::new(agent_collectors::DiskCollector::new(
                platform.clone(),
            )));
        }
        "network" => {
            return Some(Box::new(agent_collectors::NetworkCollector::new(
                platform.clone(),
            )));
        }
        "process" => {
            return Some(Box::new(agent_collectors::ProcessCollector::new(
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
                    std::path::Path::new(&ctx.agent_id_path).with_file_name("seen_ports.json")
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
            return Some(Box::new(
                agent_collectors::SecurityCollector::new(platform.clone(), monitored_files)
                    .with_port_policy(policy),
            ));
        }
        "certs" => {
            let scan_paths = cc
                .parameters
                .get("scan_paths")
                .map(|s| s.split(',').map(|s| s.trim().to_string()).collect());
            return Some(Box::new(agent_collectors::CertsCollector::new(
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
            return Some(Box::new(agent_collectors::LogsCollector::new(
                platform.clone(),
                log_paths,
                max_lines,
            )));
        }
        "otel" => {
            let rate_limit = cc.parameters.get("rate_limit").and_then(|s| s.parse().ok());
            return Some(Box::new(agent_collectors::OtelCollector::new(rate_limit)));
        }
        "kubernetes" => {
            return Some(Box::new(agent_collectors::KubernetesCollector::new(
                platform.clone(),
            )));
        }
        "inventory" => {
            return Some(Box::new(agent_collectors::InventoryCollector::new(
                platform.clone(),
            )));
        }
        "self_metrics" => {
            return Some(Box::new(agent_collectors::SelfMetricsCollector::new(
                platform.clone(),
                agent_state.clone(),
                None,
            )));
        }
        "heartbeat" => {
            return Some(Box::new(agent_collectors::HeartbeatCollector::new(
                agent_state.clone(),
            )));
        }
        #[cfg(feature = "docker")]
        "docker" => {
            return Some(Box::new(agent_collectors::DockerCollector::new(
                agent_state.host_id.clone(),
            )));
        }
        #[cfg(feature = "postgres")]
        "postgres" => {
            return Some(Box::new(agent_collectors::PostgresCollector::new(
                agent_state.host_id.clone(),
            )));
        }
        #[cfg(feature = "mongodb")]
        "mongodb" => {
            return Some(Box::new(agent_collectors::MongodbCollector::new(
                agent_state.host_id.clone(),
            )));
        }
        #[cfg(feature = "nginx")]
        "nginx" => {
            return Some(Box::new(agent_collectors::NginxCollector::new(
                agent_state.host_id.clone(),
                agent_state.hostname.clone(),
            )));
        }
        #[cfg(feature = "mysql-collector")]
        "mysql" => {
            return Some(Box::new(agent_collectors::MysqlCollector::new(
                agent_state.host_id.clone(),
                agent_state.hostname.clone(),
            )));
        }
        #[cfg(feature = "kafka-collector")]
        "kafka" => {
            return Some(Box::new(agent_collectors::KafkaCollector::new(
                agent_state.host_id.clone(),
            )));
        }
        #[cfg(feature = "redis-collector")]
        "redis" => {
            return Some(Box::new(agent_collectors::RedisCollector::new(
                agent_state.host_id.clone(),
            )));
        }
        // Unknown names: the caller logs the entry's position (HU280 SAC2).
        _ => {}
    }
    None
}

#[cfg(test)]
fn register_collectors(
    registry: &mut agent_core::CollectorRegistry,
    config: &agent_config::LocalAgentConfig,
    platform: Arc<dyn agent_platform::Platform>,
    agent_state: Arc<agent_core::AgentState>,
    redaction_engine: Arc<agent_core::RedactionEngine>,
) {
    let ctx = CollectorContext {
        platform,
        agent_state,
        agent_id_path: config.agent_id_path.clone(),
    };
    for cc in config.collectors.iter().filter(|cc| cc.enabled) {
        if let Some(collector) = build_collector(cc, &ctx, &redaction_engine) {
            registry.register(collector);
        }
    }
}

/// What collectors are built from besides their own config entry.
#[derive(Clone)]
struct CollectorContext {
    platform: Arc<dyn agent_platform::Platform>,
    agent_state: Arc<agent_core::AgentState>,
    /// The security collector keeps its state next to the agent_id (a
    /// restart-only setting).
    agent_id_path: String,
}

/// Enabled collectors in config order, one key per entry ("cpu#0", "cpu#1")
/// and a fingerprint of the entry's settings. The process collector also
/// depends on the redaction patterns (HU280 D1, D8).
fn desired_collectors(
    config: &agent_config::LocalAgentConfig,
) -> Result<
    Vec<(
        agent_core::scheduler::DesiredCollector,
        agent_config::CollectorLocalConfig,
    )>,
    agent_config::ConfigError,
> {
    let mut desired = Vec::new();
    let keys = agent_config::collector_keys(&config.collectors);
    for (key, cc) in keys.into_iter().zip(&config.collectors) {
        if !cc.enabled {
            continue;
        }
        // interval_seconds stays out of the fingerprint: a change to it
        // retimes the running instance instead of recreating it (HU286 D3).
        let settings = (&cc.name, &cc.parameters);
        let fingerprint = if cc.name == "process" {
            agent_config::loader::hash_value(&(settings, &config.redaction_patterns))?
        } else {
            agent_config::loader::hash_value(&settings)?
        };
        desired.push((
            agent_core::scheduler::DesiredCollector {
                key,
                fingerprint,
                interval: cc
                    .interval_seconds
                    .map(|seconds| std::time::Duration::from_secs(u64::from(seconds))),
            },
            cc.clone(),
        ));
    }
    Ok(desired)
}

/// The running collectors, redaction and log level, kept in line with the
/// effective config the watcher publishes (HU280).
struct CollectorRuntime {
    supervisor: agent_core::scheduler::Supervisor,
    context: CollectorContext,
    redaction: Arc<agent_core::RedactionEngine>,
    current: agent_config::LocalAgentConfig,
    log_level: Option<LogLevelHandle>,
}

impl CollectorRuntime {
    async fn start(
        effective: &agent_config::watcher::EffectiveConfig,
        context: CollectorContext,
        envelope_tx: tokio::sync::mpsc::Sender<agent_core::Envelope>,
        cancel_token: CancellationToken,
        log_level: Option<LogLevelHandle>,
    ) -> Result<Self> {
        let redaction = compile_redaction(&effective.config.redaction_patterns)?;
        let supervisor = agent_core::scheduler::Supervisor::new(
            envelope_tx,
            cancel_token,
            (*context.agent_state).clone(),
        );
        let mut runtime = Self {
            supervisor,
            context,
            redaction,
            current: effective.config.clone(),
            log_level,
        };
        // The heartbeat collector starts inside the reconcile: publish first.
        runtime.publish_hash(&effective.hash);
        runtime.reconcile(&effective.config).await?;
        Ok(runtime)
    }

    /// Apply a new effective config. On error nothing changed: collectors,
    /// redaction, log level and the reported hash stay as they were.
    async fn apply(
        &mut self,
        update: &agent_config::watcher::EffectiveConfig,
    ) -> Result<agent_core::scheduler::Reconciled> {
        // Collectors are built from self.redaction, so the engine they get is
        // the one the runtime keeps; restore it if the reconcile fails.
        let previous = if update.config.redaction_patterns == self.current.redaction_patterns {
            None
        } else {
            let next = compile_redaction(&update.config.redaction_patterns)?;
            Some(std::mem::replace(&mut self.redaction, next))
        };
        let report = match self.reconcile(&update.config).await {
            Ok(report) => report,
            Err(e) => {
                if let Some(previous) = previous {
                    self.redaction = previous;
                }
                return Err(e);
            }
        };
        if update.config.logging.level != self.current.logging.level {
            match &self.log_level {
                Some(handle) => {
                    if let Err(e) = set_log_level(handle, &update.config.logging.level) {
                        warn!(error = %e, "logging.level not applied");
                    }
                }
                None => info!("logging.level changed, but RUST_LOG sets the level; not applied"),
            }
        }
        self.current = update.config.clone();
        self.publish_hash(&update.hash);
        Ok(report)
    }

    async fn reconcile(
        &mut self,
        config: &agent_config::LocalAgentConfig,
    ) -> Result<agent_core::scheduler::Reconciled> {
        let redaction = self.redaction.clone();
        let desired = desired_collectors(config)?;
        let entries: std::collections::HashMap<String, agent_config::CollectorLocalConfig> =
            desired
                .iter()
                .map(|(want, cc)| (want.key.clone(), cc.clone()))
                .collect();
        let positions: std::collections::HashMap<String, usize> =
            agent_config::collector_keys(&config.collectors)
                .into_iter()
                .enumerate()
                .map(|(index, key)| (key, index))
                .collect();
        let context = &self.context;
        let report = self
            .supervisor
            .reconcile(
                desired.into_iter().map(|(want, _)| want).collect(),
                |key| -> Result<_> {
                    let cc = entries
                        .get(key)
                        .ok_or_else(|| anyhow::anyhow!("no config entry for collector {key}"))?;
                    let built = build_collector(cc, context, &redaction);
                    if built.is_none() {
                        // Position, not name: names are config values (SAC2).
                        let index = positions.get(key).copied().unwrap_or_default();
                        warn!(index, "collectors[{index}] has an unknown name; skipped");
                    }
                    Ok(built)
                },
            )
            .await?;
        Ok(report)
    }

    fn publish_hash(&self, hash: &str) {
        let mut current = self
            .context
            .agent_state
            .config_hash
            .write()
            .unwrap_or_else(|e| {
                tracing::error!("config_hash lock poisoned, recovering: {}", e);
                e.into_inner()
            });
        *current = hash.to_string();
    }

    #[cfg(test)]
    fn redaction(&self) -> &agent_core::RedactionEngine {
        &self.redaction
    }

    async fn shutdown(self) {
        self.supervisor.shutdown().await;
    }
}

/// The redaction engine for `patterns`. The error never quotes the patterns.
fn compile_redaction(patterns: &[String]) -> Result<Arc<agent_core::RedactionEngine>> {
    agent_core::RedactionEngine::new(patterns)
        .map(Arc::new)
        .map_err(|_| anyhow::anyhow!("redaction_patterns do not compile"))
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

/// After a refused boot enrollment: asks again on `curve` until it is accepted.
/// Any failure keeps waiting, so the process never exits from here (HU307).
#[allow(clippy::too_many_arguments)]
async fn enroll_after_refusal(
    enrollment_endpoint: &str,
    api_key: &str,
    agent_id: &str,
    host_id: &str,
    client_cert_path: &str,
    certs_dir: &str,
    token: &agent_transport::SharedToken,
    curve: agent_transport::retry::BackoffCurve,
) {
    let mut backoff = agent_transport::retry::Backoff::new(curve, agent_id);
    loop {
        let wait = backoff.next_wait();
        tokio::time::sleep(wait).await;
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
            Ok(()) => return,
            Err(e) => {
                warn!(error = %e, waited_s = wait.as_secs(), "still not enrolled; asking again later")
            }
        }
    }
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
    credentials: agent_transport::SharedCredentialStatus,
    cancel: tokio_util::sync::CancellationToken,
) {
    if api_key.is_empty() {
        warn!("agent JWT refresh disabled — DODO_API_KEY not set");
        return;
    }

    refresh_loop(
        || {
            agent_transport::enrollment::refresh_token(
                &enrollment_endpoint,
                &api_key,
                &agent_id,
                &certs_dir,
                &token,
            )
        },
        &agent_id,
        &credentials,
        cancel,
        agent_transport::retry::REFUSAL_CURVE,
        agent_transport::retry::FAILURE_CURVE,
    )
    .await
}

/// What a refused token refresh means, and what to do about it (HU285 D8).
const REFRESH_REFUSAL_HELP: &str = "the agent keeps its current token until it expires; \
after that its telemetry is refused and discarded, and remote commands stop. \
Possible causes of a refused refresh: replaced by a newer registration on the same host, \
agent revoked/disabled/suspended or removed, API key without ingest:write or not the one this agent \
registered with, host clock more than 60 s off (a revoked API key answers 401, not 403). \
If it was replaced and should keep monitoring this host, restart it: it registers again and \
replaces the other registration";

/// The refresh schedule (HU285 D6), apart from the HTTP call so tests can
/// drive it: accepted, the next one when the server says (45 min); refused
/// (403), the refusal curve (30 s up to 15 min); any other failure, the
/// failure curve (30 s up to 2 min). Each curve starts over on success.
/// Never enrolls again: that only happens at boot (HU285 D9).
async fn refresh_loop<F, Fut>(
    mut attempt: F,
    seed: &str,
    credentials: &agent_transport::CredentialStatus,
    cancel: tokio_util::sync::CancellationToken,
    refusal_curve: agent_transport::retry::BackoffCurve,
    failure_curve: agent_transport::retry::BackoffCurve,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<
        Output = Result<std::time::Duration, agent_transport::enrollment::RefreshError>,
    >,
{
    use agent_transport::enrollment::RefreshError;
    let mut refusals = agent_transport::retry::Backoff::new(refusal_curve, seed);
    let mut failures = agent_transport::retry::Backoff::new(failure_curve, seed);
    let mut refused = false;
    let mut skewed = false;

    loop {
        let sleep_for = match attempt().await {
            Ok(interval) => {
                if refused {
                    info!("agent JWT refresh accepted again");
                }
                if skewed {
                    info!("host clock back within the ingestor's window; agent JWT refreshed");
                }
                skewed = false;
                // A new token: the transport may probe at once (review I1).
                credentials.renewed();
                refused = false;
                refusals.reset();
                failures.reset();
                interval
            }
            Err(RefreshError::Refused(reason)) => {
                // Unauthenticated now means this refusal (review I4).
                credentials.mark_refused();
                skewed = false;
                let wait = refusals.next_wait();
                if refused {
                    warn!(
                        reason = %reason,
                        next_attempt_secs = wait.as_secs(),
                        "agent JWT refresh still refused (403)"
                    );
                } else {
                    error!(
                        reason = %reason,
                        next_attempt_secs = wait.as_secs(),
                        "agent JWT refresh refused (403); {REFRESH_REFUSAL_HELP}"
                    );
                }
                refused = true;
                wait
            }
            Err(RefreshError::Failed(e)) => {
                let wait = failures.next_wait();
                warn!(
                    error = %e,
                    next_attempt_secs = wait.as_secs(),
                    "agent JWT refresh failed — retrying"
                );
                wait
            }
            // Not a refusal: the credentials stay as they are, so an expired
            // token still buffers to disk until the clock is fixed (review N1).
            Err(error @ RefreshError::ClockSkew(offset)) => {
                let wait = failures.next_wait();
                if skewed {
                    warn!(
                        host_clock_offset_secs = offset,
                        next_attempt_secs = wait.as_secs(),
                        "agent JWT refresh still rejected for the host clock"
                    );
                } else {
                    error!(
                        host_clock_offset_secs = offset,
                        next_attempt_secs = wait.as_secs(),
                        "agent JWT refresh rejected: {error}"
                    );
                }
                skewed = true;
                wait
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

/// Grace an in-flight send gets after cancellation, and the cap on each send
/// while draining at shutdown (HU281). Cutting a send the server already
/// received sends the batch twice (disk, then replay): nothing downstream
/// deduplicates, so a send is only cut after this grace.
const SHUTDOWN_SEND_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

/// Budget for the whole shutdown drain: with the grace above it stays inside
/// main()'s 10 s shutdown (HU281).
const SHUTDOWN_DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(6);

/// What the agent does while refused, and what to do about it (HU285 D8).
const REFUSAL_HELP: &str = "telemetry is discarded, not buffered, until it is accepted again. \
Possible causes: replaced by a newer registration on the same host, agent revoked/disabled/suspended, \
API key revoked, without ingest:write or not the one this agent registered with, organization \
suspended; as Unauthenticated, agent removed or its token expired after a refused refresh. \
If it was replaced and should keep monitoring this host, restart it: it registers again and \
replaces the other registration";

/// The ingestor caches entitlements per replica for 60 s and serves a stale
/// entry while it revalidates (review I2). A probe refused after a wait this
/// long may have met a stale entry, so it is checked again once, after
/// [`RECHECK_AFTER`], before the wait doubles.
const STALE_ENTRY_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// When a probe that may have met a stale entry is checked again.
const RECHECK_AFTER: std::time::Duration = std::time::Duration::from_secs(65);

/// Refusal mode of the transport loop (HU285 D3, D4, D5, D8). While the
/// upstream refuses this agent, live batches are dropped without being sent,
/// except one probe per wait of the backoff; the disk replay pauses.
struct TransportRefusal {
    backoff: agent_transport::retry::Backoff,
    refusal: Option<Refusal>,
    /// What the token refresh learned (review I1, I4).
    credentials: agent_transport::SharedCredentialStatus,
}

/// An ongoing refusal.
struct Refusal {
    since: tokio::time::Instant,
    next_probe: tokio::time::Instant,
    wait: std::time::Duration,
    dropped: u64,
    /// The token generation of the last probe answered: a newer one, from
    /// a refresh accepted since, releases a probe at once (review I1, N3).
    generation: u64,
    /// When the last attempt was refused.
    last_refused: tokio::time::Instant,
    /// Whether the next probe is the recheck of a possibly stale refusal.
    rechecking: bool,
}

/// A send as it left: the credential generation it carried, and whether
/// it was the probe the curve had due (otherwise an ordinary send, or a
/// probe an accepted refresh released) (review N2, N3).
#[derive(Clone, Copy, Debug)]
struct Sent {
    generation: u64,
    due: bool,
}

impl TransportRefusal {
    fn new(
        curve: agent_transport::retry::BackoffCurve,
        seed: &str,
        credentials: agent_transport::SharedCredentialStatus,
    ) -> Self {
        Self {
            backoff: agent_transport::retry::Backoff::new(curve, seed),
            refusal: None,
            credentials,
        }
    }

    fn is_refused(&self) -> bool {
        self.refusal.is_some()
    }

    /// What `refused` and `failed` need to know about a send going out now.
    fn outgoing(&self, now: tokio::time::Instant) -> Sent {
        Sent {
            generation: self.credentials.generation(),
            due: match &self.refusal {
                None => true,
                Some(refusal) => now >= refusal.next_probe,
            },
        }
    }

    /// Whether a batch goes to the upstream: always outside a refusal, and
    /// as a probe during one once the wait is over or a token refresh was
    /// accepted since the last refused attempt (review I1).
    fn admits(&self, now: tokio::time::Instant) -> bool {
        match &self.refusal {
            None => true,
            Some(refusal) => {
                now >= refusal.next_probe || self.credentials.generation() != refusal.generation
            }
        }
    }

    /// The refusal behind a failed send, as (code, sanitized reason):
    /// PermissionDenied always; Unauthenticated during a refusal or after a
    /// refused token refresh. Otherwise it is usually a JWT a transient
    /// refresh failure let expire, which the disk keeps until the refresh
    /// recovers (HU285 D5, review I4).
    fn classify<'e>(
        &self,
        error: &'e agent_transport::TransportError,
    ) -> Option<(&'static str, &'e str)> {
        match error {
            agent_transport::TransportError::Refused(reason) => Some(("PermissionDenied", reason)),
            agent_transport::TransportError::Unauthenticated(reason)
                if self.is_refused() || self.credentials.is_refused() =>
            {
                Some(("Unauthenticated", reason))
            }
            _ => None,
        }
    }

    /// A live batch dropped without being sent during a refusal.
    fn drop_batch(&mut self, envelopes: usize, state: &agent_core::AgentState) {
        state
            .envelopes_refused
            .fetch_add(envelopes as u64, std::sync::atomic::Ordering::Relaxed);
        if let Some(refusal) = self.refusal.as_mut() {
            refusal.dropped += envelopes as u64;
        }
        debug!(
            envelopes = envelopes,
            "batch dropped: the ingestor refuses this agent"
        );
    }

    /// The upstream refused this agent. `envelopes` were dropped: 0 for a
    /// replay, whose records stay on disk. `reason` is already sanitized.
    /// The refusal is about the token `sent` carried: a refresh accepted
    /// while it was out still releases a probe (review N3).
    fn refused(
        &mut self,
        now: tokio::time::Instant,
        sent: Sent,
        code: &str,
        reason: &str,
        envelopes: usize,
        state: &agent_core::AgentState,
    ) {
        state
            .envelopes_refused
            .fetch_add(envelopes as u64, std::sync::atomic::Ordering::Relaxed);
        let generation = sent.generation;
        match self.refusal.as_mut() {
            None => {
                let wait = self.backoff.next_wait();
                error!(
                    code = code,
                    reason = reason,
                    next_probe_secs = wait.as_secs(),
                    "ingestor refused this agent; {REFUSAL_HELP}"
                );
                // The command channel reads it for its Unauthenticated
                // (review Q5a).
                self.credentials.set_transport_refused(true);
                self.refusal = Some(Refusal {
                    since: now,
                    next_probe: now + wait,
                    wait,
                    dropped: envelopes as u64,
                    generation,
                    last_refused: now,
                    rechecking: false,
                });
            }
            Some(refusal) => {
                // Refused after a long wait: check again once before the
                // wait doubles (review I2).
                let stale =
                    now.saturating_duration_since(refusal.last_refused) >= STALE_ENTRY_AFTER;
                let wait = if stale && !refusal.rechecking {
                    refusal.rechecking = true;
                    RECHECK_AFTER
                } else {
                    refusal.rechecking = false;
                    self.backoff.next_wait()
                };
                refusal.dropped += envelopes as u64;
                refusal.next_probe = now + wait;
                refusal.wait = wait;
                refusal.generation = refusal.generation.max(generation);
                refusal.last_refused = now;
                warn!(
                    code = code,
                    reason = reason,
                    dropped = refusal.dropped,
                    next_probe_secs = wait.as_secs(),
                    "ingestor still refuses this agent; telemetry is discarded until it is accepted again"
                );
            }
        }
    }

    /// A probe failed for another reason (network, Unresponsive): it says
    /// nothing about the refusal. The due probe waits the same interval
    /// again (AC6); one a refresh released keeps the probe already
    /// scheduled (review N2). Either way the release it used is spent, but
    /// not one from a refresh accepted while it was out (review N3).
    fn failed(&mut self, now: tokio::time::Instant, sent: Sent) {
        if let Some(refusal) = self.refusal.as_mut() {
            if sent.due {
                refusal.next_probe = now + refusal.wait;
            }
            refusal.generation = refusal.generation.max(sent.generation);
        }
    }

    /// The upstream accepted a batch: the refusal, if any, is over.
    fn accepted(&mut self, now: tokio::time::Instant) {
        self.backoff.reset();
        self.credentials.set_transport_refused(false);
        if let Some(refusal) = self.refusal.take() {
            info!(
                refused_for_secs = now.saturating_duration_since(refusal.since).as_secs(),
                dropped = refusal.dropped,
                "ingestor accepts this agent again; delivery resumed"
            );
        }
    }
}

async fn run_transport(
    batch_rx: &mut tokio::sync::mpsc::Receiver<Vec<agent_core::Envelope>>,
    transport_config: agent_transport::TransportConfig,
    buffer_config: agent_transport::buffer::BufferConfig,
    cancel_token: CancellationToken,
    agent_state: Arc<agent_core::AgentState>,
) {
    run_transport_with(
        batch_rx,
        transport_config,
        buffer_config,
        cancel_token,
        agent_state,
        agent_transport::retry::REFUSAL_CURVE,
    )
    .await
}

/// The transport loop with the probe curve of a refusal (HU285 D4); tests
/// pass a short one.
async fn run_transport_with(
    batch_rx: &mut tokio::sync::mpsc::Receiver<Vec<agent_core::Envelope>>,
    transport_config: agent_transport::TransportConfig,
    buffer_config: agent_transport::buffer::BufferConfig,
    cancel_token: CancellationToken,
    agent_state: Arc<agent_core::AgentState>,
    refusal_curve: agent_transport::retry::BackoffCurve,
) {
    let mut refusal = TransportRefusal::new(
        refusal_curve,
        &agent_state.agent_id,
        transport_config.credentials.clone(),
    );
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
            // Order: cancellation, live batches, then disk replay (HU281).
            // Once cancellation fires, queued batches go through the shutdown
            // drain (which still tries to send them). Live batches come before
            // the replay tick: a failing replay takes longer than its 5 s
            // interval, and a ready tick would otherwise win every time.
            biased;
            _ = cancel_token.cancelled() => {
                info!("transport shutting down, draining remaining batches");
                // Cancellation is shared with the batcher. An empty queue does
                // not mean its final flush has happened: wait until the batcher
                // drops its sender, including batches produced after we began
                // shutdown. main() bounds the entire shutdown to ten seconds.
                let mut drained = 0u64;
                let mut failed = 0u64;
                let mut refused = 0u64;
                // Each send is capped, the drain as a whole has a budget, and
                // once the upstream stops answering the rest goes straight to
                // disk: a connect that runs out of time (HU281) would otherwise
                // eat main()'s whole shutdown budget.
                let drain_deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN_BUDGET;
                let mut offline = false;
                while let Some(batch) = batch_rx.recv().await {
                    let batch_size = batch.len();
                    // Refused: the rest of the queue is dropped unsent (HU285 AC8).
                    if refusal.is_refused() {
                        refusal.drop_batch(batch_size, &agent_state);
                        refused += batch_size as u64;
                        continue;
                    }
                    let remaining =
                        drain_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        offline = true;
                    }
                    let outgoing = refusal.outgoing(tokio::time::Instant::now());
                    let sent = if offline {
                        Err(agent_transport::TransportError::Unresponsive(
                            "skipped: upstream unreachable or shutdown budget spent".into(),
                        ))
                    } else {
                        tokio::time::timeout(
                            SHUTDOWN_SEND_BUDGET.min(remaining),
                            grpc_client.submit_batch(batch.clone(), &agent_state),
                        )
                        .await
                        .unwrap_or_else(|_| {
                            Err(agent_transport::TransportError::Unresponsive(
                                "send timed out during shutdown".into(),
                            ))
                        })
                    };
                    match sent {
                        Ok(result) => {
                            drained += result.accepted as u64;
                            record_delivery(&agent_state, &result);
                        }
                        Err(e) => {
                            if let Some((code, reason)) = refusal.classify(&e) {
                                refusal.refused(tokio::time::Instant::now(), outgoing, code, reason, batch_size, &agent_state);
                                refused += batch_size as u64;
                                continue;
                            }
                            // A batch the server rejected says nothing about the
                            // upstream: keep trying the others.
                            if !matches!(
                                e,
                                agent_transport::TransportError::NotRetryable(_)
                                    | agent_transport::TransportError::Unauthenticated(_)
                            ) {
                                offline = true;
                            }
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
                info!(drained = drained, failed = failed, refused = refused, "transport shutdown drain complete");
                grpc_client.disconnect().await;
                return;
            }
            Some(batch) = batch_rx.recv() => {
                let batch_size = batch.len();
                // Refused: dropped unsent until the next probe (HU285 D4).
                if !refusal.admits(tokio::time::Instant::now()) {
                    refusal.drop_batch(batch_size, &agent_state);
                    continue;
                }
                let outgoing = refusal.outgoing(tokio::time::Instant::now());
                // A send still running SHUTDOWN_SEND_BUDGET after cancellation
                // counts as failed: the batch goes to disk below and the loop
                // shuts down (HU281). Until then it may finish normally.
                let grace = async {
                    cancel_token.cancelled().await;
                    tokio::time::sleep(SHUTDOWN_SEND_BUDGET).await;
                };
                let sent = tokio::select! {
                    biased;
                    sent = grpc_client.submit_batch(batch.clone(), &agent_state) => sent,
                    _ = grace => Err(agent_transport::TransportError::Unresponsive(
                        "send interrupted by shutdown".into(),
                    )),
                };
                match sent {
                    Ok(result) => {
                        refusal.accepted(tokio::time::Instant::now());
                        record_delivery(&agent_state, &result);
                    }
                    Err(e) => {
                        // Refused: dropped, never buffered (HU285 D3).
                        if let Some((code, reason)) = refusal.classify(&e) {
                            refusal.refused(tokio::time::Instant::now(), outgoing, code, reason, batch_size, &agent_state);
                            continue;
                        }
                        // A probe that failed for another reason keeps its wait (AC6).
                        refusal.failed(tokio::time::Instant::now(), outgoing);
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
            // While refused, what is on disk waits for the agent to be
            // accepted again (HU285 D3); the replay is itself the probe once
            // one is due, so a refusal ends without live batches (review M1).
            _ = disk_retry.tick() => {
                if !refusal.admits(tokio::time::Instant::now()) {
                    continue;
                }
                let outgoing = refusal.outgoing(tokio::time::Instant::now());
                if let Some(ref buffer) = disk_buffer {
                    let reader = Arc::clone(buffer);
                    let peeked = tokio::task::spawn_blocking(move || reader.peek(500))
                        .await
                        .unwrap_or_else(|e| Err(agent_transport::TransportError::Buffer(format!("buffer task failed: {e}"))));
                    match peeked {
                        Ok(pending) if !pending.envelopes.is_empty() => {
                            // Still running SHUTDOWN_SEND_BUDGET after cancellation:
                            // the records stay on disk (not acknowledged) and the
                            // loop shuts down. Until then it may finish and ack.
                            let grace = async {
                                cancel_token.cancelled().await;
                                tokio::time::sleep(SHUTDOWN_SEND_BUDGET).await;
                            };
                            let sent = tokio::select! {
                                biased;
                                sent = grpc_client.submit_batch(pending.envelopes.clone(), &agent_state) => sent,
                                _ = grace => continue,
                            };
                            match sent {
                                Ok(result) => {
                                    refusal.accepted(tokio::time::Instant::now());
                                    record_delivery(&agent_state, &result);
                                    let acker = Arc::clone(buffer);
                                    let acked = tokio::task::spawn_blocking(move || acker.acknowledge(&pending))
                                        .await
                                        .unwrap_or_else(|e| Err(agent_transport::TransportError::Buffer(format!("buffer task failed: {e}"))));
                                    if let Err(error) = acked { warn!(error=%error,"disk acknowledgement failed; records remain replayable"); }
                                    agent_state.buffer_used_bytes.store(buffer.used_bytes(),std::sync::atomic::Ordering::Relaxed);
                                }
                                // Refused: the records stay on disk, not acknowledged.
                                Err(error) => match refusal.classify(&error) {
                                    Some((code, reason)) => refusal.refused(tokio::time::Instant::now(), outgoing, code, reason, 0, &agent_state),
                                    None => {
                                        refusal.failed(tokio::time::Instant::now(), outgoing);
                                        warn!(error=%error,"disk replay failed; retaining unacknowledged records");
                                    }
                                },
                            }
                        }
                        Err(error) => warn!(error=%error,"disk replay read failed; retaining records"),
                        _ => {}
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
#[path = "../tests/support/logs.rs"]
mod test_logs;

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
    fn concurrent_first_starts_agree_on_one_agent_id() {
        // HU306: each start used to write its own id over the other's.
        for round in 0..50 {
            let directory = test_network::Directory::new();
            let path = directory.0.join("state/agent-id");
            let barrier = std::sync::Barrier::new(8);
            let ids: std::collections::HashSet<String> = std::thread::scope(|scope| {
                let starts: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            load_or_create_agent_id(path.to_str().unwrap()).unwrap()
                        })
                    })
                    .collect();
                starts.into_iter().map(|s| s.join().unwrap()).collect()
            });
            assert_eq!(ids.len(), 1, "round {round}: {ids:?}");
            assert!(ids.contains(&std::fs::read_to_string(&path).unwrap()));
        }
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
        // HU306: an empty, invalid or non-UTF-8 file is an error and stays
        // as it is; it is never replaced by a new identity.
        for bad in [&b" \n"[..], b"two words", &[0xff, 0xfe], &[b'a'; 4096]] {
            std::fs::write(&path, bad).unwrap();
            assert!(load_or_create_agent_id(path.to_str().unwrap()).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), bad);
        }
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
                interval_seconds: None,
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
            interval_seconds: None,
            parameters: Default::default(),
        });
        config.collectors.push(agent_config::CollectorLocalConfig {
            name: "cpu".into(),
            enabled: false,
            interval_seconds: None,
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

    fn entry(name: &str, enabled: bool) -> agent_config::CollectorLocalConfig {
        agent_config::CollectorLocalConfig {
            name: name.into(),
            enabled,
            interval_seconds: None,
            parameters: Default::default(),
        }
    }

    fn context(agent_state: &Arc<agent_core::AgentState>) -> CollectorContext {
        CollectorContext {
            platform: Arc::new(agent_platform::common::MockPlatform::new()),
            agent_state: agent_state.clone(),
            agent_id_path: "/tmp/dodo-test/agent_id".into(),
        }
    }

    fn effective(
        config: &agent_config::LocalAgentConfig,
    ) -> agent_config::watcher::EffectiveConfig {
        agent_config::watcher::EffectiveConfig {
            config: config.clone(),
            hash: agent_config::loader::config_hash(config).expect("hash"),
        }
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn desired_collectors_have_stable_keys_and_config_fingerprints() {
        // HU280 D1/D8: one key per config entry (repeats numbered), only
        // enabled entries, and a fingerprint that changes with the entry's
        // settings (and, for process, with the redaction patterns).
        let mut config = agent_config::LocalAgentConfig {
            collectors: vec![
                entry("cpu", true),
                entry("cpu", true),
                entry("memory", false),
                entry("process", true),
            ],
            ..Default::default()
        };
        let keys = |config: &agent_config::LocalAgentConfig| -> Vec<(String, String)> {
            desired_collectors(config)
                .expect("desired")
                .into_iter()
                .map(|(d, _)| (d.key, d.fingerprint))
                .collect()
        };
        let before = keys(&config);
        assert_eq!(
            before.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            ["cpu#0", "cpu#1", "process#0"]
        );
        config.redaction_patterns = vec!["token=\\S+".into()];
        let redacted = keys(&config);
        assert_eq!(redacted[0], before[0]);
        assert_eq!(redacted[1], before[1]);
        assert_ne!(redacted[2], before[2], "process depends on redaction");
        config.collectors[0]
            .parameters
            .insert("extra".into(), "1".into());
        let changed = keys(&config);
        assert_ne!(changed[0], redacted[0]);
        // HU286 D3: the interval is not in the fingerprint (a change must not
        // recreate the collector: logs would re-read every file); it travels
        // next to it, and absent means the collector's own default.
        let intervals =
            |config: &agent_config::LocalAgentConfig| -> Vec<Option<std::time::Duration>> {
                desired_collectors(config)
                    .expect("desired")
                    .into_iter()
                    .map(|(d, _)| d.interval)
                    .collect()
            };
        assert_eq!(intervals(&config), [None, None, None]);
        config.collectors[1].interval_seconds = Some(99);
        let interval = keys(&config);
        assert_eq!(interval[1], changed[1]);
        assert_eq!(changed[1], redacted[1]);
        assert_eq!(
            intervals(&config),
            [None, Some(std::time::Duration::from_secs(99)), None]
        );
    }

    #[tokio::test]
    async fn runtime_retimes_a_collector_whose_interval_changed() {
        // HU286 AC4: only the interval changes, so the instance is kept and
        // retimed; the other collector is kept as it was.
        let agent_state = state();
        let (tx, _rx) = tokio::sync::mpsc::channel(1000);
        let config = agent_config::LocalAgentConfig {
            collectors: vec![entry("cpu", true), entry("memory", true)],
            ..Default::default()
        };
        let mut runtime = CollectorRuntime::start(
            &effective(&config),
            context(&agent_state),
            tx,
            CancellationToken::new(),
            None,
        )
        .await
        .expect("start");
        let mut next = config.clone();
        next.collectors[0].interval_seconds = Some(15);
        let report = runtime.apply(&effective(&next)).await.expect("apply");
        assert_eq!(report.retimed, strings(&["cpu#0"]), "{report:?}");
        assert_eq!(report.kept, strings(&["memory#0"]), "{report:?}");
        assert!(
            report.started.is_empty() && report.stopped.is_empty(),
            "{report:?}"
        );
        assert_eq!(
            *agent_state.config_hash.read().unwrap(),
            effective(&next).hash
        );
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn every_collector_default_is_inside_its_range() {
        // HU286 AC2, D2: an entry without interval_seconds runs at the
        // collector's own default, which must pass the same range check.
        let agent_state = state();
        let ctx = context(&agent_state);
        let redaction = Arc::new(agent_core::RedactionEngine::new(&[]).unwrap());
        let names = [
            "cpu",
            "memory",
            "disk",
            "network",
            "process",
            "security",
            "certs",
            "logs",
            "otel",
            "kubernetes",
            "inventory",
            "self_metrics",
            "heartbeat",
            "docker",
            "postgres",
            "mongodb",
            "nginx",
            "mysql",
            "kafka",
            "redis",
        ];
        // Integrations a variant leaves out (lite has no database clients,
        // HU286 review M3); every other name must build.
        let left_out = |name: &str| match name {
            "otel" => !cfg!(feature = "otel"),
            "docker" => !cfg!(feature = "docker"),
            "postgres" => !cfg!(feature = "postgres"),
            "mongodb" => !cfg!(feature = "mongodb"),
            "mysql" => !cfg!(feature = "mysql-collector"),
            "redis" => !cfg!(feature = "redis-collector"),
            "nginx" => !cfg!(feature = "nginx"),
            "kafka" => !cfg!(feature = "kafka-collector"),
            _ => false,
        };
        for name in names.into_iter().filter(|name| !left_out(name)) {
            let collector = build_collector(&entry(name, true), &ctx, &redaction)
                .unwrap_or_else(|| panic!("{name} is not built"));
            let seconds = u32::try_from(collector.interval().as_secs()).expect("seconds");
            let range = agent_config::intervals::interval_range(name);
            assert!(
                range.contains(seconds),
                "{name}: {seconds} s outside {range:?}"
            );
            // Dropping the otel collector closes its listeners.
            drop(collector);
        }
    }

    #[tokio::test]
    async fn runtime_applies_only_what_changed_and_reports_the_effective_hash() {
        // HU280 AC1, AC3, D8.
        let agent_state = state();
        let (tx, _rx) = tokio::sync::mpsc::channel(1000);
        let config = agent_config::LocalAgentConfig {
            collectors: vec![entry("cpu", true), entry("memory", true)],
            ..Default::default()
        };
        let mut runtime = CollectorRuntime::start(
            &effective(&config),
            context(&agent_state),
            tx,
            CancellationToken::new(),
            None,
        )
        .await
        .expect("start");
        let active = || agent_state.active_collectors.read().unwrap().clone();
        assert_eq!(active(), strings(&["cpu", "memory"]));
        assert_eq!(
            *agent_state.config_hash.read().unwrap(),
            effective(&config).hash
        );

        let mut next = config.clone();
        next.collectors[1].enabled = false;
        next.collectors.push(entry("process", true));
        let report = runtime.apply(&effective(&next)).await.expect("apply");
        assert_eq!(report.kept, strings(&["cpu#0"]));
        assert_eq!(report.started, strings(&["process#0"]));
        assert_eq!(report.stopped, strings(&["memory#0"]));
        assert_eq!(active(), strings(&["cpu", "process"]));
        assert_eq!(
            *agent_state.config_hash.read().unwrap(),
            effective(&next).hash
        );

        // New redaction patterns recreate only the collector that uses them.
        let mut redacted = next.clone();
        redacted.redaction_patterns = vec!["customer-\\d+".into()];
        let report = runtime.apply(&effective(&redacted)).await.expect("apply");
        assert_eq!(report.kept, strings(&["cpu#0"]));
        assert_eq!(report.started, strings(&["process#0"]));
        assert_eq!(report.stopped, strings(&["process#0"]));
        assert!(!runtime
            .redaction()
            .redact("id customer-42")
            .contains("customer-42"));
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn a_reload_that_cannot_be_applied_changes_nothing() {
        // HU280 SAC3: patterns that do not compile leave the collectors, the
        // redaction and the reported hash as they were.
        let agent_state = state();
        let (tx, _rx) = tokio::sync::mpsc::channel(1000);
        let config = agent_config::LocalAgentConfig {
            collectors: vec![entry("cpu", true), entry("process", true)],
            ..Default::default()
        };
        let mut runtime = CollectorRuntime::start(
            &effective(&config),
            context(&agent_state),
            tx,
            CancellationToken::new(),
            None,
        )
        .await
        .expect("start");
        let mut broken = config.clone();
        broken.redaction_patterns = vec!["[".into()];
        broken.collectors[0].enabled = false;
        assert!(runtime.apply(&effective(&broken)).await.is_err());
        assert_eq!(
            agent_state.active_collectors.read().unwrap().clone(),
            strings(&["cpu", "process"])
        );
        assert_eq!(
            *agent_state.config_hash.read().unwrap(),
            effective(&config).hash
        );
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn builtin_redaction_survives_a_reload_without_patterns() {
        // HU280 SAC4.
        let agent_state = state();
        let (tx, _rx) = tokio::sync::mpsc::channel(1000);
        let mut config = agent_config::LocalAgentConfig {
            collectors: vec![entry("process", true)],
            redaction_patterns: vec!["customer-\\d+".into()],
            ..Default::default()
        };
        let mut runtime = CollectorRuntime::start(
            &effective(&config),
            context(&agent_state),
            tx,
            CancellationToken::new(),
            None,
        )
        .await
        .expect("start");
        config.redaction_patterns.clear();
        runtime.apply(&effective(&config)).await.expect("apply");
        let redacted = runtime
            .redaction()
            .redact("password=hunter2 id customer-42");
        assert!(!redacted.contains("hunter2"), "{redacted}");
        assert!(
            redacted.contains("customer-42"),
            "the custom pattern is gone: {redacted}"
        );
        runtime.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reloading_otel_keeps_its_listener() {
        // HU280 review: the replacement otel collector is built before the
        // old one stops, while the old one still holds 127.0.0.1:4317. The
        // new listener must come up once the old one lets go.
        let agent_state = state();
        let (tx, _rx) = tokio::sync::mpsc::channel(1000);
        let mut config = agent_config::LocalAgentConfig {
            collectors: vec![entry("otel", true)],
            ..Default::default()
        };
        let mut runtime = CollectorRuntime::start(
            &effective(&config),
            context(&agent_state),
            tx,
            CancellationToken::new(),
            None,
        )
        .await
        .expect("start");
        let address: std::net::SocketAddr = "127.0.0.1:4317".parse().expect("address");
        let listening = move || {
            std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(200))
                .is_ok()
        };
        wait_for(listening).await;
        config.collectors[0]
            .parameters
            .insert("rate_limit".into(), "50".into());
        let report = runtime.apply(&effective(&config)).await.expect("apply");
        assert_eq!(report.started, strings(&["otel#0"]));
        // Well past the old listener's shutdown.
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        assert!(listening(), "OTLP gRPC listener is down after the reload");
        runtime.shutdown().await;
    }

    #[tokio::test]
    async fn apply_sets_the_log_level_through_the_handle() {
        // HU280 AC2 at the runtime: apply() must use the handle it was given.
        // HU300 D5: the reload rebuilds the interest of every callsite, so
        // the subscriber it reloads goes in after the global one.
        use tracing_subscriber::prelude::*;
        let (filter, handle) =
            tracing_subscriber::reload::Layer::new(tracing_subscriber::EnvFilter::new("info"));
        let _guard = test_logs::with_default(tracing_subscriber::registry().with(filter));
        let agent_state = state();
        let (tx, _rx) = tokio::sync::mpsc::channel(1000);
        let mut config = agent_config::LocalAgentConfig {
            collectors: vec![entry("cpu", true)],
            ..Default::default()
        };
        let mut runtime = CollectorRuntime::start(
            &effective(&config),
            context(&agent_state),
            tx,
            CancellationToken::new(),
            Some(handle.clone()),
        )
        .await
        .expect("start");
        config.logging.level = "debug".into();
        runtime.apply(&effective(&config)).await.expect("apply");
        let level = handle.with_current(|f| f.to_string()).expect("filter");
        assert_eq!(level, "debug");
        runtime.shutdown().await;
    }

    #[test]
    fn log_level_reloads_through_the_handle() {
        // HU280 AC2. HU300 D5: the global subscriber first.
        use tracing_subscriber::prelude::*;
        #[derive(Clone, Default)]
        struct Logs(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Logs {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = Logs::default();
        let writer = logs.clone();
        let (filter, handle) =
            tracing_subscriber::reload::Layer::new(tracing_subscriber::EnvFilter::new("info"));
        let subscriber = tracing_subscriber::registry().with(filter).with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(move || writer.clone()),
        );
        let _guard = test_logs::with_default(subscriber);
        tracing::debug!("hidden-before-reload");
        set_log_level(&handle, "debug").expect("reload");
        tracing::debug!("visible-after-reload");
        let text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
        assert!(!text.contains("hidden-before-reload"), "{text}");
        assert!(text.contains("visible-after-reload"), "{text}");
    }

    #[tokio::test]
    async fn a_mute_server_sends_the_batch_to_disk_and_cancel_still_stops() {
        // HU281 AC3: a server that accepts TCP and never answers the TLS
        // handshake must not freeze the transport loop.
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        let mute = test_network::mute().await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(10);
        let cancel = CancellationToken::new();
        let agent_state = state();
        let task_state = agent_state.clone();
        let task_cancel = cancel.clone();
        let task_config = config.clone();
        let transport_config = TransportConfig {
            endpoint_address: mute.address.clone(),
            tls_enabled: true,
            // The staging config: an unresponsive upstream must not be retried.
            retry_max: 3,
            retry_backoff_ms: 1000,
            timeout_ms: 2000,
            ..Default::default()
        };
        let task = tokio::spawn(async move {
            run_transport(
                &mut rx,
                transport_config,
                task_config,
                task_cancel,
                task_state,
            )
            .await
        });
        tx.send(vec![envelope()]).await.unwrap();
        let written = tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while agent_state.buffer_used_bytes.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await;
        drop(tx);
        cancel.cancel();
        // An in-flight send gets SHUTDOWN_SEND_BUDGET (2 s) before it is cut.
        let stopped = tokio::time::timeout(std::time::Duration::from_secs(8), task).await;
        assert!(written.is_ok(), "the batch never reached the disk buffer");
        assert!(
            stopped.is_ok(),
            "the transport loop ignored the cancellation"
        );
        assert_eq!(
            DiskBuffer::new(&config)
                .unwrap()
                .peek(10)
                .unwrap()
                .envelopes
                .len(),
            1
        );
    }

    /// A gRPC server that accepts every batch, each after `delay`, counting the
    /// envelopes it received (it has "sent them to Kafka" once received).
    async fn slow_but_valid(
        delay: std::time::Duration,
    ) -> (test_network::Server, Arc<AtomicUsize>) {
        let received = Arc::new(AtomicUsize::new(0));
        let counter = received.clone();
        let server = test_network::grpc(move |request| {
            let batch = SubmitBatchRequest::decode(&request.body()[5..]).unwrap();
            counter.fetch_add(batch.envelopes.len(), Ordering::SeqCst);
            std::thread::sleep(delay);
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
        (server, received)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn shutdown_lets_an_in_flight_send_finish_instead_of_duplicating_it() {
        // HU281 review: cutting a live send at SIGTERM wrote to disk a batch
        // the server had already received; the next boot sent it again, and
        // nothing downstream deduplicates.
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        let (server, received) = slow_but_valid(std::time::Duration::from_secs(1)).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(10);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task_config = config.clone();
        let endpoint = server.address.clone();
        let agent_state = state();
        let task_state = agent_state.clone();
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
        wait_for(|| received.load(Ordering::SeqCst) == 1).await;
        drop(tx);
        cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(8), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(agent_state.envelopes_sent.load(Ordering::Relaxed), 1);
        assert!(
            DiskBuffer::new(&config)
                .unwrap()
                .peek(10)
                .unwrap()
                .envelopes
                .is_empty(),
            "a delivered batch was also written to disk"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_shutdown_drain_fits_its_budget_even_with_a_slow_upstream() {
        // HU281 review: each drain send was bounded, the drain as a whole was
        // not: 7 slow-but-valid sends took 12.6 s, past main()'s 10 s.
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        let (server, received) = slow_but_valid(std::time::Duration::from_millis(1800)).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(10);
        for _ in 0..7 {
            tx.send(vec![envelope()]).await.unwrap();
        }
        drop(tx);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let agent_state = state();
        let started = std::time::Instant::now();
        run_transport(
            &mut rx,
            transport(&server.address),
            config.clone(),
            cancel,
            agent_state.clone(),
        )
        .await;
        let elapsed = started.elapsed();
        // main() gives the drain 10 s; the unbounded drain took 12.6 s. The
        // margin over the budget absorbs a throttled CPU (7.555 s measured).
        assert!(
            elapsed < std::time::Duration::from_millis(9500),
            "{elapsed:?}"
        );
        let on_disk = DiskBuffer::new(&config)
            .unwrap()
            .peek(100)
            .unwrap()
            .envelopes
            .len();
        assert_eq!(
            agent_state.envelopes_sent.load(Ordering::Relaxed) as usize + on_disk,
            7,
            "every batch is either delivered or on disk"
        );
        assert!(received.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn the_shutdown_drain_goes_to_disk_once_the_upstream_is_unresponsive() {
        // HU281 D8: after the first failed send the rest skips the network.
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        let mute = test_network::mute().await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(10);
        for _ in 0..3 {
            tx.send(vec![envelope()]).await.unwrap();
        }
        drop(tx);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let started = std::time::Instant::now();
        run_transport(
            &mut rx,
            TransportConfig {
                endpoint_address: mute.address.clone(),
                tls_enabled: true,
                ..transport(&mute.address)
            },
            config.clone(),
            cancel,
            state(),
        )
        .await;
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        assert_eq!(
            DiskBuffer::new(&config)
                .unwrap()
                .peek(100)
                .unwrap()
                .envelopes
                .len(),
            3
        );
    }

    #[tokio::test]
    async fn a_failing_replay_does_not_starve_live_batches() {
        // HU281 review: with the replay tick ahead of live batches in a biased
        // select, a replay slower than its 5 s interval won every turn and live
        // batches were never read while the upstream failed.
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        DiskBuffer::new(&config)
            .unwrap()
            .write(&[envelope()])
            .unwrap();
        let unavailable = test_network::grpc(|_| (14, vec![])).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(10);
        let cancel = CancellationToken::new();
        let task_cancel = cancel.clone();
        let task_config = config.clone();
        let transport_config = TransportConfig {
            retry_max: 2,
            retry_backoff_ms: 3000,
            ..transport(&unavailable.address)
        };
        let agent_state = state();
        let task = tokio::spawn(async move {
            run_transport(
                &mut rx,
                transport_config,
                task_config,
                task_cancel,
                agent_state,
            )
            .await
        });
        // Let the first replay start, then queue live batches behind it.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        for _ in 0..3 {
            tx.send(vec![envelope()]).await.unwrap();
        }
        let consumed = || tx.max_capacity() - tx.capacity() < 3;
        let progressed = tokio::time::timeout(std::time::Duration::from_secs(25), async {
            while tx.max_capacity() - tx.capacity() > 1 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        })
        .await;
        assert!(consumed(), "no live batch was read");
        assert!(
            progressed.is_ok(),
            "live batches waited behind the replay: {} still queued",
            tx.max_capacity() - tx.capacity()
        );
        drop(tx);
        cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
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
            Default::default(),
            cancel.clone(),
        )
        .await;
        run_token_refresh(
            String::new(),
            String::new(),
            String::new(),
            "agent".into(),
            token,
            Default::default(),
            cancel,
        )
        .await;
    }

    #[tokio::test]
    async fn a_refused_boot_enrollment_waits_and_asks_again_until_accepted() {
        // HU307: the process used to exit, and systemd or Kubernetes started
        // it again for ever, about 12 requests every 50 s.
        let directory = test_network::Directory::new();
        let certificate = rcgen::generate_simple_self_signed(vec!["agent".into()])
            .unwrap()
            .serialize_pem()
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let server = test_network::http(move |_| match seen.fetch_add(1, Ordering::SeqCst) {
            0 => (409, b"agent identity conflict".to_vec()),
            // Not a verdict: still no exit.
            1 => (503, b"busy".to_vec()),
            2 => (402, Vec::new()),
            _ => (
                200,
                serde_json::to_vec(&serde_json::json!({"ca_cert_pem":certificate,
                    "agent_cert_pem":certificate, "expires_at":"future"}))
                .unwrap(),
            ),
        })
        .await;
        let certs = directory.0.join("certs");
        let started = std::time::Instant::now();
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            enroll_after_refusal(
                &format!("http://{}/v1/enroll", server.address),
                "synthetic-key",
                "agent",
                "host",
                certs.join("agent.pem").to_str().unwrap(),
                certs.to_str().unwrap(),
                &Default::default(),
                curve(100, 400),
            ),
        )
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        // 100 + 200 + 400 + 400 ms, each at least 80% of it.
        assert!(started.elapsed() >= std::time::Duration::from_millis(880));
    }

    /// Runs refresh_loop over scripted outcomes with paused time and returns
    /// the gaps between attempts.
    async fn refresh_gaps(
        outcomes: Vec<Result<std::time::Duration, agent_transport::enrollment::RefreshError>>,
    ) -> Vec<std::time::Duration> {
        let attempts = refresh_attempts(outcomes, &Default::default()).await;
        attempts
            .windows(2)
            .map(|pair| pair[1].0 - pair[0].0)
            .collect()
    }

    /// Runs refresh_loop over scripted outcomes with paused time and returns,
    /// for each attempt, when it ran and the credential status (refused,
    /// generation) it found.
    async fn refresh_attempts(
        outcomes: Vec<Result<std::time::Duration, agent_transport::enrollment::RefreshError>>,
        credentials: &agent_transport::CredentialStatus,
    ) -> Vec<(tokio::time::Instant, bool, u64)> {
        let cancel = CancellationToken::new();
        let script = std::sync::Mutex::new(std::collections::VecDeque::from(outcomes));
        let attempts = std::sync::Mutex::new(Vec::new());
        refresh_loop(
            || {
                attempts.lock().unwrap().push((
                    tokio::time::Instant::now(),
                    credentials.is_refused(),
                    credentials.generation(),
                ));
                let next = script.lock().unwrap().pop_front();
                if next.is_none() {
                    cancel.cancel();
                }
                let outcome = next.unwrap_or(Ok(std::time::Duration::from_secs(1)));
                async move { outcome }
            },
            "agent",
            credentials,
            cancel.clone(),
            agent_transport::retry::REFUSAL_CURVE,
            agent_transport::retry::FAILURE_CURVE,
        )
        .await;
        attempts.into_inner().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_rejected_for_the_host_clock_is_one_error_and_no_refusal() {
        // HU285 review N1: a host clock out of the ingestor's window is not a
        // refusal. The credentials stay as they were, so an expired token
        // still buffers to disk; the refresh retries on the failure curve
        // and logs one ERROR until it is accepted again.
        use agent_transport::enrollment::RefreshError;
        let (logs, _guard) = test_logs::capture();
        let credentials = agent_transport::CredentialStatus::default();
        let outcomes = vec![
            Err(RefreshError::ClockSkew(-120)),
            Err(RefreshError::ClockSkew(-121)),
            Err(RefreshError::ClockSkew(-119)),
            Ok(std::time::Duration::from_secs(60)),
        ];
        let attempts = refresh_attempts(outcomes, &credentials).await;
        assert!(
            attempts.iter().all(|(_, refused, _)| !refused),
            "the clock must not mark the credentials as refused"
        );
        let gaps: Vec<_> = attempts.windows(2).map(|w| w[1].0 - w[0].0).collect();
        for (gap, base) in gaps.iter().zip([30u64, 60, 120]) {
            let base = std::time::Duration::from_secs(base);
            assert!(
                *gap >= base.mul_f64(0.8) && *gap <= base.mul_f64(1.2),
                "{gaps:?}"
            );
        }
        let errors = logs.agent_at("ERROR");
        assert_eq!(errors.len(), 1, "one ERROR for the clock: {errors:?}");
        assert!(errors[0].contains("NTP"), "{errors:?}");
        assert_eq!(
            logs.agent_at("WARN").len(),
            2,
            "a WARN per attempt after it"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_refresh_tells_the_transport_and_the_channel_what_it_learned() {
        // HU285 review I1 and I4: a refused refresh marks the credentials as
        // refused; an accepted one clears that and bumps the generation.
        use agent_transport::enrollment::RefreshError;
        let credentials = agent_transport::CredentialStatus::default();
        let outcomes = vec![
            Err(RefreshError::Refused("agent is not active".into())),
            Err(RefreshError::Failed(anyhow::anyhow!("network down"))),
            Ok(std::time::Duration::from_secs(60)),
            Err(RefreshError::Refused("agent is not active".into())),
            Ok(std::time::Duration::from_secs(60)),
        ];
        let seen: Vec<(bool, u64)> = refresh_attempts(outcomes, &credentials)
            .await
            .into_iter()
            .map(|(_, refused, generation)| (refused, generation))
            .collect();
        // Before each attempt: what the previous ones left.
        assert_eq!(
            seen,
            [
                (false, 0),
                (true, 0),
                (true, 0),
                (false, 1),
                (true, 1),
                (false, 2)
            ]
        );
    }

    /// Whether `gap` is `base` seconds +-20%.
    fn around(gap: std::time::Duration, base: u64) -> bool {
        let base = std::time::Duration::from_secs(base);
        gap >= base.mul_f64(0.8) && gap <= base.mul_f64(1.2) + std::time::Duration::from_millis(1)
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_refresh_backs_off_to_fifteen_minutes_and_starts_over_after_acceptance() {
        // HU285 AC9.
        use agent_transport::enrollment::RefreshError;
        let (logs, _guard) = test_logs::capture();
        let refused = || Err(RefreshError::Refused("agent is not active".into()));
        let mut outcomes: Vec<_> = (0..8).map(|_| refused()).collect();
        outcomes.push(Ok(std::time::Duration::from_secs(45 * 60)));
        outcomes.push(refused());
        let gaps = refresh_gaps(outcomes).await;
        for (i, base) in [30, 60, 120, 240, 480, 900, 900, 900]
            .into_iter()
            .enumerate()
        {
            assert!(
                around(gaps[i], base),
                "attempt {} after {:?}, expected {base}s",
                i + 1,
                gaps[i]
            );
        }
        assert_eq!(gaps[8], std::time::Duration::from_secs(45 * 60));
        assert!(around(gaps[9], 30), "a new refusal waited {:?}", gaps[9]);
        let errors = logs.agent_at("ERROR");
        assert_eq!(errors.len(), 2, "one ERROR per refusal: {errors:?}");
        assert!(errors[0].contains("agent is not active"), "{errors:?}");
        let warns = logs.agent_at("WARN");
        assert_eq!(warns.len(), 7, "{warns:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_refresh_backs_off_to_two_minutes() {
        // HU285 AC10.
        let (logs, _guard) = test_logs::capture();
        let outcomes = (0..5)
            .map(|_| {
                Err(agent_transport::enrollment::RefreshError::Failed(
                    anyhow::anyhow!("token refresh endpoint returned 401 Unauthorized"),
                ))
            })
            .collect();
        let gaps = refresh_gaps(outcomes).await;
        for (i, base) in [30, 60, 120, 120, 120].into_iter().enumerate() {
            assert!(
                around(gaps[i], base),
                "attempt {} after {:?}, expected {base}s",
                i + 1,
                gaps[i]
            );
        }
        let errors = logs.agent_at("ERROR");
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(logs.agent_at("WARN").len(), 5);
    }

    /// Runs refresh_loop over `outcomes` on a paused runtime of this thread.
    fn refresh_on_this_thread(
        outcomes: Vec<Result<std::time::Duration, agent_transport::enrollment::RefreshError>>,
    ) {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("runtime")
            .block_on(refresh_gaps(outcomes));
    }

    #[test]
    fn a_capture_keeps_the_errors_another_thread_reached_first() {
        // HU300 AC2 (probe A of the HU292 review): tracing caches, for the
        // whole process, whether a callsite is enabled. A thread without a
        // capture that reaches the refresh ERROR first must not hide it from
        // the capture of this thread, which gets its own events only.
        use agent_transport::enrollment::RefreshError;
        fn refused_twice() -> Vec<Result<std::time::Duration, RefreshError>> {
            vec![
                Err(RefreshError::Refused("agent is not active".into())),
                Ok(std::time::Duration::from_secs(60)),
                Err(RefreshError::Refused("agent is not active".into())),
            ]
        }
        let (logs, _guard) = test_logs::capture();
        std::thread::spawn(|| refresh_on_this_thread(refused_twice()))
            .join()
            .expect("other thread");
        refresh_on_this_thread(refused_twice());
        let errors = logs.agent_at("ERROR");
        assert_eq!(errors.len(), 2, "the ERRORs of this thread: {errors:?}");
    }

    #[test]
    fn a_reload_on_another_thread_keeps_the_capture_of_this_one() {
        // HU300 AC3 (probe B of the HU292 review): every reload of a level
        // recomputes the interest of every callsite, as apply() does through
        // its handle. A reload on another thread, of a subscriber it never
        // installed, must not turn off what this capture already receives.
        use agent_transport::enrollment::RefreshError;
        fn failed() -> Vec<Result<std::time::Duration, RefreshError>> {
            (0..5)
                .map(|_| {
                    Err(RefreshError::Failed(anyhow::anyhow!(
                        "token refresh endpoint returned 401 Unauthorized"
                    )))
                })
                .collect()
        }
        let (logs, _guard) = test_logs::capture();
        refresh_on_this_thread(failed());
        let warns = logs.agent_at("WARN");
        assert_eq!(warns.len(), 5, "{warns:?}");
        std::thread::spawn(|| {
            use tracing_subscriber::prelude::*;
            let (filter, handle) =
                tracing_subscriber::reload::Layer::new(tracing_subscriber::EnvFilter::new("info"));
            let _subscriber = tracing_subscriber::registry().with(filter);
            set_log_level(&handle, "debug").expect("reload");
        })
        .join()
        .expect("other thread");
        refresh_on_this_thread(failed());
        let warns = logs.agent_at("WARN");
        assert_eq!(warns.len(), 10, "{warns:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_agent_never_enrolls_again_while_running() {
        // HU285 SAC2 (T3): an hour of refused refreshes sends nothing to
        // /v1/enroll after the boot, and the refresh loop keeps running.
        let directory = test_network::Directory::new();
        let certificate = rcgen::Certificate::from_params(rcgen::CertificateParams::default())
            .unwrap()
            .serialize_pem()
            .unwrap();
        let paths = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = paths.clone();
        let server = test_network::http(move |request| {
            let path = request.uri().path().to_string();
            seen.lock().unwrap().push(path.clone());
            if path == "/v1/enroll" {
                let response = serde_json::json!({"ca_cert_pem":certificate,
                    "agent_cert_pem":certificate, "expires_at":"future",
                    "agent_jwt":"enrolled-token"});
                (200, serde_json::to_vec(&response).unwrap())
            } else {
                (403, br#"{"error":"agent is not active"}"#.to_vec())
            }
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
        let cancel = CancellationToken::new();
        let task = tokio::spawn(run_token_refresh(
            endpoint,
            directory.0.to_str().unwrap().into(),
            "synthetic-key".into(),
            "agent".into(),
            token.clone(),
            Default::default(),
            cancel.clone(),
        ));
        tokio::time::sleep(std::time::Duration::from_secs(65 * 60)).await;
        assert!(!task.is_finished(), "the refresh loop stopped");
        let paths = paths.lock().unwrap().clone();
        assert_eq!(
            paths.iter().filter(|path| *path == "/v1/enroll").count(),
            1,
            "enrolled again while running: {paths:?}"
        );
        // At 0, 30 s, 1.5, 3.5, 7.5, 15.5, 30.5, 45.5 and 60.5 min (+-20%).
        let refreshes = paths
            .iter()
            .filter(|path| *path == "/v1/token/refresh")
            .count();
        assert!(
            (7..=11).contains(&refreshes),
            "{refreshes} refresh attempts in 65 min"
        );
        cancel.cancel();
        task.await.unwrap();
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
            Default::default(),
            cancel.clone(),
        ));
        wait_for(|| token.read().unwrap().as_deref() == Some("refreshed-token")).await;
        cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    /// Whether `condition` holds within 10 s.
    async fn eventually(mut condition: impl FnMut() -> bool) -> bool {
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while !condition() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }

    /// One SubmitBatch the scripted ingestor received.
    struct Call {
        /// Position among the calls of its kind (live or replay), from 0.
        index: usize,
        /// A disk replay: its envelopes are marked buffered.
        replay: bool,
        envelopes: usize,
    }

    /// An ingestor that answers each SubmitBatch as its script says, and
    /// records when each live call arrived and how many replays it got.
    struct Scripted {
        server: test_network::Server,
        live: Arc<std::sync::Mutex<Vec<std::time::Instant>>>,
        replays: Arc<AtomicUsize>,
    }

    impl Scripted {
        fn live_calls(&self) -> Vec<std::time::Instant> {
            self.live.lock().unwrap().clone()
        }
    }

    async fn scripted(
        script: impl Fn(&Call) -> test_network::Reply + Send + Sync + 'static,
    ) -> Scripted {
        let live = Arc::new(std::sync::Mutex::new(Vec::new()));
        let replays = Arc::new(AtomicUsize::new(0));
        let (seen, replayed) = (live.clone(), replays.clone());
        let server = test_network::grpc_reply(move |request| {
            let batch = SubmitBatchRequest::decode(&request.body()[5..]).unwrap();
            let replay = batch.envelopes.iter().any(|e| e.buffered);
            let index = if replay {
                replayed.fetch_add(1, Ordering::SeqCst)
            } else {
                let mut seen = seen.lock().unwrap();
                seen.push(std::time::Instant::now());
                seen.len() - 1
            };
            script(&Call {
                index,
                replay,
                envelopes: batch.envelopes.len(),
            })
        })
        .await;
        Scripted {
            server,
            live,
            replays,
        }
    }

    const REPLACED: &str = "agent was replaced by a newer registration on the same host";

    /// The ingestor's auth check failing: a status without a message body.
    fn refuse(status: u32) -> test_network::Reply {
        test_network::Reply::TrailersOnly {
            status,
            message: REPLACED.into(),
        }
    }

    fn accept(call: &Call) -> test_network::Reply {
        test_network::Reply::Grpc {
            status: 0,
            message: String::new(),
            payload: SubmitBatchResponse {
                accepted: call.envelopes as u32,
                rejected: 0,
                errors: vec![],
            }
            .encode_to_vec(),
        }
    }

    /// A short probe curve, so the loop tests run in seconds. The real one
    /// is checked in refusal_probes_follow_the_curve_and_start_over_after_acceptance.
    fn curve(initial_ms: u64, max_ms: u64) -> agent_transport::retry::BackoffCurve {
        agent_transport::retry::BackoffCurve {
            initial: std::time::Duration::from_millis(initial_ms),
            max: std::time::Duration::from_millis(max_ms),
        }
    }

    #[test]
    fn refusal_probes_follow_the_curve_and_start_over_after_acceptance() {
        // HU285 AC3 with the real curve, AC6 (same wait) and D8 (logs).
        let (logs, _guard) = test_logs::capture();
        let agent_state = state();
        let mut refusal = TransportRefusal::new(
            agent_transport::retry::REFUSAL_CURVE,
            "agent",
            Default::default(),
        );
        let start = tokio::time::Instant::now();
        assert!(refusal.admits(start) && !refusal.is_refused());
        // The next probe falls in [-20%, +20%] of `base` seconds after `now`.
        let probe = |refusal: &TransportRefusal, now: tokio::time::Instant, base: u64| {
            let base = std::time::Duration::from_secs(base);
            let early = now + base.mul_f64(0.8) - std::time::Duration::from_secs(1);
            let late = now + base.mul_f64(1.2) + std::time::Duration::from_millis(1);
            assert!(!refusal.admits(early), "probe before {base:?} -20%");
            assert!(refusal.admits(late), "no probe by {base:?} +20%");
            late
        };
        // A probe refused after waiting 60 s or more is checked again 65 s
        // later, before the wait doubles: the ingestor may have answered
        // from a stale cache entry (review I2).
        enum Next {
            Curve(u64),
            Recheck,
        }
        use Next::{Curve, Recheck};
        let mut now = start;
        refusal.refused(
            now,
            refusal.outgoing(now),
            "PermissionDenied",
            REPLACED,
            3,
            &agent_state,
        );
        assert!(refusal.is_refused());
        for next in [
            Curve(30),
            Curve(60),
            Recheck,
            Curve(120),
            Recheck,
            Curve(240),
            Recheck,
            Curve(480),
            Recheck,
            Curve(900),
            Recheck,
        ] {
            now = match next {
                Curve(base) => probe(&refusal, now, base),
                Recheck => {
                    let recheck = std::time::Duration::from_secs(65);
                    let early = now + recheck - std::time::Duration::from_millis(1);
                    assert!(!refusal.admits(early), "recheck before 65 s");
                    assert!(refusal.admits(now + recheck), "no recheck at 65 s");
                    now + recheck
                }
            };
            refusal.refused(
                now,
                refusal.outgoing(now),
                "PermissionDenied",
                REPLACED,
                1,
                &agent_state,
            );
        }
        // A due probe that fails for another reason keeps the wait (AC6).
        let due = refusal.refusal.as_ref().unwrap().next_probe;
        refusal.failed(due, refusal.outgoing(due));
        now = probe(&refusal, due, 900);
        refusal.drop_batch(5, &agent_state);
        refusal.accepted(now);
        assert!(!refusal.is_refused() && refusal.admits(now));
        assert_eq!(agent_state.envelopes_refused.load(Ordering::Relaxed), 19);
        // A new refusal starts over at 30 s.
        refusal.refused(
            now,
            refusal.outgoing(now),
            "Unauthenticated",
            "token expired",
            2,
            &agent_state,
        );
        probe(&refusal, now, 30);
        assert_eq!(agent_state.envelopes_refused.load(Ordering::Relaxed), 21);
        // An accepted token refresh lets the next batch go as a probe at
        // once; a refused one waits again (review I1).
        let soon = now + std::time::Duration::from_secs(1);
        assert!(!refusal.admits(soon));
        refusal.credentials.renewed();
        assert!(
            refusal.admits(soon),
            "an accepted refresh must release a probe"
        );
        refusal.refused(
            soon,
            refusal.outgoing(soon),
            "PermissionDenied",
            REPLACED,
            0,
            &agent_state,
        );
        assert!(!refusal.admits(soon + std::time::Duration::from_secs(1)));
        // The probe the refresh released fails for another reason: it
        // waits the same interval, not every batch after it (AC6).
        refusal.credentials.renewed();
        assert!(refusal.admits(soon));
        refusal.failed(soon, refusal.outgoing(soon));
        assert!(
            !refusal.admits(soon + std::time::Duration::from_secs(1)),
            "a failed probe released by a refresh must wait like any other"
        );
        let errors = logs.agent_at("ERROR");
        assert_eq!(errors.len(), 2, "one ERROR per refusal: {errors:?}");
        assert!(errors[0].contains("PermissionDenied") && errors[0].contains(REPLACED));
        assert_eq!(
            logs.agent_at("WARN").len(),
            12,
            "one WARN per refused probe"
        );
        let infos = logs.agent_at("INFO");
        assert_eq!(infos.len(), 1, "{infos:?}");
        assert!(infos[0].contains("dropped=19"), "{infos:?}");
    }

    #[test]
    fn the_transport_tells_the_channel_while_it_is_refused() {
        // HU285 review Q5a: a revoked API key answers 401 on the refresh, so
        // the refresh never marks the credentials. The transport is refused
        // by PermissionDenied; the command channel must know it.
        let agent_state = state();
        let mut refusal = TransportRefusal::new(
            agent_transport::retry::REFUSAL_CURVE,
            "agent",
            Default::default(),
        );
        let credentials = refusal.credentials.clone();
        let now = tokio::time::Instant::now();
        assert!(!credentials.is_transport_refused());
        refusal.refused(
            now,
            refusal.outgoing(now),
            "PermissionDenied",
            "API key revoked",
            1,
            &agent_state,
        );
        assert!(credentials.is_transport_refused(), "refusal not shared");
        let due = refusal.refusal.as_ref().unwrap().next_probe;
        refusal.failed(due, refusal.outgoing(due));
        assert!(
            credentials.is_transport_refused(),
            "a failed probe ended it"
        );
        refusal.accepted(due);
        assert!(!credentials.is_transport_refused(), "acceptance not shared");
        assert!(!credentials.is_refused(), "the refresh's flag is its own");
    }

    #[tokio::test(start_paused = true)]
    async fn a_released_probe_that_fails_keeps_the_probe_already_scheduled() {
        // HU285 review N2: at the ceiling, a refresh accepted a minute before
        // the next probe releases one; it times out. The scheduled probe
        // stays where it was, instead of moving a whole wait away.
        let agent_state = state();
        let mut refusal = TransportRefusal::new(
            agent_transport::retry::REFUSAL_CURVE,
            "agent",
            Default::default(),
        );
        let now = tokio::time::Instant::now();
        refusal.refused(
            now,
            refusal.outgoing(now),
            "PermissionDenied",
            REPLACED,
            1,
            &agent_state,
        );
        // Probes refused until the wait reaches the ceiling (15 min +-20%).
        while refusal.refusal.as_ref().unwrap().wait < std::time::Duration::from_secs(600) {
            let due = refusal.refusal.as_ref().unwrap().next_probe;
            tokio::time::advance(due - tokio::time::Instant::now()).await;
            let now = tokio::time::Instant::now();
            refusal.refused(
                now,
                refusal.outgoing(now),
                "PermissionDenied",
                REPLACED,
                1,
                &agent_state,
            );
        }
        let scheduled = refusal.refusal.as_ref().unwrap().next_probe;
        let minute_before = scheduled - std::time::Duration::from_secs(60);
        tokio::time::advance(minute_before - tokio::time::Instant::now()).await;
        refusal.credentials.renewed();
        let released = tokio::time::Instant::now();
        assert!(refusal.admits(released));
        let sent = refusal.outgoing(released);
        assert!(!sent.due, "a released probe is not the due one");
        tokio::time::advance(std::time::Duration::from_secs(10)).await;
        refusal.failed(tokio::time::Instant::now(), sent);
        assert_eq!(
            refusal.refusal.as_ref().unwrap().next_probe,
            scheduled,
            "the failed released probe moved the scheduled one"
        );
        assert!(
            !refusal.admits(tokio::time::Instant::now()),
            "the release is spent"
        );
        assert!(refusal.admits(scheduled));
    }

    #[test]
    fn an_answer_to_the_old_token_does_not_spend_a_newer_release() {
        // HU285 review N3: the probe left with the old token, and a refresh
        // was accepted while it was out. Its answer, refused or failed, is
        // about the old token: the new one still gets a probe at once.
        let agent_state = state();
        let mut refusal = TransportRefusal::new(
            agent_transport::retry::REFUSAL_CURVE,
            "agent",
            Default::default(),
        );
        let start = tokio::time::Instant::now();
        refusal.refused(
            start,
            refusal.outgoing(start),
            "PermissionDenied",
            REPLACED,
            1,
            &agent_state,
        );
        let due = refusal.refusal.as_ref().unwrap().next_probe;
        let sent = refusal.outgoing(due);
        refusal.credentials.renewed();
        refusal.refused(
            due,
            sent,
            "Unauthenticated",
            "token expired",
            1,
            &agent_state,
        );
        assert!(
            refusal.admits(due),
            "a refusal of the old token spent the release of the new one"
        );
        let sent = refusal.outgoing(due);
        refusal.credentials.renewed();
        refusal.failed(due, sent);
        assert!(
            refusal.admits(due),
            "a failure of the old token spent the release of the new one"
        );
        // Answered with the current token, the release is spent.
        refusal.failed(due, refusal.outgoing(due));
        assert!(!refusal.admits(due));
    }

    #[tokio::test]
    async fn after_a_refused_refresh_unauthenticated_is_a_refusal_too() {
        // HU285 review I4: with the refresh refused and the JWT expired, the
        // ingestor answers Unauthenticated; outside the refusal mode that
        // went to disk and to the replay for good.
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        let ingestor = scripted(|_| test_network::Reply::Http(401)).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(10);
        for _ in 0..3 {
            tx.send(vec![envelope()]).await.unwrap();
        }
        let cancel = CancellationToken::new();
        let agent_state = state();
        let transport_config = transport(&ingestor.server.address);
        transport_config.credentials.mark_refused();
        let task = tokio::spawn({
            let (config, cancel, agent_state) =
                (config.clone(), cancel.clone(), agent_state.clone());
            async move {
                run_transport_with(
                    &mut rx,
                    transport_config,
                    config,
                    cancel,
                    agent_state,
                    curve(30_000, 60_000),
                )
                .await
            }
        });
        let handled = eventually(|| {
            agent_state.envelopes_refused.load(Ordering::Relaxed)
                + agent_state.envelopes_failed.load(Ordering::Relaxed)
                == 3
        })
        .await;
        drop(tx);
        cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        assert!(handled, "the 3 batches were not handled");
        assert_eq!(agent_state.envelopes_refused.load(Ordering::Relaxed), 3);
        assert_eq!(agent_state.envelopes_failed.load(Ordering::Relaxed), 0);
        assert_eq!(ingestor.live_calls().len(), 1);
        assert!(DiskBuffer::new(&config)
            .unwrap()
            .peek(10)
            .unwrap()
            .envelopes
            .is_empty());
    }

    #[tokio::test]
    async fn an_accepted_refresh_releases_a_probe_at_once() {
        // HU285 review I1: after a reactivation, the refresh and the probe
        // each waited their own curve, up to twice the 15 min ceiling.
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        let accepting = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let open = accepting.clone();
        let ingestor = scripted(move |call| {
            if open.load(Ordering::SeqCst) {
                accept(call)
            } else {
                refuse(7)
            }
        })
        .await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(10);
        let cancel = CancellationToken::new();
        let agent_state = state();
        let transport_config = transport(&ingestor.server.address);
        let credentials = transport_config.credentials.clone();
        let task = tokio::spawn({
            let (config, cancel, agent_state) =
                (config.clone(), cancel.clone(), agent_state.clone());
            async move {
                run_transport_with(
                    &mut rx,
                    transport_config,
                    config,
                    cancel,
                    agent_state,
                    curve(30_000, 60_000),
                )
                .await
            }
        });
        tx.send(vec![envelope()]).await.unwrap();
        assert!(eventually(|| agent_state.envelopes_refused.load(Ordering::Relaxed) == 1).await);
        // Refused: the next batch waits for the probe, 30 s away.
        tx.send(vec![envelope()]).await.unwrap();
        assert!(eventually(|| agent_state.envelopes_refused.load(Ordering::Relaxed) == 2).await);
        assert_eq!(ingestor.live_calls().len(), 1);
        // The agent is reactivated and the refresh is accepted.
        accepting.store(true, Ordering::SeqCst);
        credentials.renewed();
        tx.send(vec![envelope()]).await.unwrap();
        let sent = eventually(|| agent_state.envelopes_sent.load(Ordering::Relaxed) == 1).await;
        drop(tx);
        cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            sent,
            "the batch after an accepted refresh waited for the probe"
        );
        assert_eq!(ingestor.live_calls().len(), 2);
    }

    #[tokio::test]
    async fn refused_batches_are_dropped_and_logged_once_until_a_probe_is_accepted() {
        // HU285 AC1 and AC2.
        let (logs, _guard) = test_logs::capture();
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        let accepting = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let open = accepting.clone();
        let ingestor = scripted(move |call| {
            if open.load(Ordering::SeqCst) {
                accept(call)
            } else {
                refuse(7)
            }
        })
        .await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(100);
        let cancel = CancellationToken::new();
        let agent_state = state();
        let task = tokio::spawn({
            let endpoint = ingestor.server.address.clone();
            let (config, cancel, agent_state) =
                (config.clone(), cancel.clone(), agent_state.clone());
            async move {
                run_transport_with(
                    &mut rx,
                    transport(&endpoint),
                    config,
                    cancel,
                    agent_state,
                    curve(1000, 2000),
                )
                .await
            }
        });
        for _ in 0..20 {
            tx.send(vec![envelope()]).await.unwrap();
        }
        let settled = eventually(|| {
            tx.capacity() == tx.max_capacity()
                && agent_state.envelopes_refused.load(Ordering::Relaxed)
                    + agent_state.envelopes_failed.load(Ordering::Relaxed)
                    == 20
        })
        .await;
        assert!(settled, "the 20 batches were not handled");
        assert_eq!(agent_state.envelopes_refused.load(Ordering::Relaxed), 20);
        assert_eq!(agent_state.envelopes_failed.load(Ordering::Relaxed), 0);
        assert_eq!(agent_state.buffer_used_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(
            ingestor.live_calls().len(),
            1,
            "the other batches wait for the probe"
        );
        let errors = logs.agent_at("ERROR");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].contains("PermissionDenied") && errors[0].contains(REPLACED),
            "{errors:?}"
        );
        let warns = logs.agent_at("WARN");
        assert!(warns.is_empty(), "{warns:?}");

        accepting.store(true, Ordering::SeqCst);
        let mut resumed = false;
        for _ in 0..50 {
            tx.send(vec![envelope()]).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            if agent_state.envelopes_sent.load(Ordering::Relaxed) > 0 {
                resumed = true;
                break;
            }
        }
        assert!(resumed, "no probe was accepted");
        let back: Vec<String> = logs
            .at("INFO")
            .into_iter()
            .filter(|line| line.contains("accepts this agent again"))
            .collect();
        assert_eq!(back.len(), 1, "{back:?}");
        assert!(back[0].contains("dropped="), "{back:?}");
        assert_eq!(logs.agent_at("ERROR").len(), 1);
        let warns = logs.agent_at("WARN");
        assert!(warns.is_empty(), "{warns:?}");
        drop(tx);
        cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        assert!(DiskBuffer::new(&config)
            .unwrap()
            .peek(100)
            .unwrap()
            .envelopes
            .is_empty());
    }

    #[tokio::test]
    async fn probes_back_off_and_unauthenticated_counts_as_a_refusal_only_during_one() {
        // HU285 AC3 (short curve), AC5 and AC6. No usable disk buffer: the
        // gaps measure the probes, not fsync or a replay (review M6d).
        let directory = test_network::Directory::new();
        let mut config = buffer(&directory);
        std::fs::write(directory.0.join("blocked"), "file").unwrap();
        config.path = directory.0.join("blocked/buffer").to_str().unwrap().into();
        let ingestor = scripted(|call| {
            if call.replay {
                return accept(call);
            }
            match call.index {
                // Kong refusing an expired JWT: HTTP 401, Unauthenticated.
                0 | 3 => test_network::Reply::Http(401),
                1 | 2 | 6 => refuse(7),
                4 => test_network::Reply::Grpc {
                    status: 14,
                    message: String::new(),
                    payload: vec![],
                },
                _ => accept(call),
            }
        })
        .await;
        let short = curve(1000, 4000);
        let (tx, mut rx) = tokio::sync::mpsc::channel(100);
        let cancel = CancellationToken::new();
        let agent_state = state();
        let task = tokio::spawn({
            let endpoint = ingestor.server.address.clone();
            let (config, cancel, agent_state) =
                (config.clone(), cancel.clone(), agent_state.clone());
            async move {
                run_transport_with(
                    &mut rx,
                    transport(&endpoint),
                    config,
                    cancel,
                    agent_state,
                    short,
                )
                .await
            }
        });
        let mut fed = 0u64;
        let started = std::time::Instant::now();
        while ingestor.live_calls().len() < 8
            && started.elapsed() < std::time::Duration::from_secs(30)
        {
            tx.send(vec![envelope()]).await.unwrap();
            fed += 1;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(eventually(|| tx.capacity() == tx.max_capacity()).await);
        drop(tx);
        cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        let calls = ingestor.live_calls();
        assert!(calls.len() >= 8, "{} live calls", calls.len());
        let mut expected = agent_transport::retry::Backoff::new(short, "agent");
        let (first, second, third) = (
            expected.next_wait(),
            expected.next_wait(),
            expected.next_wait(),
        );
        // None: the next batch goes at once. Some: the wait of the probe.
        let waits = [
            // 401 outside a refusal: to disk, no refusal.
            None,
            // PermissionDenied: refusal mode.
            Some(first),
            Some(second),
            // 401 during the refusal is a refusal: the wait doubles.
            Some(third),
            // Unavailable during the refusal: to disk, same wait.
            Some(third),
            // Accepted: out of the refusal.
            None,
            // A new refusal starts over.
            Some(first),
        ];
        for (i, wait) in waits.iter().enumerate() {
            let gap = calls[i + 1] - calls[i];
            // The floor shows no probe went early; the ceiling, only that
            // none was lost (review M6d).
            let expected = match wait {
                None => gap < std::time::Duration::from_millis(700),
                Some(wait) => {
                    gap + std::time::Duration::from_millis(20) >= *wait
                        && gap <= *wait + std::time::Duration::from_secs(8)
                }
            };
            assert!(
                expected,
                "call {} came {gap:?} after call {i}, expected {wait:?}",
                i + 1
            );
        }
        assert_eq!(
            agent_state.envelopes_failed.load(Ordering::Relaxed),
            2,
            "the 401 outside the refusal and the Unavailable probe go to disk"
        );
        let accepted = calls.len() as u64 - 6;
        assert_eq!(
            agent_state.envelopes_refused.load(Ordering::Relaxed),
            fed - accepted - 2
        );
    }

    #[tokio::test]
    async fn a_refusal_pauses_the_replay_which_probes_on_its_own_without_live_batches() {
        // HU285 AC4 and review M1: the refusal starts in the replay and no
        // live batch comes. The replay waits for the probe time, does not
        // drop the record, and is itself the probe that ends the refusal.
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        DiskBuffer::new(&config)
            .unwrap()
            .write(&[envelope()])
            .unwrap();
        let accepting = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let delivered = Arc::new(AtomicUsize::new(0));
        let (open, replayed) = (accepting.clone(), delivered.clone());
        let ingestor = scripted(move |call| {
            if !open.load(Ordering::SeqCst) {
                return refuse(7);
            }
            if call.replay {
                replayed.fetch_add(call.envelopes, Ordering::SeqCst);
            }
            accept(call)
        })
        .await;
        // The first probe comes about 5.5 s after the refusal (6 s with this
        // agent's jitter), after the replay tick at 5 s.
        let slow = curve(6000, 12000);
        let first_probe = agent_transport::retry::Backoff::new(slow, "agent").next_wait();
        assert!(first_probe > std::time::Duration::from_millis(5300));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<Envelope>>(10);
        let cancel = CancellationToken::new();
        let agent_state = state();
        let task = tokio::spawn({
            let endpoint = ingestor.server.address.clone();
            let (config, cancel, agent_state) =
                (config.clone(), cancel.clone(), agent_state.clone());
            async move {
                run_transport_with(
                    &mut rx,
                    transport(&endpoint),
                    config,
                    cancel,
                    agent_state,
                    slow,
                )
                .await
            }
        });
        assert!(
            eventually(|| ingestor.replays.load(Ordering::SeqCst) == 1).await,
            "no replay at startup"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5200)).await;
        assert_eq!(
            ingestor.replays.load(Ordering::SeqCst),
            1,
            "the replay ran again before the probe time"
        );
        accepting.store(true, Ordering::SeqCst);
        let recovered = eventually(|| delivered.load(Ordering::SeqCst) == 1).await;
        drop(tx);
        cancel.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(30), task)
            .await
            .unwrap()
            .unwrap();
        assert!(
            recovered,
            "the replay never probed: the refusal did not end"
        );
        assert_eq!(ingestor.live_calls().len(), 0);
        assert_eq!(agent_state.envelopes_refused.load(Ordering::Relaxed), 0);
        assert!(DiskBuffer::new(&config)
            .unwrap()
            .peek(10)
            .unwrap()
            .envelopes
            .is_empty());
    }

    #[tokio::test]
    async fn the_shutdown_drain_drops_refused_batches_without_sending_the_rest() {
        // HU285 AC8.
        let directory = test_network::Directory::new();
        let config = buffer(&directory);
        let ingestor = scripted(|_| refuse(7)).await;
        let (tx, mut rx) = tokio::sync::mpsc::channel(10);
        for _ in 0..3 {
            tx.send(vec![envelope()]).await.unwrap();
        }
        drop(tx);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let agent_state = state();
        let started = std::time::Instant::now();
        run_transport_with(
            &mut rx,
            transport(&ingestor.server.address),
            config.clone(),
            cancel,
            agent_state.clone(),
            curve(1000, 2000),
        )
        .await;
        assert!(started.elapsed() < std::time::Duration::from_secs(6));
        assert_eq!(
            ingestor.live_calls().len(),
            1,
            "batches were sent after the refusal"
        );
        assert_eq!(agent_state.envelopes_refused.load(Ordering::Relaxed), 3);
        assert_eq!(agent_state.envelopes_failed.load(Ordering::Relaxed), 0);
        assert!(DiskBuffer::new(&config)
            .unwrap()
            .peek(10)
            .unwrap()
            .envelopes
            .is_empty());
    }
}
