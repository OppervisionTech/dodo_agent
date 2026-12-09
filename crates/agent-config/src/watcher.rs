use crate::{loader, ConfigError, ConfigResult, LocalAgentConfig};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

/// The config the agent runs with, and its hash (sent on heartbeats).
#[derive(Debug, Clone)]
pub struct EffectiveConfig {
    pub config: LocalAgentConfig,
    pub hash: String,
}

/// What a new config file changes, split by whether it applies at runtime.
#[derive(Debug, Clone)]
pub struct ConfigChange {
    /// The current config with the runtime fields of the candidate applied.
    pub effective: LocalAgentConfig,
    /// Runtime fields that changed (applied): field names only, no values.
    pub applied: Vec<String>,
    /// Fields that changed but need a restart (not applied): names only.
    pub needs_restart: Vec<String>,
}

/// Split the difference between the running config and a candidate (HU280 D2).
/// Only collectors, `redaction_patterns` and `logging.level` apply at runtime;
/// every other field, including ones added later, needs a restart.
pub fn classify(
    current: &LocalAgentConfig,
    candidate: &LocalAgentConfig,
) -> ConfigResult<ConfigChange> {
    let to_json = |config: &LocalAgentConfig| {
        serde_json::to_value(config)
            .map_err(|e| ConfigError::Validation(format!("config does not serialize: {e}")))
    };
    let (old, new) = (to_json(current)?, to_json(candidate)?);
    let mut change = ConfigChange {
        effective: current.clone(),
        applied: Vec::new(),
        needs_restart: Vec::new(),
    };
    for key in sorted_keys(&old, &new) {
        let (before, after) = (&old[key.as_str()], &new[key.as_str()]);
        if before == after {
            continue;
        }
        match key.as_str() {
            "collectors" => {
                change.effective.collectors = candidate.collectors.clone();
                change.applied.push(key);
            }
            "redaction_patterns" => {
                change.effective.redaction_patterns = candidate.redaction_patterns.clone();
                change.applied.push(key);
            }
            // Sections with fixed fields are reported field by field; maps with
            // free-form keys (labels) only by name, since their keys are data.
            "endpoint" | "tls" | "buffer" | "logging" | "health" => {
                for sub in sorted_keys(before, after) {
                    if before[sub.as_str()] == after[sub.as_str()] {
                        continue;
                    }
                    let name = format!("{key}.{sub}");
                    if name == "logging.level" {
                        change.effective.logging.level = candidate.logging.level.clone();
                        change.applied.push(name);
                    } else {
                        change.needs_restart.push(name);
                    }
                }
            }
            _ => change.needs_restart.push(key),
        }
    }
    change.applied.sort();
    change.needs_restart.sort();
    Ok(change)
}

/// Keys of two JSON objects, sorted and without repeats.
fn sorted_keys(a: &serde_json::Value, b: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = [a, b]
        .iter()
        .filter_map(|v| v.as_object())
        .flat_map(|o| o.keys().cloned())
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// A config error safe to log: a YAML error keeps only its position, because
/// its message can quote the value it could not read (a secret, HU280 SAC2).
fn loggable(error: &ConfigError) -> String {
    match error {
        ConfigError::Yaml(e) => match e.location() {
            Some(at) => format!("invalid YAML at line {}, column {}", at.line(), at.column()),
            None => "invalid YAML".to_string(),
        },
        ConfigError::Io(e) => format!("cannot read the config file: {}", e.kind()),
        ConfigError::Validation(_) | ConfigError::Pull(_) => error.to_string(),
    }
}

/// Config watcher that polls the local config file for changes.
pub struct ConfigWatcher {
    local_config_path: String,
    poll_interval_seconds: u32,
    effective: EffectiveConfig,
    /// Hash of the last candidate read from the file, so a file whose only
    /// changes need a restart is reported once, not on every poll.
    seen_hash: String,
    env: fn(&str) -> Option<String>,
}

impl ConfigWatcher {
    /// `effective` is the config the agent booted with (file plus overrides).
    pub fn new(
        local_config_path: String,
        poll_interval_seconds: u32,
        effective: LocalAgentConfig,
    ) -> ConfigResult<Self> {
        let hash = loader::config_hash(&effective)?;
        Ok(Self {
            local_config_path,
            poll_interval_seconds,
            seen_hash: hash.clone(),
            effective: EffectiveConfig {
                config: effective,
                hash,
            },
            env: loader::env_var,
        })
    }

    /// Override lookup for the `DODO_*` variables (tests).
    pub fn with_env(mut self, env: fn(&str) -> Option<String>) -> Self {
        self.env = env;
        self
    }

    /// The config the agent runs with.
    pub fn effective(&self) -> &EffectiveConfig {
        &self.effective
    }

    /// Run the config watcher loop.
    /// Sends the new effective config through the channel when a runtime field changes.
    /// If poll_interval_seconds is 0, config pull is disabled and this returns when cancelled.
    pub async fn run(
        &mut self,
        config_tx: tokio::sync::watch::Sender<EffectiveConfig>,
        cancel_token: CancellationToken,
    ) {
        if self.poll_interval_seconds == 0 {
            debug!("config_pull_interval_seconds = 0, config watcher disabled");
            cancel_token.cancelled().await;
            return;
        }

        let mut interval = tokio::time::interval(std::time::Duration::from_secs(
            self.poll_interval_seconds as u64,
        ));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = cancel_token.cancelled() => {
                    info!("config watcher shutting down");
                    return;
                }
                _ = interval.tick() => {
                    self.check_for_changes(&config_tx).await;
                }
            }
        }
    }

    async fn check_for_changes(&mut self, config_tx: &tokio::sync::watch::Sender<EffectiveConfig>) {
        let candidate = match loader::load_effective(&self.local_config_path, self.env) {
            Ok(candidate) => candidate,
            Err(e) => {
                warn!(error = %loggable(&e), "config reload rejected, keeping the current config");
                return;
            }
        };
        let candidate_hash = match loader::config_hash(&candidate) {
            Ok(hash) => hash,
            Err(e) => {
                warn!(error = %loggable(&e), "config reload rejected, keeping the current config");
                return;
            }
        };
        if candidate_hash == self.seen_hash {
            debug!(hash = %self.effective.hash, "config unchanged");
            return;
        }
        self.seen_hash = candidate_hash;

        let change = match classify(&self.effective.config, &candidate) {
            Ok(change) => change,
            Err(e) => {
                warn!(error = %loggable(&e), "config reload rejected, keeping the current config");
                return;
            }
        };
        if !change.needs_restart.is_empty() {
            warn!(
                fields = ?change.needs_restart,
                "config fields changed that need a restart; not applied"
            );
        }
        if change.applied.is_empty() {
            return;
        }
        let hash = match loader::config_hash(&change.effective) {
            Ok(hash) => hash,
            Err(e) => {
                warn!(error = %loggable(&e), "config reload rejected, keeping the current config");
                return;
            }
        };
        info!(
            old_hash = %self.effective.hash,
            new_hash = %hash,
            fields = ?change.applied,
            "config change detected, applying hot reload"
        );
        self.effective = EffectiveConfig {
            config: change.effective,
            hash,
        };
        if config_tx.send(self.effective.clone()).is_err() {
            error!("failed to send config update — receivers dropped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "dodo-watcher-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            ));
            std::fs::create_dir_all(&dir).expect("temp dir");
            Self(dir.join("agent.yaml"))
        }
        fn path(&self) -> String {
            self.0.to_str().expect("path").to_string()
        }
        fn write(&self, config: &LocalAgentConfig) {
            std::fs::write(&self.0, serde_saphyr::to_string(config).expect("yaml")).expect("write");
        }
        fn write_raw(&self, contents: &str) {
            std::fs::write(&self.0, contents).expect("write");
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(dir) = self.0.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn collector(name: &str) -> crate::CollectorLocalConfig {
        crate::CollectorLocalConfig {
            name: name.into(),
            enabled: true,
            interval_seconds: 5,
            parameters: Default::default(),
        }
    }

    /// Captures everything the watcher logs while `f` runs.
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Logs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("logs").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
        type Writer = Logs;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    impl Logs {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("logs")).into_owned()
        }
    }
    fn capture() -> (Logs, tracing::subscriber::DefaultGuard) {
        let logs = Logs::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }

    /// Waits for the next published config; fails instead of hanging.
    async fn next_update(rx: &mut tokio::sync::watch::Receiver<EffectiveConfig>) {
        tokio::time::timeout(std::time::Duration::from_secs(2), rx.changed())
            .await
            .expect("an update within 2 s")
            .expect("channel open");
    }

    fn watcher(file: &Fixture, config: LocalAgentConfig) -> ConfigWatcher {
        file.write(&config);
        ConfigWatcher::new(file.path(), 1, config)
            .expect("watcher")
            .with_env(no_env)
    }

    #[test]
    fn classify_splits_runtime_and_restart_fields() {
        let current = LocalAgentConfig::default();
        let mut candidate = current.clone();
        candidate.collectors.push(collector("process"));
        candidate.redaction_patterns = vec!["token=\\S+".into()];
        candidate.logging.level = "debug".into();
        candidate.logging.file_path = "/tmp/agent.log".into();
        candidate.endpoint.address = "127.0.0.1:4317".into();
        candidate.tls.ca_cert_path = "/other/ca.pem".into();
        candidate.enrollment_endpoint = "https://other.example.test/v1/enroll".into();
        candidate.buffer.max_batch_size = 7;
        candidate.labels.insert("team".into(), "a".into());
        let change = classify(&current, &candidate).expect("classify");
        assert_eq!(
            change.applied,
            ["collectors", "logging.level", "redaction_patterns"]
        );
        assert_eq!(
            change.needs_restart,
            [
                "buffer.max_batch_size",
                "endpoint.address",
                "enrollment_endpoint",
                "labels",
                "logging.file_path",
                "tls.ca_cert_path"
            ]
        );
        // SAC1: connection and identity keep their running values.
        assert_eq!(change.effective.endpoint.address, current.endpoint.address);
        assert_eq!(change.effective.tls.ca_cert_path, current.tls.ca_cert_path);
        assert_eq!(
            change.effective.enrollment_endpoint,
            current.enrollment_endpoint
        );
        assert_eq!(
            change.effective.buffer.max_batch_size,
            current.buffer.max_batch_size
        );
        assert_eq!(
            change.effective.logging.file_path,
            current.logging.file_path
        );
        // The runtime fields come from the candidate.
        assert_eq!(change.effective.collectors, candidate.collectors);
        assert_eq!(
            change.effective.redaction_patterns,
            candidate.redaction_patterns
        );
        assert_eq!(change.effective.logging.level, "debug");
    }

    #[tokio::test]
    async fn watcher_only_publishes_valid_changes_and_stops_when_cancelled() {
        let file = Fixture::new();
        let mut config = LocalAgentConfig::default();
        let mut watcher = watcher(&file, config.clone());
        let initial = watcher.effective().hash.clone();
        let (tx, mut rx) = tokio::sync::watch::channel(watcher.effective().clone());
        watcher.check_for_changes(&tx).await;
        assert!(!rx.has_changed().expect("channel"));

        config.logging.level = "debug".into();
        file.write(&config);
        watcher.check_for_changes(&tx).await;
        next_update(&mut rx).await;
        let update = rx.borrow_and_update().clone();
        assert_eq!(update.config.logging.level, "debug");
        assert_ne!(update.hash, initial);
        assert_eq!(
            update.hash,
            loader::config_hash(&update.config).expect("hash")
        );

        // Invalid YAML, a value that fails validation, and an empty file are
        // all rejected and the running config stays (AC5).
        let valid = watcher.effective().hash.clone();
        let mut invalid = config.clone();
        invalid.buffer.max_size_bytes = 1;
        for bad in [
            "collectors: {broken: true}".to_string(),
            serde_saphyr::to_string(&invalid).expect("yaml"),
            String::new(),
            "# nothing\n".to_string(),
        ] {
            file.write_raw(&bad);
            watcher.check_for_changes(&tx).await;
            assert_eq!(watcher.effective().hash, valid, "{bad:?}");
            assert!(!rx.has_changed().expect("channel"), "{bad:?}");
        }

        file.write(&config);
        drop(rx);
        config.logging.level = "error".into();
        file.write(&config);
        watcher.check_for_changes(&tx).await;
        for interval in [0, 1] {
            let mut watcher = ConfigWatcher::new(file.path(), interval, config.clone())
                .expect("watcher")
                .with_env(no_env);
            let cancel = CancellationToken::new();
            cancel.cancel();
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                watcher.run(tx.clone(), cancel),
            )
            .await
            .expect("stops when cancelled");
        }
    }

    #[tokio::test]
    async fn restart_only_changes_are_never_applied() {
        // AC4, SAC1: a file that only changes connection, TLS, enrollment or
        // buffer settings publishes nothing and keeps the running config.
        let file = Fixture::new();
        let config = LocalAgentConfig::default();
        let mut watcher = watcher(&file, config.clone());
        let before = watcher.effective().clone();
        let (tx, rx) = tokio::sync::watch::channel(before.clone());
        let mut changed = config.clone();
        changed.endpoint.address = "127.0.0.1:4317".into();
        changed.tls.client_key_path = "/other/agent-key.pem".into();
        changed.tls.client_cert_path = "/other/agent.pem".into();
        changed.tls.ca_cert_path = "/other/ca.pem".into();
        changed.enrollment_endpoint = "https://other.example.test/v1/enroll".into();
        changed.buffer.max_batch_size = 7;
        file.write(&changed);
        let (logs, _guard) = capture();
        watcher.check_for_changes(&tx).await;
        watcher.check_for_changes(&tx).await;
        assert!(!rx.has_changed().expect("channel"));
        assert_eq!(watcher.effective().hash, before.hash);
        assert_eq!(
            watcher.effective().config.endpoint.address,
            config.endpoint.address
        );
        let text = logs.text();
        assert_eq!(text.matches("need a restart").count(), 1, "{text}");
        assert!(text.contains("endpoint.address"), "{text}");
    }

    #[tokio::test]
    async fn mixed_changes_apply_only_runtime_fields() {
        // D2, D3: the effective config takes the new collectors and keeps the
        // running endpoint, so its hash differs from the file's.
        let file = Fixture::new();
        let config = LocalAgentConfig::default();
        let mut watcher = watcher(&file, config.clone());
        let (tx, mut rx) = tokio::sync::watch::channel(watcher.effective().clone());
        let mut changed = config.clone();
        changed.collectors.push(collector("process"));
        changed.endpoint.address = "127.0.0.1:4317".into();
        file.write(&changed);
        watcher.check_for_changes(&tx).await;
        next_update(&mut rx).await;
        let update = rx.borrow_and_update().clone();
        assert_eq!(update.config.collectors, changed.collectors);
        assert_eq!(update.config.endpoint.address, config.endpoint.address);
        assert_ne!(update.hash, loader::config_hash(&changed).expect("hash"));
    }

    #[tokio::test]
    async fn environment_overrides_are_not_a_change() {
        // AC3: the boot config includes DODO_* overrides; the unchanged file
        // read with the same overrides is not a change.
        fn env(name: &str) -> Option<String> {
            (name == "DODO_ENV").then(|| "production".to_string())
        }
        let file = Fixture::new();
        file.write(&LocalAgentConfig::default());
        let boot = loader::load_or_default_with(&file.path(), env).expect("boot");
        let mut watcher = ConfigWatcher::new(file.path(), 1, boot)
            .expect("watcher")
            .with_env(env);
        let (tx, rx) = tokio::sync::watch::channel(watcher.effective().clone());
        watcher.check_for_changes(&tx).await;
        assert!(!rx.has_changed().expect("channel"));
    }

    #[tokio::test]
    async fn reload_logs_never_carry_config_values() {
        // SAC2: parameters can hold secrets; reload logs carry field names and
        // hashes only, for applied and for rejected configs.
        let file = Fixture::new();
        let config = LocalAgentConfig::default();
        let mut watcher = watcher(&file, config.clone());
        let (tx, _rx) = tokio::sync::watch::channel(watcher.effective().clone());
        let (logs, _guard) = capture();
        let mut changed = config.clone();
        let mut db = collector("postgres");
        db.parameters
            .insert("dsn".into(), "postgresql://u:s3cr3t-value@db/app".into());
        changed.collectors.push(db);
        changed.endpoint.address = "s3cr3t-host.example.test:443".into();
        file.write(&changed);
        watcher.check_for_changes(&tx).await;
        file.write_raw("collectors:\n  - name: db\n    interval_seconds: \"s3cr3t-value\"\n");
        watcher.check_for_changes(&tx).await;
        let text = logs.text();
        assert!(text.contains("collectors"), "{text}");
        assert!(text.contains("rejected"), "{text}");
        assert!(!text.contains("s3cr3t"), "{text}");
    }
}
