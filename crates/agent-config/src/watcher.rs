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
                let (effective, applied, restart) =
                    classify_collectors(&current.collectors, &candidate.collectors);
                change.effective.collectors = effective;
                if applied {
                    change.applied.push(key);
                }
                change.needs_restart.extend(restart);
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

/// Collector parameters that name files or directories a collector reads or
/// writes.
const PATH_PARAMETERS: &[&str] = &["paths", "scan_paths", "monitored_files", "seen_ports_path"];

/// Split collector changes (HU280 D10). Needing a restart: any change to the
/// security collector (it guards file integrity and writes its port state),
/// and any change that makes a collector read new paths. Stopping a read
/// (disabling or removing the entry) applies at runtime. Returns the effective
/// entries (restart-only entries keep their running version), whether anything
/// applies, and the entries that wait for a restart (names only).
fn classify_collectors(
    current: &[crate::CollectorLocalConfig],
    candidate: &[crate::CollectorLocalConfig],
) -> (Vec<crate::CollectorLocalConfig>, bool, Vec<String>) {
    let current_keys = crate::collector_keys(current);
    let candidate_keys = crate::collector_keys(candidate);
    let old: std::collections::HashMap<&str, &crate::CollectorLocalConfig> = current_keys
        .iter()
        .map(String::as_str)
        .zip(current)
        .collect();
    let mut effective = Vec::new();
    let mut applied = false;
    let mut restart = Vec::new();
    for (key, entry) in candidate_keys.iter().zip(candidate) {
        let before = old.get(key.as_str()).copied();
        if before == Some(entry) {
            effective.push(entry.clone());
        } else if collector_needs_restart(&entry.name, before, Some(entry)) {
            restart.push(format!("collectors.{key}"));
            if let Some(before) = before {
                effective.push(before.clone());
            }
        } else {
            applied = true;
            effective.push(entry.clone());
        }
    }
    for (key, entry) in current_keys.iter().zip(current) {
        if candidate_keys.contains(key) {
            continue;
        }
        if collector_needs_restart(&entry.name, Some(entry), None) {
            restart.push(format!("collectors.{key}"));
            effective.push(entry.clone());
        } else {
            applied = true;
        }
    }
    restart.sort();
    (effective, applied, restart)
}

/// Whether going from `before` to `after` (different) needs a restart.
fn collector_needs_restart(
    name: &str,
    before: Option<&crate::CollectorLocalConfig>,
    after: Option<&crate::CollectorLocalConfig>,
) -> bool {
    if name == "security" {
        return true;
    }
    let (old, new) = (read_paths(before), read_paths(after));
    !new.is_empty() && new != old
}

/// The path parameters an entry reads, empty when it is disabled or absent.
fn read_paths(
    entry: Option<&crate::CollectorLocalConfig>,
) -> std::collections::BTreeMap<&'static str, &str> {
    let mut paths = std::collections::BTreeMap::new();
    if let Some(entry) = entry.filter(|e| e.enabled) {
        for key in PATH_PARAMETERS {
            if let Some(value) = entry.parameters.get(*key) {
                paths.insert(*key, value.as_str());
            }
        }
    }
    paths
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
    use crate::test_logs::{capture, capture_all_threads};

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            // The clock alone is not unique: tests start in parallel, and on
            // a 24 MHz counter (arm64) two of them can read the same tick and
            // share a file.
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "dodo-watcher-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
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
            interval_seconds: None,
            parameters: Default::default(),
        }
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

    fn with_param(name: &str, key: &str, value: &str) -> crate::CollectorLocalConfig {
        let mut entry = collector(name);
        entry.parameters.insert(key.into(), value.into());
        entry
    }

    fn base() -> LocalAgentConfig {
        LocalAgentConfig {
            collectors: vec![
                collector("cpu"),
                with_param("logs", "paths", "/var/log/app.log"),
                with_param("security", "monitored_files", "/etc/passwd"),
            ],
            ..Default::default()
        }
    }

    type Mutation = Box<dyn Fn(&mut LocalAgentConfig)>;

    #[test]
    fn new_paths_and_any_security_change_need_a_restart() {
        // HU280 D10: with hot reload, new paths would be read (as root in a
        // pod) and the security baseline could be reset within one poll.
        let current = base();
        let cases: Vec<(&str, Mutation, &str)> = vec![
            (
                "logs reads another path",
                Box::new(|c| {
                    c.collectors[1]
                        .parameters
                        .insert("paths".into(), "/etc/shadow".into());
                }),
                "collectors.logs#0",
            ),
            (
                "certs added with scan paths",
                Box::new(|c| {
                    c.collectors
                        .push(with_param("certs", "scan_paths", "/root"));
                }),
                "collectors.certs#0",
            ),
            (
                "security disabled",
                Box::new(|c| c.collectors[2].enabled = false),
                "collectors.security#0",
            ),
            (
                "security removed",
                Box::new(|c| {
                    c.collectors.remove(2);
                }),
                "collectors.security#0",
            ),
            (
                "security parameter",
                Box::new(|c| {
                    c.collectors[2]
                        .parameters
                        .insert("seen_ports_path".into(), "/etc/cron.d/x".into());
                }),
                "collectors.security#0",
            ),
        ];
        for (label, mutate, field) in cases {
            let mut candidate = current.clone();
            mutate(&mut candidate);
            let change = classify(&current, &candidate).expect("classify");
            assert_eq!(change.needs_restart, [field], "{label}");
            assert!(change.applied.is_empty(), "{label}: {:?}", change.applied);
            assert_eq!(change.effective.collectors, current.collectors, "{label}");
        }
    }

    #[test]
    fn an_interval_change_applies_except_on_security() {
        // HU286 D3, D8: an interval change is a runtime change for every
        // collector but security, which keeps needing a restart (HU280 D10).
        let current = base();
        let mut candidate = current.clone();
        candidate.collectors[0].interval_seconds = Some(30);
        candidate.collectors[1].interval_seconds = Some(5);
        let change = classify(&current, &candidate).expect("classify");
        assert_eq!(change.applied, ["collectors"]);
        assert!(change.needs_restart.is_empty());
        assert_eq!(change.effective.collectors, candidate.collectors);

        let mut candidate = current.clone();
        candidate.collectors[2].interval_seconds = Some(60);
        let change = classify(&current, &candidate).expect("classify");
        assert_eq!(change.needs_restart, ["collectors.security#0"]);
        assert!(change.applied.is_empty());
        assert_eq!(change.effective.collectors, current.collectors);
    }

    #[test]
    fn safe_collector_changes_still_apply_next_to_restart_only_ones() {
        let current = base();
        // Stop reading (disable logs) and a non-path parameter apply at runtime.
        let mut candidate = current.clone();
        candidate.collectors[1].enabled = false;
        candidate.collectors[0]
            .parameters
            .insert("extra".into(), "1".into());
        let change = classify(&current, &candidate).expect("classify");
        assert_eq!(change.applied, ["collectors"]);
        assert!(change.needs_restart.is_empty());
        assert_eq!(change.effective.collectors, candidate.collectors);

        // Mixed: cpu disabled applies, the security change waits for a restart.
        let mut candidate = current.clone();
        candidate.collectors[0].enabled = false;
        candidate.collectors[2].enabled = false;
        let change = classify(&current, &candidate).expect("classify");
        assert_eq!(change.applied, ["collectors"]);
        assert_eq!(change.needs_restart, ["collectors.security#0"]);
        assert!(!change.effective.collectors[0].enabled);
        assert_eq!(change.effective.collectors[2], current.collectors[2]);

        // A max_lines_per_sec change on logs is not a new path.
        let mut candidate = current.clone();
        candidate.collectors[1]
            .parameters
            .insert("max_lines_per_sec".into(), "10".into());
        let change = classify(&current, &candidate).expect("classify");
        assert_eq!(change.applied, ["collectors"]);
        assert!(change.needs_restart.is_empty());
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
        // HU286 SAC3: an interval outside its collector's range, too.
        let mut out_of_range = config.clone();
        out_of_range.collectors[1].interval_seconds = Some(86_400);
        for bad in [
            "collectors: {broken: true}".to_string(),
            serde_saphyr::to_string(&invalid).expect("yaml"),
            serde_saphyr::to_string(&out_of_range).expect("yaml"),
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

    #[tokio::test(start_paused = true)]
    async fn reload_logs_never_carry_config_values() {
        // HU280 SAC2: parameters can hold secrets; reload logs carry field
        // names and hashes only. HU300 D8: every log path of
        // check_for_changes runs and is checked, and a value logged at any
        // level is found: on this thread, on a std::thread or in a
        // spawn_blocking that has logged before the checks, and in a task of
        // this runtime even after a timer, since the time is paused and the
        // checks wait an hour of it. A thread nobody waits for can log after
        // the checks (HU300 SAC1).
        const MARKER: &str = "s3cr3t-value";
        let (everywhere, _everywhere) = capture_all_threads();
        let (logs, _guard) = capture();
        let file = Fixture::new();
        let config = LocalAgentConfig::default();
        let mut watcher = watcher(&file, config.clone());
        let (tx, rx) = tokio::sync::watch::channel(watcher.effective().clone());
        // Applied (INFO), next to a field that needs a restart (WARN).
        let mut changed = config.clone();
        let mut db = collector("postgres");
        db.parameters
            .insert("dsn".into(), format!("postgresql://u:{MARKER}@db/app"));
        changed.collectors.push(db);
        changed.endpoint.address = format!("{MARKER}.example.test:443");
        file.write(&changed);
        watcher.check_for_changes(&tx).await;
        // The same file again: "config unchanged" (DEBUG).
        watcher.check_for_changes(&tx).await;
        // Rejected as YAML, then by validation (WARN).
        let yaml = format!("collectors:\n  - name: db\n    interval_seconds: \"{MARKER}\"\n");
        file.write_raw(&yaml);
        watcher.check_for_changes(&tx).await;
        let mut invalid = changed.clone();
        invalid.logging.level = MARKER.into();
        file.write(&invalid);
        watcher.check_for_changes(&tx).await;
        // Applied with no receiver left (ERROR).
        drop(rx);
        let mut unsent = changed.clone();
        unsent.logging.level = "debug".into();
        file.write(&unsent);
        watcher.check_for_changes(&tx).await;
        // Canaries: the sink of all threads is armed, and a task that logs
        // after a timer gets its turn before the checks.
        std::thread::spawn(|| tracing::warn!(at = "thread", "hu300 watcher canary"))
            .join()
            .expect("canary thread");
        drop(tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            tracing::warn!(at = "timer", "hu300 watcher canary");
        }));
        tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        let canaries = everywhere.lines_with("hu300 watcher canary");
        assert_eq!(canaries.len(), 2, "{canaries:?}");

        // SAC5: a failure prints only the lines with the value.
        let leaked = everywhere.lines_with(MARKER);
        assert!(leaked.is_empty(), "a config value was logged: {leaked:?}");
        let leaked = logs.lines_with(MARKER);
        assert!(leaked.is_empty(), "a config value was logged: {leaked:?}");
        // SAC2: each expected event was seen, or the absence proves nothing.
        let text = logs.text();
        let seen = |level: &str, message: &str| -> Vec<String> {
            let lines = logs.at(level);
            lines.into_iter().filter(|l| l.contains(message)).collect()
        };
        let restart = seen("WARN", "need a restart");
        assert_eq!(restart.len(), 2, "{text}");
        assert!(restart[0].contains("endpoint.address"), "{text}");
        let applied = seen("INFO", "applying hot reload");
        assert_eq!(applied.len(), 2, "{text}");
        assert!(applied[0].contains("collectors"), "{text}");
        assert_eq!(seen("DEBUG", "config unchanged").len(), 1, "{text}");
        let rejected = seen("WARN", "config reload rejected");
        assert_eq!(rejected.len(), 2, "{text}");
        assert!(rejected[0].contains("invalid YAML at line"), "{text}");
        assert!(rejected[1].contains("logging.level"), "{text}");
        assert_eq!(
            seen("ERROR", "failed to send config update").len(),
            1,
            "{text}"
        );
    }

    #[test]
    fn loggable_never_returns_the_value() {
        // HU300 D9, SAC3: the only barrier between a parser error and the
        // log. No error of the current schema quotes a value, so the errors
        // here are built to quote one.
        use serde::de::Error as _;
        const MARKER: &str = "s3cr3t-value";
        let message = format!("invalid value \"{MARKER}\"");
        let quoting = ConfigError::Yaml(serde_saphyr::Error::custom(message));
        assert!(quoting.to_string().contains(MARKER), "{quoting}");
        assert_eq!(loggable(&quoting), "invalid YAML");

        // A type that quotes the value it refuses, read by the parser, which
        // adds the position.
        #[derive(Debug)]
        struct Quotes;
        impl<'de> serde::Deserialize<'de> for Quotes {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let value = String::deserialize(d)?;
                if value.contains(MARKER) {
                    return Err(D::Error::custom(format!("invalid value \"{value}\"")));
                }
                Ok(Quotes)
            }
        }
        let yaml = format!("first: 1\nsecond: {MARKER}\n");
        let parsed: Result<std::collections::BTreeMap<String, Quotes>, _> =
            serde_saphyr::from_str(&yaml);
        let error = parsed.expect_err("refused");
        let at = error.location().expect("a position");
        let quoting = ConfigError::Yaml(error);
        assert!(quoting.to_string().contains(MARKER), "{quoting}");
        assert_eq!(
            loggable(&quoting),
            format!("invalid YAML at line {}, column {}", at.line(), at.column())
        );
        assert_eq!(at.line(), 2);

        let unreadable = ConfigError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("/etc/{MARKER}/agent.yaml"),
        ));
        assert_eq!(
            loggable(&unreadable),
            "cannot read the config file: permission denied"
        );
    }
}
