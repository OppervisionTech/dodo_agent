use crate::{ConfigError, ConfigResult, LocalAgentConfig};
use sha2::{Digest, Sha256};
use tracing::info;

/// Parse a configuration from YAML text, without validation.
///
/// The options keep the behaviour of the parser used before HU279
/// (`serde_yaml` 0.9), so a config that loaded before still loads: an empty
/// or null value is `""` in a string field and an empty section falls back to
/// its defaults, the last duplicate key wins, `<<` is an ordinary (ignored)
/// key and only `true`/`false` are booleans. Errors give line and column but
/// no snippet of the file, which may hold secrets next to the bad line.
pub fn parse_yaml(contents: &str) -> ConfigResult<LocalAgentConfig> {
    use serde_saphyr::options::{DuplicateKeyPolicy, MergeKeyPolicy};
    let options = serde_saphyr::options! {
        null_as_string: true,
        duplicate_keys: DuplicateKeyPolicy::PassThrough,
        merge_keys: MergeKeyPolicy::AsOrdinary,
        strict_booleans: true,
        allow_numeric_underscores: false,
        with_snippet: false,
    };
    Ok(serde_saphyr::from_str_with_options(contents, options)?)
}

/// Load configuration from a YAML file, without environment overrides.
pub fn load_from_file(path: &str) -> ConfigResult<LocalAgentConfig> {
    let config = read_settings(path)?;
    validate(&config)?;
    info!(path = path, "configuration loaded from file");
    Ok(config)
}

/// Read and parse a present config file. A file without any setting (empty,
/// only comments or document markers, or `{}`) is an error: a present file
/// must never start the agent on the built-in defaults by accident (HU280 D6;
/// the defaults pointed at staging then and point at production now).
fn read_settings(path: &str) -> ConfigResult<LocalAgentConfig> {
    let contents = std::fs::read_to_string(path)?;
    if !has_settings(&contents) {
        return Err(ConfigError::Validation(format!(
            "{path} has no settings; remove the file to run with the defaults"
        )));
    }
    parse_yaml(&contents)
}

/// True when the file holds at least one top-level setting. The text check
/// catches empty files, comments and document markers; the parsed check
/// catches what only looks like content (`{} # c`, `%YAML 1.2`, `!!map {}`).
/// A document that does not parse counts as content, so `parse_yaml` reports
/// the error with its position.
fn has_settings(contents: &str) -> bool {
    has_text_content(contents)
        && !matches!(
            serde_saphyr::from_str::<serde_json::Value>(contents),
            Ok(serde_json::Value::Object(ref map)) if map.is_empty()
        )
        && !matches!(
            serde_saphyr::from_str::<serde_json::Value>(contents),
            Ok(serde_json::Value::Null)
        )
}

fn has_text_content(contents: &str) -> bool {
    let mut content = String::new();
    for line in contents.trim_start_matches('\u{feff}').lines() {
        let mut line = line.trim();
        if let Some(rest) = line.strip_prefix("---") {
            line = rest.trim();
        }
        if line.is_empty() || line == "..." || line.starts_with('#') {
            continue;
        }
        content.push_str(line);
    }
    let compact: String = content.split_whitespace().collect();
    !(compact.is_empty() || compact == "{}")
}

/// `std::env::var` as an override lookup.
pub fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// The `DODO_*` environment overrides, applied the same way at boot and on
/// reload (HU280 D4).
pub fn apply_env_overrides(config: &mut LocalAgentConfig, var: impl Fn(&str) -> Option<String>) {
    if let Some(address) = var("DODO_ENDPOINT") {
        config.endpoint.address = address;
    }
    if let Some(endpoint) = var("DODO_ENROLLMENT_ENDPOINT") {
        config.enrollment_endpoint = endpoint;
    }
    if let Some(env) = var("DODO_ENV") {
        config.env = Some(env);
    }
    if let Some(version) = var("DODO_VERSION") {
        config.version = Some(version);
    }
}

/// A present config file plus the environment overrides, validated: the
/// config the agent runs with. Boot and the watcher both build it this way,
/// so an unchanged file hashes the same in both.
pub fn load_effective(
    path: &str,
    var: impl Fn(&str) -> Option<String>,
) -> ConfigResult<LocalAgentConfig> {
    let mut config = read_settings(path)?;
    apply_env_overrides(&mut config, var);
    validate(&config)?;
    Ok(config)
}

/// Missing files may use defaults plus explicit environment overrides. A present
/// malformed or empty file is always an error; it must never start in another
/// environment.
pub fn load_or_default(path: &str) -> ConfigResult<LocalAgentConfig> {
    load_or_default_with(path, env_var)
}

/// [`load_or_default`] with an explicit override lookup.
pub fn load_or_default_with(
    path: &str,
    var: impl Fn(&str) -> Option<String>,
) -> ConfigResult<LocalAgentConfig> {
    match load_effective(path, &var) {
        Err(ConfigError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut config = LocalAgentConfig::default();
            apply_env_overrides(&mut config, &var);
            validate(&config)?;
            Ok(config)
        }
        Ok(config) => {
            info!(path = path, "configuration loaded from file");
            Ok(config)
        }
        Err(e) => Err(e),
    }
}

/// Validate configuration values.
pub fn validate(config: &LocalAgentConfig) -> ConfigResult<()> {
    let address = &config.endpoint.address;
    let authority = address
        .strip_prefix("https://")
        .or_else(|| address.strip_prefix("http://"))
        .unwrap_or(address);
    if address.contains("://") {
        return Err(ConfigError::Validation(
            "endpoint.address is host:port; configure TLS with tls.enabled".into(),
        ));
    }
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('@')
        || authority.chars().any(char::is_whitespace)
    {
        return Err(ConfigError::Validation(
            "endpoint.address must be host:port".into(),
        ));
    }
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| ConfigError::Validation("endpoint.address must include a port".into()))?;
    if host.is_empty() || port.parse::<u16>().ok().filter(|p| *p > 0).is_none() {
        return Err(ConfigError::Validation(
            "endpoint.address must be host:port with a valid port".into(),
        ));
    }
    let loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    if (!config.tls.enabled || address.starts_with("http://")) && !loopback {
        return Err(ConfigError::Validation(
            "plaintext upstream is only permitted on loopback".into(),
        ));
    }
    if config.tls.enabled && !config.tls.verify_server {
        return Err(ConfigError::Validation(
            "TLS server verification cannot be disabled".into(),
        ));
    }
    if !config.enrollment_endpoint.is_empty()
        && (!config.enrollment_endpoint.starts_with("https://")
            || config.enrollment_endpoint.contains('@')
            || config.enrollment_endpoint.chars().any(char::is_whitespace))
    {
        return Err(ConfigError::Validation(
            "enrollment_endpoint must be an explicit HTTPS URL".into(),
        ));
    }
    if !config.enrollment_endpoint.is_empty() {
        let directory = std::path::Path::new(&config.tls.client_cert_path).parent();
        for (path, name) in [
            (&config.tls.ca_cert_path, "ca.pem"),
            (&config.tls.client_cert_path, "agent.pem"),
            (&config.tls.client_key_path, "agent-key.pem"),
        ] {
            let path = std::path::Path::new(path);
            if !path.is_absolute()
                || path.parent() != directory
                || path.file_name().and_then(|name| name.to_str()) != Some(name)
            {
                return Err(ConfigError::Validation("auto-enrollment certificate paths must share one absolute directory and canonical filenames ca.pem, agent.pem, agent-key.pem".into()));
            }
        }
    }
    // Collector intervals: range per collector, errors by position (HU286 D2).
    crate::intervals::validate_intervals(&config.collectors)?;

    // Validate buffer
    if config.buffer.max_size_bytes < 1024 * 1024 {
        return Err(ConfigError::Validation(
            "buffer.max_size_bytes must be >= 1MB".to_string(),
        ));
    }

    if config.buffer.flush_interval_ms == 0 {
        return Err(ConfigError::Validation(
            "buffer.flush_interval_ms must be > 0".to_string(),
        ));
    }

    if config.buffer.max_batch_size == 0 {
        return Err(ConfigError::Validation(
            "buffer.max_batch_size must be > 0".to_string(),
        ));
    }

    // Validate endpoint
    if config.endpoint.timeout_ms == 0 {
        return Err(ConfigError::Validation(
            "endpoint.timeout_ms must be > 0".to_string(),
        ));
    }

    // Validate logging
    let valid_levels = ["debug", "info", "warn", "error"];
    if !valid_levels.contains(&config.logging.level.as_str()) {
        return Err(ConfigError::Validation(format!(
            "logging.level must be one of: {:?}",
            valid_levels
        )));
    }

    // Validate redaction patterns (check they compile)
    for (i, pattern) in config.redaction_patterns.iter().enumerate() {
        if regex::Regex::new(pattern).is_err() {
            return Err(ConfigError::Validation(format!(
                "redaction_patterns[{i}] is not a valid regex"
            )));
        }
    }

    Ok(())
}

/// Compute SHA256 hash of the config (for change detection; sent on heartbeats).
///
/// Hashes canonical JSON (object keys sorted), so `HashMap` iteration order
/// (labels, collector parameters) cannot change the hash between processes,
/// and the hash does not depend on the YAML library. The keys are sorted
/// explicitly: the agent binary builds serde_json with `preserve_order`
/// (through mongodb -> bson), where `Value` keeps insertion order.
pub fn config_hash(config: &LocalAgentConfig) -> ConfigResult<String> {
    hash_value(config)
}

/// SHA-256 of the canonical JSON of `value`. A value that does not serialize
/// is an error, never hashed as if it were empty (HU280 D5).
pub fn hash_value<T: serde::Serialize>(value: &T) -> ConfigResult<String> {
    let mut json = serde_json::to_value(value)
        .map_err(|e| ConfigError::Validation(format!("config does not serialize: {e}")))?;
    json.sort_all_objects();
    let mut hasher = Sha256::new();
    hasher.update(json.to_string().as_bytes());
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_errors_never_quote_config_values() {
        // HU280 SAC2: validate() messages are logged on every rejected reload
        // and printed at boot, so they name fields by position, not by value.
        let config = LocalAgentConfig {
            redaction_patterns: vec!["ok".into(), "s3cr3t-pattern(".into()],
            ..Default::default()
        };
        let message = validate(&config).expect_err("invalid regex").to_string();
        assert!(!message.contains("s3cr3t"), "{message}");
        assert!(message.contains("redaction_patterns[1]"), "{message}");
        let mut config = LocalAgentConfig::default();
        config.collectors[0].name = "s3cr3t-name".into();
        config.collectors[0].enabled = true;
        config.collectors[0].interval_seconds = Some(0);
        let message = validate(&config).expect_err("zero interval").to_string();
        assert!(!message.contains("s3cr3t"), "{message}");
        assert!(message.contains("collectors[0]"), "{message}");
    }

    #[test]
    fn unsafe_addresses_state_layout_and_invalid_runtime_limits_fail_validation() {
        type InvalidCase = (&'static str, fn(&mut LocalAgentConfig));
        let cases: [InvalidCase; 14] = [
            ("empty address", |c| c.endpoint.address = String::new()),
            ("URL instead of authority", |c| {
                c.endpoint.address = "https://localhost:443".into()
            }),
            ("path in authority", |c| {
                c.endpoint.address = "localhost:443/path".into()
            }),
            ("invalid port", |c| {
                c.endpoint.address = "localhost:0".into()
            }),
            ("empty host", |c| c.endpoint.address = ":443".into()),
            ("credentials in enrollment URL", |c| {
                c.enrollment_endpoint = "https://user@example.test/v1/enroll".into()
            }),
            ("noncanonical certificate layout", |c| {
                c.enrollment_endpoint = "https://example.test/v1/enroll".into();
                c.tls.client_key_path = "relative/key.pem".into();
            }),
            ("zero enabled collector interval", |c| {
                c.collectors[0].interval_seconds = Some(0)
            }),
            ("undersized buffer", |c| c.buffer.max_size_bytes = 1),
            ("zero flush interval", |c| c.buffer.flush_interval_ms = 0),
            ("zero batch size", |c| c.buffer.max_batch_size = 0),
            ("zero upstream timeout", |c| c.endpoint.timeout_ms = 0),
            ("invalid log level", |c| c.logging.level = "invalid".into()),
            ("invalid redaction regex", |c| {
                c.redaction_patterns = vec!["[".into()]
            }),
        ];
        for (label, mutate) in cases {
            let mut config = LocalAgentConfig::default();
            mutate(&mut config);
            assert!(validate(&config).is_err(), "{label}");
        }
        let mut config = LocalAgentConfig::default();
        config.endpoint.address = "[::1]:65535".into();
        config.tls.enabled = false;
        config.buffer.max_size_bytes = 1024 * 1024;
        config.buffer.flush_interval_ms = 1;
        config.buffer.max_batch_size = 1;
        validate(&config).unwrap();
        let before = config_hash(&config).expect("hash");
        assert_eq!(before.len(), 64);
        assert_eq!(config_hash(&config).expect("hash"), before);
        config.logging.level = "debug".into();
        assert_ne!(config_hash(&config).expect("hash"), before);
    }
    #[test]
    fn config_hash_is_sha256_of_canonical_json() {
        // HU279 (D5): the hash no longer depends on the YAML library.
        let mut config = LocalAgentConfig::default();
        config.labels.insert("zeta".into(), "1".into());
        config.labels.insert("alpha".into(), "2".into());
        let mut canonical = serde_json::to_value(&config).expect("json");
        canonical.sort_all_objects();
        let canonical = canonical.to_string();
        assert!(canonical.find("\"alpha\"") < canonical.find("\"zeta\""));
        let expected = format!("{:x}", Sha256::digest(canonical.as_bytes()));
        assert_eq!(config_hash(&config).expect("hash"), expected);
    }
    #[test]
    fn config_hash_ignores_hashmap_iteration_order() {
        // Each HashMap gets its own RandomState, so two maps holding the same
        // 24 labels iterate in different orders (a repeat of one of 24! orders
        // is not a realistic flake). That order must not leak into the hash,
        // which is sent on every heartbeat.
        let labels: Vec<(String, String)> = (0..24)
            .map(|i| (format!("label-{i:02}"), i.to_string()))
            .collect();
        let mut a = LocalAgentConfig::default();
        let mut b = LocalAgentConfig::default();
        a.labels.extend(labels.iter().cloned());
        b.labels.extend(labels.iter().rev().cloned());
        assert_eq!(
            config_hash(&a).expect("hash"),
            config_hash(&b).expect("hash")
        );
    }
    #[test]
    fn config_hash_of_the_staging_config_is_pinned() {
        // Golden value: a change to the hash format shows up here. Keys are
        // sorted, so it holds with and without serde_json's preserve_order.
        // HU286 D1 changed it on purpose: entries without interval_seconds
        // no longer serialize a 0.
        let config = parse_yaml(include_str!("../tests/fixtures/staging-agent.yaml"))
            .expect("staging config");
        assert_eq!(
            config_hash(&config).expect("hash"),
            "943a7420543f65a887c8ab7013530a5819a9a96c02accac39ebd5cfbb005870f"
        );
    }
    #[test]
    fn malformed_existing_config_never_falls_back() {
        let path = std::env::temp_dir().join(format!("dodo-bad-{}.yaml", std::process::id()));
        std::fs::write(&path, "collectors: {docker: true}").expect("fixture");
        assert!(load_or_default(path.to_str().expect("path")).is_err());
        std::fs::remove_file(path).expect("cleanup");
    }
    /// A config file in a fresh temporary directory, removed on drop.
    struct TempConfig(std::path::PathBuf);
    impl TempConfig {
        fn new(contents: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("dodo-cfg-{}", uuid_like()));
            std::fs::create_dir_all(&dir).expect("temp dir");
            let path = dir.join("agent.yaml");
            std::fs::write(&path, contents).expect("write config");
            Self(path)
        }
        fn path(&self) -> &str {
            self.0.to_str().expect("path")
        }
    }
    impl Drop for TempConfig {
        fn drop(&mut self) {
            if let Some(dir) = self.0.parent() {
                let _ = std::fs::remove_dir_all(dir);
            }
        }
    }
    fn uuid_like() -> String {
        format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        )
    }
    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn boot_and_reload_hash_the_same_effective_config() {
        // HU280 (D4, AC3): with DODO_* overrides, the hash at boot and the one
        // the watcher computes from the unchanged file must match.
        let file = TempConfig::new("logging:\n  level: info\n");
        let env = |name: &str| match name {
            "DODO_ENV" => Some("production".to_string()),
            "DODO_ENDPOINT" => Some("127.0.0.1:4317".to_string()),
            _ => None,
        };
        let boot = load_or_default_with(file.path(), env).expect("boot");
        let reload = load_effective(file.path(), env).expect("reload");
        assert_eq!(boot.env.as_deref(), Some("production"));
        assert_eq!(reload.endpoint.address, "127.0.0.1:4317");
        assert_eq!(
            config_hash(&boot).expect("hash"),
            config_hash(&reload).expect("hash")
        );
    }

    #[test]
    fn present_files_without_settings_are_errors() {
        // HU280 (D6, AC5): a present file with no settings must not start
        // the agent on the built-in defaults.
        for contents in [
            "",
            "\n\n",
            "# only comments\n",
            "{} # empty\n",
            "{ # c\n}\n",
            "%YAML 1.2\n---\n",
            "!!map {}\n",
            "... # end\n",
            "---\n",
            "--- # c\n...\n",
            "{}\n",
        ] {
            let file = TempConfig::new(contents);
            for result in [
                load_or_default_with(file.path(), no_env),
                load_effective(file.path(), no_env),
            ] {
                assert!(
                    matches!(result, Err(ConfigError::Validation(_))),
                    "{contents:?}: {result:?}"
                );
            }
        }
        // A missing file still means defaults plus overrides.
        let missing = std::env::temp_dir().join(format!("dodo-missing-{}.yaml", uuid_like()));
        let env = |name: &str| (name == "DODO_ENV").then(|| "dev".to_string());
        let config = load_or_default_with(missing.to_str().expect("path"), env).expect("defaults");
        assert_eq!(config.env.as_deref(), Some("dev"));
        // One real setting is enough.
        let file = TempConfig::new("---\n# comment\nlabels: {}\n");
        assert!(load_effective(file.path(), no_env).is_ok());
    }

    #[test]
    fn hash_reports_serialization_errors() {
        // HU280 (D5, AC6): never hash a value that does not serialize as if it
        // were empty.
        let unserializable: std::collections::HashMap<(u8, u8), u8> = [((1, 2), 3)].into();
        assert!(matches!(
            hash_value(&unserializable),
            Err(ConfigError::Validation(_))
        ));
        assert_eq!(
            hash_value(&LocalAgentConfig::default()).expect("hash"),
            config_hash(&LocalAgentConfig::default()).expect("hash")
        );
    }

    /// One collector entry at position 1, after a disabled entry whose
    /// interval is out of every range (disabled entries are not checked).
    fn one_collector(name: &str, interval: &str) -> String {
        format!(
            "collectors:\n  - name: cpu\n    enabled: false\n    interval_seconds: 99999\n  \
             - name: {name}\n    enabled: true\n{interval}    parameters:\n      dsn: \"s3cr3t-dsn\"\n"
        )
    }

    #[test]
    fn absent_or_null_interval_means_the_collector_default() {
        // HU286 D1, AC2: an enabled entry without interval_seconds used to
        // fail validation (absent read as 0). Absent, `~` and empty all mean
        // "the collector's own default", and the field stays out of the JSON
        // (and of the hash).
        for interval in ["", "    interval_seconds: ~\n", "    interval_seconds:\n"] {
            let config = parse_yaml(&one_collector("cpu", interval)).expect("parse");
            validate(&config).expect("absent interval is the default");
            let entry = serde_json::to_value(&config.collectors[1]).expect("json");
            assert!(
                entry.get("interval_seconds").is_none(),
                "{interval:?}: {entry}"
            );
        }
        // The built-in defaults (no config file) follow the code too.
        let defaults = serde_json::to_value(LocalAgentConfig::default().collectors).expect("json");
        assert!(
            !defaults.to_string().contains("interval_seconds"),
            "{defaults}"
        );
    }

    #[test]
    fn intervals_outside_the_collector_range_are_rejected_by_position() {
        // HU286 D2, AC3, SAC2, SAC4: each collector has a range; values
        // outside it are a validation error that names the position and the
        // range, never the collector name, the value or the parameters.
        let ranges: &[(&str, u32, u32)] = &[
            ("cpu", 1, 3600),
            ("memory", 1, 3600),
            ("network", 1, 3600),
            ("disk", 1, 3600),
            ("self_metrics", 1, 3600),
            ("logs", 1, 60),
            ("otel", 1, 1),
            ("heartbeat", 10, 30),
            ("process", 10, 3600),
            ("security", 15, 300),
            ("kubernetes", 15, 300),
            ("certs", 3600, 86400),
            ("inventory", 3600, 86400),
            ("docker", 10, 3600),
            ("redis", 10, 3600),
            ("postgres", 15, 3600),
            ("mongodb", 15, 3600),
            ("mysql", 15, 3600),
            ("nginx", 15, 3600),
            ("kafka", 30, 3600),
            ("unknown_collector", 1, 86400),
        ];
        let at = |seconds: u32| format!("    interval_seconds: {seconds}\n");
        for &(name, min, max) in ranges {
            for ok in [min, max] {
                let config = parse_yaml(&one_collector(name, &at(ok))).expect("parse");
                assert!(validate(&config).is_ok(), "{name} {ok} must be accepted");
            }
            for bad in [min - 1, max + 1] {
                let config = parse_yaml(&one_collector(name, &at(bad))).expect("parse");
                let message = validate(&config)
                    .expect_err(&format!("{name} {bad} must be rejected"))
                    .to_string();
                assert!(message.contains("collectors[1]"), "{name}: {message}");
                assert!(
                    message.contains(&format!("[{min}, {max}]")),
                    "{name}: {message}"
                );
                assert!(!message.contains(name), "{name}: {message}");
                assert!(!message.contains("s3cr3t"), "{name}: {message}");
                if bad > 1 && !format!("[{min}, {max}]").contains(&bad.to_string()) {
                    assert!(!message.contains(&bad.to_string()), "{name}: {message}");
                }
            }
        }
        // The largest u32 (136 years) is out of every range.
        let config = parse_yaml(&one_collector("cpu", &at(u32::MAX))).expect("parse");
        assert!(validate(&config).is_err());
    }

    #[test]
    fn remote_plaintext_and_unverified_tls_are_rejected() {
        let mut config = LocalAgentConfig::default();
        config.endpoint.address = "example.invalid:443".into();
        config.tls.enabled = false;
        assert!(validate(&config).is_err());
        config.tls.enabled = true;
        config.tls.verify_server = false;
        assert!(validate(&config).is_err());
        config.tls.verify_server = true;
        config.enrollment_endpoint = "http://example.invalid/v1/enroll".into();
        assert!(validate(&config).is_err());
    }
}
