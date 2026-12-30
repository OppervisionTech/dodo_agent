pub mod intervals;
pub mod loader;
pub mod merger;
pub mod watcher;

#[cfg(test)]
#[path = "../../../tests/support/logs.rs"]
mod test_logs;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum ConfigError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_saphyr::Error),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("config pull error: {0}")]
    Pull(String),
}

pub type ConfigResult<T> = Result<T, ConfigError>;

/// Local agent configuration (YAML).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LocalAgentConfig {
    #[serde(default = "default_endpoint")]
    pub endpoint: EndpointLocalConfig,
    #[serde(default)]
    pub tls: TlsLocalConfig,
    #[serde(default)]
    pub buffer: BufferLocalConfig,
    #[serde(default)]
    pub logging: LoggingLocalConfig,
    #[serde(default)]
    pub collectors: Vec<CollectorLocalConfig>,
    #[serde(default)]
    pub labels: std::collections::HashMap<String, String>,
    /// Deployment environment (e.g. "production"), sent as the `env` tag on
    /// traces, metrics and logs. `DODO_ENV` overrides it.
    #[serde(default)]
    pub env: Option<String>,
    /// Deployed version, sent as the `version` tag. `DODO_VERSION` overrides it.
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub redaction_patterns: Vec<String>,
    #[serde(default = "default_config_pull_interval")]
    pub config_pull_interval_seconds: u32,
    #[serde(default = "default_agent_id_path")]
    pub agent_id_path: String,
    /// HTTPS endpoint for agent certificate auto-enrollment on first boot.
    /// Set to empty string to disable enrollment (manual cert management).
    #[serde(default = "default_enrollment_endpoint")]
    pub enrollment_endpoint: String,
    /// Liveness/readiness HTTP endpoint (/healthz, /readyz).
    #[serde(default)]
    pub health: HealthLocalConfig,
}

/// Health probe server. Loopback by default; the Helm chart sets
/// `0.0.0.0:9090` so the kubelet can reach it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HealthLocalConfig {
    #[serde(default = "default_health_enabled")]
    pub enabled: bool,
    #[serde(default = "default_health_listen")]
    pub listen: String,
}

fn default_health_enabled() -> bool {
    true
}

fn default_health_listen() -> String {
    "127.0.0.1:9090".to_string()
}

impl Default for HealthLocalConfig {
    fn default() -> Self {
        Self {
            enabled: default_health_enabled(),
            listen: default_health_listen(),
        }
    }
}

/// Production enrollment endpoint: the default when a config omits the key.
/// `get.sh` and the `aegis-agent` Helm chart always write the key, so this
/// only matters for hand-written configs. It must stay equal to the
/// production pair in `get.sh` (`PRODUCTION_ENROLLMENT_ENDPOINT`); the
/// `production_defaults` test checks it. Staging is opt-in only, through an
/// explicit config or `DODO_ENROLLMENT_ENDPOINT`.
pub const PRODUCTION_ENROLLMENT_ENDPOINT: &str = "https://api.dodo.oppervision.com.br/v1/enroll";

/// Production gRPC ingest endpoint, the default `endpoint.address`. Same rule
/// as [`PRODUCTION_ENROLLMENT_ENDPOINT`] (`PRODUCTION_GRPC_ENDPOINT` in
/// `get.sh`).
pub const PRODUCTION_GRPC_ENDPOINT: &str = "ingest.dodo.oppervision.com.br:443";

fn default_enrollment_endpoint() -> String {
    PRODUCTION_ENROLLMENT_ENDPOINT.to_string()
}

fn default_endpoint() -> EndpointLocalConfig {
    EndpointLocalConfig::default()
}

fn default_config_pull_interval() -> u32 {
    60
}

fn default_agent_id_path() -> String {
    "/var/lib/aegis/agent_id".to_string()
}

impl Default for LocalAgentConfig {
    fn default() -> Self {
        Self {
            endpoint: EndpointLocalConfig::default(),
            tls: TlsLocalConfig::default(),
            buffer: BufferLocalConfig::default(),
            logging: LoggingLocalConfig::default(),
            collectors: default_collectors(),
            labels: std::collections::HashMap::new(),
            env: None,
            version: None,
            redaction_patterns: Vec::new(),
            config_pull_interval_seconds: 60,
            agent_id_path: default_agent_id_path(),
            enrollment_endpoint: default_enrollment_endpoint(),
            health: HealthLocalConfig::default(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct EndpointLocalConfig {
    #[serde(default = "default_address")]
    pub address: String,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default = "default_retry_max")]
    pub retry_max: u32,
    #[serde(default = "default_retry_backoff_ms")]
    pub retry_backoff_ms: u32,
}

fn default_address() -> String {
    PRODUCTION_GRPC_ENDPOINT.to_string()
}
fn default_timeout_ms() -> u32 {
    15000
}
fn default_retry_max() -> u32 {
    3
}
fn default_retry_backoff_ms() -> u32 {
    1000
}

impl Default for EndpointLocalConfig {
    fn default() -> Self {
        Self {
            address: default_address(),
            timeout_ms: default_timeout_ms(),
            retry_max: default_retry_max(),
            retry_backoff_ms: default_retry_backoff_ms(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TlsLocalConfig {
    #[serde(default = "bool_true")]
    pub enabled: bool,
    #[serde(default = "default_ca_cert_path")]
    pub ca_cert_path: String,
    #[serde(default = "default_client_cert_path")]
    pub client_cert_path: String,
    #[serde(default = "default_client_key_path")]
    pub client_key_path: String,
    #[serde(default = "bool_true")]
    pub verify_server: bool,
}

fn default_ca_cert_path() -> String {
    "/var/lib/aegis/certs/ca.pem".into()
}
fn default_client_cert_path() -> String {
    "/var/lib/aegis/certs/agent.pem".into()
}
fn default_client_key_path() -> String {
    "/var/lib/aegis/certs/agent-key.pem".into()
}

fn bool_true() -> bool {
    true
}

impl Default for TlsLocalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ca_cert_path: default_ca_cert_path(),
            client_cert_path: default_client_cert_path(),
            client_key_path: default_client_key_path(),
            verify_server: true,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BufferLocalConfig {
    #[serde(default = "default_buffer_path")]
    pub path: String,
    #[serde(default = "default_max_size_bytes")]
    pub max_size_bytes: u64,
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u32,
    #[serde(default = "default_max_batch_size")]
    pub max_batch_size: u32,
}

fn default_buffer_path() -> String {
    "/var/lib/aegis/buffer".to_string()
}
fn default_max_size_bytes() -> u64 {
    512 * 1024 * 1024
}
fn default_flush_interval_ms() -> u32 {
    5000
}
fn default_max_batch_size() -> u32 {
    200
}

impl Default for BufferLocalConfig {
    fn default() -> Self {
        Self {
            path: default_buffer_path(),
            max_size_bytes: default_max_size_bytes(),
            flush_interval_ms: default_flush_interval_ms(),
            max_batch_size: default_max_batch_size(),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LoggingLocalConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
    #[serde(default = "default_log_output")]
    pub output: String,
    #[serde(default)]
    pub file_path: String,
}

fn default_log_level() -> String {
    "info".to_string()
}
fn default_log_output() -> String {
    "stdout".to_string()
}

impl Default for LoggingLocalConfig {
    fn default() -> Self {
        Self {
            level: default_log_level(),
            output: default_log_output(),
            file_path: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CollectorLocalConfig {
    pub name: String,
    #[serde(default = "bool_true")]
    pub enabled: bool,
    /// Seconds between collection passes. Absent (or `~`) means the
    /// collector's own default; the range per collector is in
    /// [`intervals`] (HU286 D1, D2). Absent stays out of the JSON, and so
    /// out of the config hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_seconds: Option<u32>,
    #[serde(default)]
    pub parameters: std::collections::HashMap<String, String>,
}

/// The collectors run without a config file. Intervals are left to each
/// collector's own default (HU286 D1).
fn default_collectors() -> Vec<CollectorLocalConfig> {
    vec![
        CollectorLocalConfig {
            name: "otel".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "cpu".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "memory".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "disk".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "network".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "process".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "security".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "certs".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "logs".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "inventory".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "self_metrics".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "heartbeat".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "docker".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "postgres".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "mongodb".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "redis".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "nginx".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "mysql".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
        CollectorLocalConfig {
            name: "kafka".into(),
            enabled: true,
            interval_seconds: None,
            parameters: Default::default(),
        },
    ]
}

/// One key per collector entry: "name#n" for the n-th entry with that name.
/// The reload classification and the runtime use the same keys (HU280).
pub fn collector_keys(collectors: &[CollectorLocalConfig]) -> Vec<String> {
    let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    collectors
        .iter()
        .map(|c| {
            let index = seen.entry(c.name.as_str()).or_default();
            let key = format!("{}#{}", c.name, index);
            *index += 1;
            key
        })
        .collect()
}
