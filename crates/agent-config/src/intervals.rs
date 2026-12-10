//! Allowed `interval_seconds` per collector (HU286 D2).
//!
//! Local and cheap collectors may run every second. Collectors that scan a
//! lot or query another system (the kube-apiserver, a monitored database)
//! never run faster than their code default: a config edit must not turn the
//! agent into a load generator. The maximums keep the contracts of whoever
//! consumes the data (the health monitor's 90 s heartbeat TTL, the OTLP
//! buffer drained once per pass) and catch typos.

use crate::{CollectorLocalConfig, ConfigError, ConfigResult};

const HOUR: u32 = 3600;
const DAY: u32 = 86_400;

/// Inclusive range of seconds a collector may run at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntervalRange {
    pub min: u32,
    pub max: u32,
}

impl IntervalRange {
    pub fn contains(&self, seconds: u32) -> bool {
        (self.min..=self.max).contains(&seconds)
    }
}

/// The range for a collector name. Unknown names (never built, HU280) only
/// get a sanity range.
pub fn interval_range(name: &str) -> IntervalRange {
    let (min, max) = match name {
        // Local reads of /proc or of the agent itself.
        "cpu" | "memory" | "network" | "disk" | "self_metrics" => (1, HOUR),
        // Every pass re-reads each file whole: the maximum bounds latency
        // and the size of a pass.
        "logs" => (1, 60),
        // Only drains the 10,000-envelope OTLP buffer; a slower drain would
        // make the receivers refuse data, and the volume does not change.
        "otel" => (1, 1),
        // The health monitor expires the key after 90 s (3 beats of 30 s).
        "heartbeat" => (10, 30),
        // Scans every process, with redaction.
        "process" => (10, HOUR),
        // Ports and file integrity; any change needs a restart (HU280 D10).
        "security" => (15, 300),
        // Lists on the kube-apiserver, multiplied by the DaemonSet's nodes.
        "kubernetes" => (15, 300),
        // Scan and parse certificate directories, list system packages.
        "certs" | "inventory" => (HOUR, DAY),
        // Query the monitored service.
        "docker" | "redis" => (10, HOUR),
        "postgres" | "mongodb" | "mysql" | "nginx" => (15, HOUR),
        "kafka" => (30, HOUR),
        _ => (1, DAY),
    };
    IntervalRange { min, max }
}

/// Check the interval of every enabled entry. Absent means the collector's
/// own default. Errors name the entry by position and give the range, never
/// the name written in the config or the value: they are logged on every
/// rejected reload (HU280 SAC2).
pub fn validate_intervals(collectors: &[CollectorLocalConfig]) -> ConfigResult<()> {
    for (i, entry) in collectors.iter().enumerate() {
        let Some(seconds) = entry.interval_seconds.filter(|_| entry.enabled) else {
            continue;
        };
        let range = interval_range(&entry.name);
        if !range.contains(seconds) {
            return Err(ConfigError::Validation(format!(
                "collectors[{i}] interval_seconds out of range [{}, {}]",
                range.min, range.max
            )));
        }
    }
    Ok(())
}
