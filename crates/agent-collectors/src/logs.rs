//! Log collector — HU026.
//!
//! Tails configured log file paths and produces Log envelopes. Auto-detects
//! log format (JSON, logfmt, syslog, plaintext). Extracts trace_id and
//! span_id when present. Enforces rate limits and truncation.
//!
//! Interval: 1 second by default (streaming approximation via polling). The
//! line limit is per second of elapsed time, so it holds at any interval.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use agent_core::{Collector, CollectorError, Envelope, SignalType};
use agent_platform::Platform;
use tokio::sync::Mutex;

use crate::helpers::log_envelope;

/// Split an optional `service=` prefix off a configured path entry.
///
/// `postgresql=/var/log/pg/*.log` tags every line from matching files with
/// source `postgresql`, which the log worker stores as the service id. A
/// plain path keeps the file path as source.
fn split_service(entry: &str) -> (Option<&str>, &str) {
    match entry.split_once('=') {
        Some((svc, path)) if !svc.is_empty() && !svc.contains('/') => {
            (Some(svc.trim()), path.trim())
        }
        _ => (None, entry),
    }
}

/// Kubernetes metadata parsed from a kubelet pod log path.
///
/// Kubelet writes container logs to
/// `/var/log/pods/<namespace>_<pod>_<uid>/<container>/<restart>.log`; the
/// agent may see that tree under a host prefix such as `/host`.
#[derive(Debug, PartialEq, Eq)]
struct PodLogMeta<'a> {
    namespace: &'a str,
    pod: &'a str,
    container: &'a str,
}

fn pod_log_meta(path: &str) -> Option<PodLogMeta<'_>> {
    let (_, rest) = path.split_once("/var/log/pods/")?;
    let mut parts = rest.split('/');
    let dir = parts.next()?;
    let container = parts.next()?;
    let file = parts.next()?;
    if container.is_empty() || !file.ends_with(".log") || parts.next().is_some() {
        return None;
    }
    let (namespace, rest) = dir.split_once('_')?;
    let (pod, uid) = rest.rsplit_once('_')?;
    if namespace.is_empty() || pod.is_empty() || uid.is_empty() {
        return None;
    }
    Some(PodLogMeta {
        namespace,
        pod,
        container,
    })
}

/// Expand a list of paths (which may include glob patterns) to concrete
/// `(file path, source)` pairs.
/// Glob patterns use the standard `*`, `?`, `[abc]` syntax.
/// Non-glob paths are included as-is (missing files are silently skipped at read time).
fn expand_paths(entries: &[String]) -> Vec<(String, String)> {
    let mut result = Vec::new();
    for entry in entries {
        let (service, path) = split_service(entry);
        // Without an explicit `service=` prefix, kubelet pod logs use the
        // container name as source instead of the file path.
        let source = |file: &str| {
            service
                .map(str::to_string)
                .or_else(|| pod_log_meta(file).map(|m| m.container.to_string()))
                .unwrap_or_else(|| file.to_string())
        };
        if path.contains('*') || path.contains('?') || path.contains('[') {
            match glob::glob(path) {
                Ok(entries) => {
                    for entry in entries.flatten() {
                        if let Some(s) = entry.to_str() {
                            result.push((s.to_string(), source(s)));
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(pattern = %path, error = %e, "invalid glob pattern, skipping");
                }
            }
        } else {
            result.push((path.to_string(), source(path)));
        }
    }
    result
}

/// Maximum line length before truncation (16 KB).
const MAX_LINE_LENGTH: usize = 16 * 1024;

/// Default maximum lines per second (rate limit).
const DEFAULT_MAX_LINES_PER_SEC: usize = 10_000;

/// Least time a pass is budgeted for: the first pass of an instance, and
/// passes closer than a second, get one second of lines (HU286 D4).
const MIN_BUDGET_WINDOW: Duration = Duration::from_secs(1);

/// Most time a pass is budgeted for: twice the longest logs interval, so a
/// skipped pass is covered but a stall does not let minutes of lines through.
const MAX_BUDGET_WINDOW: Duration = Duration::from_secs(120);

/// Most lines one pass may emit, whatever the rate and the time since the
/// previous pass (HU286 review I3). A pass holds its envelopes in memory
/// (~254 bytes each, so ~25 MB) and builds them in ~0.2 s, inside the 2 s
/// timeout of a 1 s interval; it is 10 s at the default 10,000 lines/s.
const MAX_LINES_PER_PASS: usize = 100_000;

/// Which limit sets a pass's budget, named in the rate limit WARN (HU286 D4,
/// review round 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cap {
    /// `max_lines_per_sec` over the time since the previous pass.
    PerSec,
    /// [`MAX_LINES_PER_PASS`]: past 100,000 / `max_lines_per_sec` seconds, it
    /// drops lines below `max_lines_per_sec`.
    PerPass,
}

impl Cap {
    fn as_str(self) -> &'static str {
        match self {
            Cap::PerSec => "per_sec",
            Cap::PerPass => "per_pass",
        }
    }
}

/// Lines a pass may emit, and the limit that sets them: `per_sec` for each
/// second of `elapsed`, kept between [`MIN_BUDGET_WINDOW`] and
/// [`MAX_BUDGET_WINDOW`], and never more than [`MAX_LINES_PER_PASS`].
fn line_budget(per_sec: usize, elapsed: Option<Duration>) -> (usize, Cap) {
    let window = elapsed
        .unwrap_or(MIN_BUDGET_WINDOW)
        .clamp(MIN_BUDGET_WINDOW, MAX_BUDGET_WINDOW);
    let lines = (per_sec as u128).saturating_mul(window.as_millis()) / 1_000;
    let lines = usize::try_from(lines).unwrap_or(usize::MAX);
    if lines > MAX_LINES_PER_PASS {
        (MAX_LINES_PER_PASS, Cap::PerPass)
    } else {
        (lines, Cap::PerSec)
    }
}

/// Tracked state per log file.
struct FileState {
    /// Current byte offset in the file.
    offset: u64,
    /// File size at last read — used to detect rotation (size shrinks).
    last_known_size: u64,
}

/// Log format auto-detection result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogFormat {
    Json,
    Logfmt,
    Syslog,
    Plaintext,
}

/// Tails log files and produces Log envelopes with format auto-detection.
pub struct LogsCollector {
    platform: Arc<dyn Platform>,
    /// Raw path patterns (may include globs like `/host/var/log/containers/*.log`).
    log_path_patterns: Vec<String>,
    /// Per-file offset state for tailing.
    file_states: Mutex<HashMap<String, FileState>>,
    /// Maximum lines per second; a pass may emit this for each second since
    /// the previous pass (see [`line_budget`]).
    max_lines_per_sec: usize,
    /// When the previous pass started (tokio clock, so tests can drive it).
    last_pass: Mutex<Option<tokio::time::Instant>>,
}

impl LogsCollector {
    /// Create a new log collector.
    ///
    /// - `log_paths`: Paths or glob patterns to tail.
    /// - `max_lines_per_sec`: Rate limit. Defaults to 10,000 if `None`.
    pub fn new(
        platform: Arc<dyn Platform>,
        log_paths: Vec<String>,
        max_lines_per_sec: Option<usize>,
    ) -> Self {
        Self {
            platform,
            log_path_patterns: log_paths,
            file_states: Mutex::new(HashMap::new()),
            max_lines_per_sec: max_lines_per_sec.unwrap_or(DEFAULT_MAX_LINES_PER_SEC),
            last_pass: Mutex::new(None),
        }
    }

    /// Detect the log format of a line.
    fn detect_format(line: &str) -> LogFormat {
        let trimmed = line.trim();

        // JSON: starts with {
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            return LogFormat::Json;
        }

        // Syslog: starts with month abbreviation (e.g., "Mar  8 ...")
        // or RFC5424 format starting with "<" priority
        if trimmed.starts_with('<') || (trimmed.len() > 15 && Self::looks_like_syslog(trimmed)) {
            return LogFormat::Syslog;
        }

        // Logfmt: contains multiple key=value pairs
        if Self::looks_like_logfmt(trimmed) {
            return LogFormat::Logfmt;
        }

        LogFormat::Plaintext
    }

    /// Heuristic: does this line look like syslog (BSD format)?
    fn looks_like_syslog(line: &str) -> bool {
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        months.iter().any(|m| line.starts_with(m))
    }

    /// Heuristic: does this line look like logfmt (key=value pairs)?
    fn looks_like_logfmt(line: &str) -> bool {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            return false;
        }
        let kv_count = parts.iter().filter(|p| p.contains('=')).count();
        kv_count >= 2
    }

    /// Extract trace_id and span_id from a JSON log line.
    fn extract_trace_context(line: &str) -> (Option<String>, Option<String>) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            let trace_id = v
                .get("trace_id")
                .or_else(|| v.get("traceId"))
                .or_else(|| v.get("traceID"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            let span_id = v
                .get("span_id")
                .or_else(|| v.get("spanId"))
                .or_else(|| v.get("spanID"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());

            (trace_id, span_id)
        } else {
            (None, None)
        }
    }

    /// Strip the CRI container-log prefix (`<rfc3339> <stdout|stderr> <F|P> `)
    /// so format and level detection see the application's own text. The
    /// stream name must never decide the level: "stderr" used to match "ERR".
    fn cri_body(line: &str) -> &str {
        let mut parts = line.splitn(4, ' ');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(ts), Some("stdout" | "stderr"), Some("F" | "P"), Some(body))
                if ts.len() >= 20 && ts.as_bytes()[4] == b'-' =>
            {
                body
            }
            _ => line,
        }
    }

    /// Extract severity from a log line (best effort).
    fn extract_severity(line: &str, format: LogFormat) -> &'static str {
        let body = Self::cri_body(line).trim_start();
        if let LogFormat::Json = format {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(body) {
                if let Some(level) = v
                    .get("level")
                    .or_else(|| v.get("severity"))
                    .or_else(|| v.get("log.level"))
                    .or_else(|| v.get("lvl"))
                    .and_then(|v| v.as_str())
                {
                    return Self::normalize_severity(level);
                }
            }
            return "INFO";
        }
        // klog: "I1120 14:10:39.513594 ..." (I/W/E/F + MMDD + space)
        let b = body.as_bytes();
        if b.len() > 6 && b[1..5].iter().all(u8::is_ascii_digit) && b[5] == b' ' {
            match b[0] {
                b'I' => return "INFO",
                b'W' => return "WARN",
                b'E' => return "ERROR",
                b'F' => return "FATAL",
                _ => {}
            }
        }
        // logfmt level=x / lvl=x
        for kv in body.split_whitespace() {
            if let Some(v) = kv
                .strip_prefix("level=")
                .or_else(|| kv.strip_prefix("lvl="))
            {
                return Self::normalize_severity(v.trim_matches('"'));
            }
        }
        // First level-looking word among the leading tokens ("[notice]",
        // "INFO:", "2026/11/20 14:07:15 [error]", "WARNING ...").
        // URLs, paths and key=value words never carry the level (an httpx
        // "HTTP Request: POST http://h/?param_not_error_re=..." is INFO).
        for tok in body
            .split_whitespace()
            .take(10)
            .filter(|w| !w.contains(['/', '=', '?', '&']))
            .flat_map(|w| w.split(|c: char| !c.is_ascii_alphabetic()))
            .filter(|t| !t.is_empty())
        {
            match tok.to_ascii_uppercase().as_str() {
                "TRACE" => return "TRACE",
                "DEBUG" => return "DEBUG",
                "INFO" | "NOTICE" => return "INFO",
                "WARN" | "WARNING" => return "WARN",
                "ERROR" | "ERR" => return "ERROR",
                // No bare "ALERT": too common a word ("alert-events" topics).
                "FATAL" | "PANIC" | "CRITICAL" | "CRIT" | "EMERG" => return "FATAL",
                _ => {}
            }
        }
        // No marker: only unmistakable failure words make it an error.
        let upper = body.to_ascii_uppercase();
        if upper.contains("PANIC:") || upper.contains("FATAL") {
            "FATAL"
        } else if upper.contains("TRACEBACK (MOST RECENT CALL LAST)")
            || upper.contains("EXCEPTION")
            || upper
                .split_whitespace()
                .filter(|w| !w.contains(['/', '=', '?', '&']))
                .flat_map(|w| w.split(|c: char| !c.is_ascii_alphabetic()))
                .any(|w| w.ends_with("ERROR") || w.ends_with("EXCEPTION"))
        {
            "ERROR"
        } else {
            "INFO"
        }
    }

    /// Normalize severity string to canonical form.
    fn normalize_severity(s: &str) -> &'static str {
        match s.to_uppercase().as_str() {
            "TRACE" => "TRACE",
            "DEBUG" => "DEBUG",
            "INFO" | "INFORMATION" => "INFO",
            "WARN" | "WARNING" => "WARN",
            "ERROR" | "ERR" => "ERROR",
            "FATAL" | "CRITICAL" | "PANIC" | "CRIT" => "FATAL",
            _ => "INFO",
        }
    }

    /// Truncate a line if it exceeds MAX_LINE_LENGTH.
    fn truncate_line(line: &str) -> &str {
        if line.len() > MAX_LINE_LENGTH {
            // Find a safe UTF-8 boundary near MAX_LINE_LENGTH
            let mut end = MAX_LINE_LENGTH;
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            &line[..end]
        } else {
            line
        }
    }
}

impl Collector for LogsCollector {
    fn name(&self) -> &str {
        "logs"
    }

    fn signal_type(&self) -> SignalType {
        SignalType::Log
    }

    fn interval(&self) -> Duration {
        Duration::from_secs(1)
    }

    fn collect(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>,
    > {
        Box::pin(async move {
            let mut envelopes = Vec::new();
            let mut total_lines: usize = 0;
            let mut states = self.file_states.lock().await;
            let (budget, cap) = {
                let now = tokio::time::Instant::now();
                let mut last = self.last_pass.lock().await;
                let elapsed = last.map(|at| now.saturating_duration_since(at));
                *last = Some(now);
                line_budget(self.max_lines_per_sec, elapsed)
            };

            // Re-expand glob patterns each cycle to pick up new log files
            let resolved_paths = expand_paths(&self.log_path_patterns);

            for (path, source) in &resolved_paths {
                let pod_meta = pod_log_meta(path);
                // Read the full file content via platform abstraction.
                // In production this would use seek + read from offset.
                // For MVP, we read the full file and track offset.
                let content = match self.platform.read_file_string(path) {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::trace!(path = %path, error = %e, "could not read log file");
                        continue;
                    }
                };

                let current_size = content.len() as u64;

                // Get or create file state
                let state = states.entry(path.clone()).or_insert(FileState {
                    offset: 0,
                    last_known_size: 0,
                });

                // Detect log rotation: if file shrank, reset offset
                if current_size < state.last_known_size {
                    tracing::info!(path = %path, "log rotation detected, resetting offset");
                    state.offset = 0;
                }

                state.last_known_size = current_size;

                // Only process new content from offset
                let offset = state.offset as usize;
                if offset >= content.len() {
                    continue;
                }

                let new_content = &content[offset..];
                let lines: Vec<&str> = new_content.lines().collect();

                for line in lines {
                    if total_lines >= budget {
                        tracing::warn!(
                            limit = self.max_lines_per_sec,
                            budget,
                            cap = cap.as_str(),
                            "log rate limit reached, dropping remaining lines"
                        );
                        break;
                    }

                    let line = Self::truncate_line(line);
                    if line.is_empty() {
                        continue;
                    }

                    let format = Self::detect_format(Self::cri_body(line));
                    let severity = Self::extract_severity(line, format);
                    let (trace_id, span_id) = Self::extract_trace_context(line);

                    let format_label = match format {
                        LogFormat::Json => "json",
                        LogFormat::Logfmt => "logfmt",
                        LogFormat::Syslog => "syslog",
                        LogFormat::Plaintext => "plaintext",
                    };

                    let mut attrs = vec![("format", format_label)];
                    if let Some(m) = &pod_meta {
                        attrs.push(("namespace", m.namespace));
                        attrs.push(("pod", m.pod));
                        attrs.push(("container", m.container));
                    }
                    envelopes.push(log_envelope(
                        line,
                        severity,
                        source,
                        &attrs,
                        trace_id.as_deref(),
                        span_id.as_deref(),
                    ));

                    total_lines += 1;
                }

                // Update offset to end of file
                state.offset = current_size;
            }

            Ok(envelopes)
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use agent_platform::common::MockPlatform;

    #[test]
    fn detects_json_format() {
        assert_eq!(
            LogsCollector::detect_format(r#"{"level":"info","msg":"hello"}"#),
            LogFormat::Json
        );
    }

    #[test]
    fn detects_syslog_format() {
        assert_eq!(
            LogsCollector::detect_format("Mar  8 12:00:00 host sshd[1234]: Accepted publickey"),
            LogFormat::Syslog
        );
    }

    #[test]
    fn detects_logfmt_format() {
        assert_eq!(
            LogsCollector::detect_format("ts=2026-03-08 level=info msg=hello"),
            LogFormat::Logfmt
        );
    }

    #[test]
    fn detects_plaintext_format() {
        assert_eq!(
            LogsCollector::detect_format("just a plain text line"),
            LogFormat::Plaintext
        );
    }

    #[test]
    fn extracts_trace_context_from_json() {
        let line = r#"{"level":"info","trace_id":"abc123","span_id":"def456","msg":"hello"}"#;
        let (trace, span) = LogsCollector::extract_trace_context(line);
        assert_eq!(trace.as_deref(), Some("abc123"));
        assert_eq!(span.as_deref(), Some("def456"));
    }

    #[test]
    fn severity_from_json() {
        assert_eq!(
            LogsCollector::extract_severity(r#"{"level":"error","msg":"fail"}"#, LogFormat::Json),
            "ERROR"
        );
    }

    #[test]
    fn severity_from_plaintext() {
        assert_eq!(
            LogsCollector::extract_severity("ERROR: something failed", LogFormat::Plaintext),
            "ERROR"
        );
    }

    #[test]
    fn severity_ignores_cri_stream_and_reads_the_body() {
        let cases = [
            ("2026-11-20T14:10:39.514378035Z stderr F I1120 14:10:39.513594 1 leaderelection.go:271] ok", "INFO"),
            ("2026-11-20T14:07:15.855314846Z stderr F 2026/11/20 14:07:15 [notice] 1407#0: purge", "INFO"),
            ("2026-11-20T14:01:01.584805316Z stderr F HTTP Request: GET http://x \"HTTP/1.1 200 OK\"", "INFO"),
            ("2026-11-20T14:10:44.642510933Z stdout F {\"level\":\"WARN\",\"msg\":\"reconnecting\"}", "WARN"),
            ("2026-11-20T14:11:11.479806992Z stderr F TypeError: fetch failed", "ERROR"),
            ("2026-11-20T14:11:11.479806992Z stderr F served 3 requests, errors=0", "INFO"),
            ("2026-11-20T14:11:11.479806992Z stderr F E1120 14:10:39.5 1 x.go:1] sync failed", "ERROR"),
            ("2026-11-20T14:11:11.479806992Z stderr F Traceback (most recent call last):", "ERROR"),
            ("time=1 level=error msg=boom", "ERROR"),
            ("2026-11-20T20:30:00.1Z stderr F HTTP Request: POST http://ch:8123/?database=dodo_logs&param_not_error_re=x \"HTTP/1.1 200 OK\"", "INFO"),
            ("2026-11-20T20:30:00.1Z stderr F GET /api/errors/list 200", "INFO"),
            ("2026-11-20T21:23:00.1Z stderr F Updating subscribed topics to: frozenset({'alert-events'})", "INFO"),
            ("2026/11/20 [error] 12#0: upstream timed out", "ERROR"),
        ];
        for (line, want) in cases {
            let fmt = LogsCollector::detect_format(LogsCollector::cri_body(line));
            assert_eq!(LogsCollector::extract_severity(line, fmt), want, "{line}");
        }
    }

    #[test]
    fn truncates_long_lines() {
        let long_line = "x".repeat(MAX_LINE_LENGTH + 100);
        let truncated = LogsCollector::truncate_line(&long_line);
        assert!(truncated.len() <= MAX_LINE_LENGTH);
    }

    #[tokio::test]
    async fn empty_paths_returns_empty() {
        let platform = Arc::new(MockPlatform::new()) as Arc<dyn Platform>;
        let collector = LogsCollector::new(platform, vec![], None);

        let envelopes = collector.collect().await.unwrap();
        assert!(envelopes.is_empty());
    }

    #[test]
    fn pod_log_meta_parses_kubelet_path() {
        assert_eq!(
            pod_log_meta("/host/var/log/pods/staging_api-7d9f-x2k_0a1b-c2d3/api/0.log"),
            Some(PodLogMeta {
                namespace: "staging",
                pod: "api-7d9f-x2k",
                container: "api",
            })
        );
        assert_eq!(pod_log_meta("/var/log/syslog"), None);
        assert_eq!(pod_log_meta("/var/log/pods/bad/api/0.log"), None);
        assert_eq!(pod_log_meta("/var/log/pods/ns_pod_uid/api/0.log.gz"), None);
    }

    #[test]
    fn expand_paths_uses_container_for_pod_logs() {
        let dir = std::env::temp_dir().join(format!("aegis-podlogs-{}", std::process::id()));
        let file = dir.join("var/log/pods/kong_gw-1_abc/proxy/0.log");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "x\n").unwrap();
        let pattern = format!("{}/var/log/pods/*/*/*.log", dir.display());
        let got = expand_paths(&[pattern.clone(), format!("svc={pattern}")]);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got[0].1, "proxy");
        assert_eq!(got[1].1, "svc");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn pod_log_lines_carry_k8s_fields() {
        use prost::Message;
        let dir = std::env::temp_dir().join(format!("aegis-podrun-{}", std::process::id()));
        let file = dir.join("var/log/pods/staging_api-1_uid9/api/0.log");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "ERROR boom\n").unwrap();
        let platform = Arc::new(agent_platform::linux::LinuxPlatform::new()) as Arc<dyn Platform>;
        let collector = LogsCollector::new(platform, vec![file.display().to_string()], None);
        let envelopes = collector.collect().await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(envelopes.len(), 1);
        let log = crate::helpers::LogPayload::decode(envelopes[0].payload.as_slice()).unwrap();
        assert_eq!(
            log.fields.get("namespace").map(String::as_str),
            Some("staging")
        );
        assert_eq!(log.fields.get("pod").map(String::as_str), Some("api-1"));
        assert_eq!(log.fields.get("container").map(String::as_str), Some("api"));
    }

    #[test]
    fn a_huge_rate_does_not_overflow_the_budget() {
        let window = Some(Duration::from_secs(600));
        assert_eq!(
            line_budget(usize::MAX, window),
            (MAX_LINES_PER_PASS, Cap::PerPass)
        );
        assert_eq!(
            line_budget(3, Some(Duration::from_millis(1_500))),
            (4, Cap::PerSec)
        );
    }

    /// A collector tailing one empty file in its own temp dir.
    #[cfg(target_os = "linux")]
    fn tail_collector(name: &str, rate: usize) -> (std::path::PathBuf, LogsCollector) {
        let dir = std::env::temp_dir().join(format!("aegis-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("app.log");
        std::fs::write(&file, "").unwrap();
        let platform = Arc::new(agent_platform::linux::LinuxPlatform::new()) as Arc<dyn Platform>;
        let collector = LogsCollector::new(platform, vec![file.display().to_string()], Some(rate));
        (dir, collector)
    }

    #[cfg(target_os = "linux")]
    fn append_lines(dir: &std::path::Path, count: usize) {
        use std::io::Write;
        let lines: String = (0..count).map(|i| format!("line {i}\n")).collect();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("app.log"))
            .unwrap();
        file.write_all(lines.as_bytes()).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn the_line_budget_follows_the_time_since_the_last_pass() {
        // HU286 AC5, D4: max_lines_per_sec is per second of elapsed time, not
        // per pass. The first pass of an instance gets one second.
        let (dir, collector) = tail_collector("budget", 500);
        append_lines(&dir, 3_000);
        let first = collector.collect().await.unwrap().len();
        tokio::time::advance(Duration::from_secs(5)).await;
        append_lines(&dir, 3_000);
        let five = collector.collect().await.unwrap().len();
        tokio::time::advance(Duration::from_secs(1)).await;
        append_lines(&dir, 600);
        let one = collector.collect().await.unwrap().len();
        tokio::time::advance(Duration::from_millis(200)).await;
        append_lines(&dir, 600);
        let early = collector.collect().await.unwrap().len();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(first, 500, "first pass: one second");
        assert_eq!(five, 2_500, "5 s since the last pass");
        assert_eq!(one, 500, "1 s passes keep the old limit");
        assert_eq!(early, 500, "never less than one second");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn the_line_budget_stops_at_120_seconds() {
        // HU286 D4: a stalled pass does not open the gate for minutes of lines.
        let (dir, collector) = tail_collector("budget-cap", 10);
        collector.collect().await.unwrap();
        tokio::time::advance(Duration::from_secs(300)).await;
        append_lines(&dir, 3_000);
        let late = collector.collect().await.unwrap().len();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(late, 1_200, "at most 120 s of budget");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn the_budget_is_for_the_pass_across_all_files() {
        // HU286 review M6: 3,000 and 10 new lines in two files under a 500
        // limit make 500 lines in the pass, not 500 per file.
        let dir = std::env::temp_dir().join(format!("aegis-budget-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let files = [dir.join("a.log"), dir.join("b.log")];
        for file in &files {
            std::fs::write(file, "").unwrap();
        }
        let platform = Arc::new(agent_platform::linux::LinuxPlatform::new()) as Arc<dyn Platform>;
        let paths = files.iter().map(|f| f.display().to_string()).collect();
        let collector = LogsCollector::new(platform, paths, Some(500));
        collector.collect().await.unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        for (file, count) in files.iter().zip([3_000, 10]) {
            let lines: String = (0..count).map(|i| format!("line {i}\n")).collect();
            std::fs::write(file, lines).unwrap();
        }
        let got = collector.collect().await.unwrap().len();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got, 500);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn a_pass_never_takes_more_than_the_absolute_line_cap() {
        // HU286 review I3: after a 300 s stall at the default 10,000 lines/s,
        // the 120 s window alone would let 1.2 million lines into one pass
        // (over 300 MB of envelopes). A pass stops at 100,000 lines.
        let (dir, collector) = tail_collector("budget-absolute", 10_000);
        collector.collect().await.unwrap();
        tokio::time::advance(Duration::from_secs(300)).await;
        append_lines(&dir, 150_000);
        let late = collector.collect().await.unwrap().len();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(late, 100_000);
    }

    /// Records the `cap` field of every "log rate limit reached" WARN.
    #[derive(Clone, Default)]
    struct Cuts(Arc<std::sync::Mutex<Vec<String>>>);
    impl tracing::Subscriber for Cuts {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            #[derive(Default)]
            struct Fields {
                message: String,
                cap: String,
            }
            impl tracing::field::Visit for Fields {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    if field.name() == "cap" {
                        self.cap = value.to_owned();
                    }
                }
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.message = format!("{value:?}");
                    }
                }
            }
            let mut fields = Fields::default();
            event.record(&mut fields);
            if fields.message.starts_with("log rate limit reached") {
                self.0.lock().expect("cuts").push(fields.cap);
            }
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn the_warn_says_which_limit_cut_the_pass() {
        // HU286 review round 2: the WARN tells the per-second limit from the
        // per-pass cap, which drops lines below max_lines_per_sec once the
        // interval passes 100,000 / max_lines_per_sec seconds.
        // tracing caches a callsite's interest for all threads. With a single
        // dispatcher registered, a test on another thread that reaches the
        // WARN first caches it from its own empty default, and the WARN never
        // gets here; with two registered, every one of them is asked.
        let _second = tracing::Dispatch::new(Cuts::default());
        let cuts = Cuts::default();
        let _guard = tracing::subscriber::set_default(cuts.clone());
        let (dir, collector) = tail_collector("cut-per-sec", 500);
        append_lines(&dir, 3_000);
        collector.collect().await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let (dir, collector) = tail_collector("cut-per-pass", 10_000);
        collector.collect().await.unwrap();
        tokio::time::advance(Duration::from_secs(30)).await;
        append_lines(&dir, 150_000);
        collector.collect().await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(*cuts.0.lock().unwrap(), ["per_sec", "per_pass"]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn steady_lines_below_the_rate_are_never_dropped() {
        // HU286 SAC5: 400 lines/s under a 500 limit, at 1, 5 and 60 s passes.
        for interval in [1_usize, 5, 60] {
            let (dir, collector) = tail_collector(&format!("steady-{interval}"), 500);
            collector.collect().await.unwrap();
            let mut got = Vec::new();
            for _ in 0..3 {
                tokio::time::advance(Duration::from_secs(interval as u64)).await;
                append_lines(&dir, 400 * interval);
                got.push(collector.collect().await.unwrap().len());
            }
            std::fs::remove_dir_all(&dir).unwrap();
            assert_eq!(got, [400 * interval; 3], "passes of {interval} s");
        }
    }

    #[test]
    fn service_prefix_sets_source() {
        assert_eq!(
            split_service("postgresql=/var/log/pg/*.log"),
            (Some("postgresql"), "/var/log/pg/*.log")
        );
        assert_eq!(
            split_service("/var/log/app.log"),
            (None, "/var/log/app.log")
        );
        assert_eq!(
            split_service("/var/log/a=b.log"),
            (None, "/var/log/a=b.log")
        );
        assert_eq!(
            expand_paths(&["redis=/nonexistent/r.log".into()]),
            vec![("/nonexistent/r.log".to_string(), "redis".to_string())]
        );
    }
}
