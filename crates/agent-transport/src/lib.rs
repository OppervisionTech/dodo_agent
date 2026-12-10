pub mod buffer;
pub mod enrollment;
pub mod grpc_client;
pub mod proto;
pub mod retry;
pub mod tls;

use thiserror::Error;

#[derive(Error, Debug)]
pub enum TransportError {
    #[error("connection error: {0}")]
    Connection(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("gRPC error: {code} - {message}")]
    Grpc { code: tonic::Code, message: String },
    #[error("timeout after {0}ms")]
    Timeout(u32),
    #[error("buffer error: {0}")]
    Buffer(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("retry exhausted after {attempts} attempts: {last_error}")]
    RetryExhausted { attempts: u32, last_error: String },
    #[error("not retryable: {0}")]
    NotRetryable(String),
    /// The upstream did not answer within the connect or attempt deadline
    /// (HU281). Not retried: the batch goes to the disk buffer instead.
    #[error("upstream did not answer in time: {0}")]
    Unresponsive(String),
    /// The upstream refused this agent (PermissionDenied): the agent is
    /// revoked, disabled, suspended or replaced, its key or organization is
    /// refused, or a gateway answered 403. Repeating does not help, so it is
    /// not retried and the batch is dropped, not buffered (HU285 D1, D2).
    /// Carries the server text, sanitized.
    #[error("refused by upstream: {0}")]
    Refused(String),
    /// The upstream did not accept the credentials (Unauthenticated). Not
    /// retried; the batch is buffered unless the transport is already in
    /// refusal mode (HU285 D5). Carries the server text, sanitized.
    #[error("not authenticated by upstream: {0}")]
    Unauthenticated(String),
}

pub type TransportResult<T> = Result<T, TransportError>;

/// Longest upstream text kept in an error or a log line (HU285 D8).
pub const MAX_SERVER_TEXT_CHARS: usize = 256;

/// Characters that break a log line or hide what it says: C0/C1 controls
/// (line breaks, ESC, NEL), any whitespace but a plain space (line and
/// paragraph separators, NBSP), and the format characters that reorder or
/// hide text (bidi embeddings, overrides and isolates, zero-width
/// characters, the byte order mark) (HU285 review M2).
fn breaks_a_log_line(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Makes text that came from the upstream (a gRPC status message, an HTTP
/// body) safe for one log line (HU285 D8): every character that breaks or
/// hides a line becomes a space, so the text cannot forge log lines, and it
/// is cut to [`MAX_SERVER_TEXT_CHARS`] characters, so it cannot flood the log.
pub fn sanitize_server_text(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if breaks_a_log_line(c) { ' ' } else { c })
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.chars().count() <= MAX_SERVER_TEXT_CHARS {
        return cleaned.to_string();
    }
    let mut cut: String = cleaned.chars().take(MAX_SERVER_TEXT_CHARS - 1).collect();
    cut.push('…');
    cut
}

/// What the token refresh learned about this agent, shared with the
/// transport loop and the command channel through every clone of a
/// `TransportConfig` (HU285 review I1, I4).
#[derive(Debug, Default)]
pub struct CredentialStatus {
    /// Bumped by every accepted refresh: a new token.
    generation: std::sync::atomic::AtomicU64,
    /// The last refresh was refused (403).
    refused: std::sync::atomic::AtomicBool,
    /// The transport loop is in its refusal mode (review Q5a).
    transport_refused: std::sync::atomic::AtomicBool,
}

impl CredentialStatus {
    /// A refresh was accepted: a new token, and the agent is not refused.
    pub fn renewed(&self) {
        self.refused
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// A refresh was refused (403).
    pub fn mark_refused(&self) {
        self.refused
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the last refresh was refused.
    pub fn is_refused(&self) -> bool {
        self.refused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many refreshes were accepted.
    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The transport loop entered (`true`) or left its refusal mode.
    pub fn set_transport_refused(&self, refused: bool) {
        self.transport_refused
            .store(refused, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the transport loop is in its refusal mode.
    pub fn is_transport_refused(&self) -> bool {
        self.transport_refused
            .load(std::sync::atomic::Ordering::SeqCst)
    }
}

pub type SharedCredentialStatus = std::sync::Arc<CredentialStatus>;

/// Shared cell holding the current agent JWT (see `enrollment::refresh_token`).
/// Read before each gRPC call and swapped in place by the refresh task, so
/// every clone of a `TransportConfig` (e.g. the command channel's copy) sees
/// updates without needing its own refresh loop.
pub type SharedToken = std::sync::Arc<std::sync::RwLock<Option<String>>>;

/// Attaches auth metadata to an outgoing gRPC request: the agent JWT as
/// `authorization: Bearer <jwt>` plus `x-api-key`. The ingestor verifies the
/// signed JWT's agent/org/key binding and active API-key scope; both are required
/// by the matching validation-security deployment. Shared by `grpc_client` (unary calls)
/// and `agent-command`'s CommandStream (bidirectional) so both send the same
/// headers instead of drifting independently.
pub fn attach_auth_metadata<T>(request: &mut tonic::Request<T>, config: &TransportConfig) {
    if let Ok(guard) = config.agent_jwt.read() {
        if let Some(jwt) = guard.as_ref() {
            match tonic::metadata::MetadataValue::try_from(format!("Bearer {jwt}")) {
                Ok(val) => {
                    request.metadata_mut().insert("authorization", val);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to attach agent_jwt to gRPC metadata");
                }
            }
        }
    }

    if let Some(ref key) = config.api_key {
        if !key.is_empty() {
            match tonic::metadata::MetadataValue::try_from(key.as_str()) {
                Ok(val) => {
                    request.metadata_mut().insert("x-api-key", val);
                }
                Err(e) => {
                    tracing::warn!(error = %e, "failed to attach api_key to gRPC metadata");
                }
            }
        }
    }
}

/// Outcome of a batch submission.
#[derive(Debug, Clone)]
pub struct SubmitResult {
    pub accepted: u32,
    pub rejected: u32,
    pub errors: Vec<String>,
}

/// Configuration for transport layer.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub endpoint_address: String,
    pub timeout_ms: u32,
    pub retry_max: u32,
    pub retry_backoff_ms: u32,
    pub tls_enabled: bool,
    pub ca_cert_path: String,
    pub client_cert_path: String,
    pub client_key_path: String,
    pub verify_server: bool,
    /// Active API key from dodo_portal sent as `x-api-key` gRPC metadata header.
    /// Required alongside the signed JWT by the ingestor's active key/org/scope
    /// checks. This is not a fallback that can bypass JWT verification.
    pub api_key: Option<String>,
    /// Short-lived signed identity bound to agent, organization and API key.
    /// The ingestor verifies its signature and claims. TLS/client certificates
    /// are configured separately; gateway mTLS enforcement requires deployment
    /// verification. `None` until successful enrollment or proof-based refresh.
    pub agent_jwt: SharedToken,
    /// What the token refresh learned about this agent (HU285 review I1, I4).
    pub credentials: SharedCredentialStatus,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            endpoint_address: "localhost:443".to_string(),
            timeout_ms: 15000,
            retry_max: 3,
            retry_backoff_ms: 1000,
            tls_enabled: true,
            ca_cert_path: String::new(),
            client_cert_path: String::new(),
            client_key_path: String::new(),
            verify_server: true,
            api_key: None,
            agent_jwt: SharedToken::default(),
            credentials: SharedCredentialStatus::default(),
        }
    }
}

#[cfg(test)]
#[path = "../../../tests/support/network.rs"]
mod test_network;

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[test]
    fn every_request_observes_the_current_identity_and_active_key() {
        let config = TransportConfig {
            api_key: Some("synthetic-key".into()),
            ..Default::default()
        };
        *config.agent_jwt.write().unwrap() = Some("first-token".into());
        let mut request = tonic::Request::new(());
        attach_auth_metadata(&mut request, &config);
        assert_eq!(
            request.metadata().get("authorization").unwrap(),
            "Bearer first-token"
        );
        assert_eq!(
            request.metadata().get("x-api-key").unwrap(),
            "synthetic-key"
        );
        *config.agent_jwt.write().unwrap() = Some("refreshed-token".into());
        let mut request = tonic::Request::new(());
        attach_auth_metadata(&mut request, &config.clone());
        assert_eq!(
            request.metadata().get("authorization").unwrap(),
            "Bearer refreshed-token"
        );
    }

    #[test]
    fn upstream_text_loses_every_character_that_breaks_or_hides_a_log_line() {
        // HU285 review M2: besides C0/C1 controls, line and paragraph
        // separators, bidi and zero-width format characters and whitespace
        // that is not a plain space.
        let unsafe_chars = [
            '\n', '\r', '\t', '\u{0B}', '\u{0C}', '\x1b', '\u{85}', '\u{A0}', '\u{2028}',
            '\u{2029}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}', '\u{200B}', '\u{200F}',
            '\u{FEFF}',
        ];
        for c in unsafe_chars {
            let clean = sanitize_server_text(&format!("agent{c}replaced"));
            assert!(!clean.contains(c), "{c:?} survived: {clean:?}");
            assert_eq!(clean, "agent replaced", "{c:?}");
        }
    }

    #[test]
    fn upstream_text_becomes_one_bounded_line() {
        // HU285 SAC3: a refusal message or a 403 body goes to the log; it must
        // not forge log lines or flood them.
        let hostile = format!(
            "agent was replaced\r\nlevel=ERROR forged\x1b[31m\t{}",
            "y".repeat(10 * 1024)
        );
        let clean = sanitize_server_text(&hostile);
        for c in ['\r', '\n', '\x1b', '\t'] {
            assert!(!clean.contains(c), "{c:?} in {clean:?}");
        }
        assert!(
            clean.chars().count() <= MAX_SERVER_TEXT_CHARS,
            "{}",
            clean.len()
        );
        assert!(clean.starts_with("agent was replaced  level=ERROR forged"));
        assert_eq!(sanitize_server_text("  short \n"), "short");
        let unicode = "organization is suspended — contact support";
        assert_eq!(sanitize_server_text(unicode), unicode);
        let long_unicode = "é".repeat(1000);
        assert_eq!(
            sanitize_server_text(&long_unicode).chars().count(),
            MAX_SERVER_TEXT_CHARS
        );
    }

    #[test]
    fn malformed_headers_cannot_inject_metadata() {
        let config = TransportConfig {
            api_key: Some("key\r\nx-other: injected".into()),
            ..Default::default()
        };
        *config.agent_jwt.write().unwrap() = Some("token\ninvalid".into());
        let mut request = tonic::Request::new(());
        attach_auth_metadata(&mut request, &config);
        assert!(request.metadata().is_empty());
        let mut config = config;
        config.api_key = Some(String::new());
        *config.agent_jwt.write().unwrap() = None;
        attach_auth_metadata(&mut request, &config);
        assert!(request.metadata().is_empty());
    }
}
