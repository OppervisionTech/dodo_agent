use crate::{SubmitResult, TransportError, TransportResult};
use tracing::{debug, warn};

/// gRPC statuses that are retryable.
///
/// tonic reports its own client-side request timeout as `Cancelled` with the
/// message "Timeout expired", not as `DeadlineExceeded`. Treat that as the
/// deadline it is; any other `Cancelled` (e.g. shutdown) is not retried.
fn is_retryable(code: tonic::Code, message: &str) -> bool {
    match code {
        tonic::Code::Unavailable | tonic::Code::DeadlineExceeded => true,
        tonic::Code::Cancelled => message.contains("Timeout expired"),
        _ => false,
    }
}

/// gRPC status codes that must NOT be retried. PermissionDenied and
/// Unauthenticated are not retried either; they have their own errors
/// (see [`classify_rejection`]).
fn is_non_retryable_code(code: tonic::Code) -> bool {
    matches!(
        code,
        tonic::Code::InvalidArgument | tonic::Code::ResourceExhausted
    )
}

/// The upstream refused this agent or its credentials. The status code
/// decides, never the message, which only travels sanitized (HU285 D1).
fn classify_rejection(code: tonic::Code, message: &str) -> Option<TransportError> {
    match code {
        tonic::Code::PermissionDenied => Some(TransportError::Refused(
            crate::sanitize_server_text(message),
        )),
        tonic::Code::Unauthenticated => Some(TransportError::Unauthenticated(
            crate::sanitize_server_text(message),
        )),
        _ => None,
    }
}

/// Initial wait and ceiling of a [`Backoff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffCurve {
    pub initial: std::time::Duration,
    pub max: std::time::Duration,
}

/// After a refusal (PermissionDenied, a 403 on the token refresh): 30 s,
/// doubling up to 15 min (HU285 D4, D6, D7).
pub const REFUSAL_CURVE: BackoffCurve = BackoffCurve {
    initial: std::time::Duration::from_secs(30),
    max: std::time::Duration::from_secs(15 * 60),
};

/// After a token refresh failure that is not a refusal (network, 401, 429,
/// 5xx): 30 s, doubling up to 2 min, so a JWT due at 45 min still gets about
/// six tries before it expires at 55 min (HU285 D6).
pub const FAILURE_CURVE: BackoffCurve = BackoffCurve {
    initial: std::time::Duration::from_secs(30),
    max: std::time::Duration::from_secs(2 * 60),
};

/// A growing wait between attempts the upstream keeps refusing or failing.
/// Each wait gets +-20% jitter derived from a seed (the agent id), so a fleet
/// spreads out and tests stay deterministic, without a new crate (HU285 D11).
#[derive(Debug, Clone)]
pub struct Backoff {
    curve: BackoffCurve,
    seed: String,
    step: u32,
}

impl Backoff {
    pub fn new(curve: BackoffCurve, seed: &str) -> Self {
        Self {
            curve,
            seed: seed.to_string(),
            step: 0,
        }
    }

    /// The wait before the next attempt. Each call doubles the base wait, up
    /// to the ceiling.
    pub fn next_wait(&mut self) -> std::time::Duration {
        let base = self
            .curve
            .initial
            .saturating_mul(2u32.saturating_pow(self.step))
            .min(self.curve.max);
        let factor = self.jitter();
        self.step = self.step.saturating_add(1);
        std::time::Duration::try_from_secs_f64(base.as_secs_f64() * factor).unwrap_or(base)
    }

    /// Back to the initial wait, after a success.
    pub fn reset(&mut self) {
        self.step = 0;
    }

    /// A factor in [0.8, 1.2] from the seed and the step.
    fn jitter(&self) -> f64 {
        use sha2::{Digest, Sha256};
        let digest = Sha256::new()
            .chain_update(self.seed.as_bytes())
            .chain_update(self.step.to_be_bytes())
            .finalize();
        let word = digest
            .iter()
            .take(8)
            .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
        0.8 + 0.4 * (word % 10_001) as f64 / 10_000.0
    }
}

/// Retry configuration.
#[derive(Debug, Clone)]
pub struct RetryConfig {
    pub max_retries: u32,
    pub base_backoff_ms: u32,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_backoff_ms: 1000,
        }
    }
}

/// Execute an async operation with exponential backoff retry.
pub async fn with_retry<F, Fut>(
    config: &RetryConfig,
    operation_name: &str,
    mut operation: F,
) -> TransportResult<SubmitResult>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = TransportResult<SubmitResult>>,
{
    let mut attempt = 0u32;
    let last_error;

    loop {
        match operation().await {
            Ok(result) => {
                if attempt > 0 {
                    debug!(
                        operation = operation_name,
                        attempt = attempt + 1,
                        "succeeded after retry"
                    );
                }
                return Ok(result);
            }
            Err(TransportError::Grpc { code, ref message }) => {
                if let Some(rejection) = classify_rejection(code, message) {
                    return Err(rejection);
                }
                // The server text goes to the logs as one bounded line (M2).
                if is_non_retryable_code(code) {
                    return Err(TransportError::NotRetryable(format!(
                        "{operation_name}: {code} - {}",
                        crate::sanitize_server_text(message)
                    )));
                }
                if !is_retryable(code, message) || attempt >= config.max_retries {
                    last_error = format!("{code} - {}", crate::sanitize_server_text(message));
                    break;
                }
                let backoff_ms = config.base_backoff_ms * 2u32.pow(attempt);
                warn!(
                    operation = operation_name,
                    code = ?code,
                    attempt = attempt + 1,
                    max = config.max_retries,
                    backoff_ms = backoff_ms,
                    "retrying after transient error"
                );
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms as u64)).await;
                attempt += 1;
            }
            Err(TransportError::Timeout(ms)) => {
                if attempt >= config.max_retries {
                    last_error = format!("timeout after {ms}ms");
                    break;
                }
                let backoff_ms = config.base_backoff_ms * 2u32.pow(attempt);
                warn!(
                    operation = operation_name,
                    attempt = attempt + 1,
                    max = config.max_retries,
                    backoff_ms = backoff_ms,
                    "retrying after timeout"
                );
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms as u64)).await;
                attempt += 1;
            }
            Err(
                e @ (TransportError::NotRetryable(_)
                | TransportError::Refused(_)
                | TransportError::Unauthenticated(_)),
            ) => return Err(e),
            // An upstream that does not answer within the deadline is not
            // retried: 4 x 10 s per batch would back the agent up (HU281).
            Err(e @ TransportError::Unresponsive(_)) => return Err(e),
            Err(e) => {
                if attempt >= config.max_retries {
                    last_error = e.to_string();
                    break;
                }
                let backoff_ms = config.base_backoff_ms * 2u32.pow(attempt);
                warn!(
                    operation = operation_name,
                    error = %e,
                    attempt = attempt + 1,
                    max = config.max_retries,
                    backoff_ms = backoff_ms,
                    "retrying after error"
                );
                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms as u64)).await;
                attempt += 1;
            }
        }
    }

    Err(TransportError::RetryExhausted {
        attempts: attempt + 1,
        last_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn backoff_doubles_to_its_ceiling_with_bounded_jitter_and_resets() {
        // HU285 D4, D6, D11: a refusal used to be retried every 30 s (refresh)
        // or every 5 s (replay), forever.
        use std::time::Duration;
        let within = |wait: Duration, base: u64| {
            let base = Duration::from_secs(base);
            wait >= base.mul_f64(0.8) && wait <= base.mul_f64(1.2)
        };
        let mut refusal = Backoff::new(REFUSAL_CURVE, "agent-a");
        for base in [30, 60, 120, 240, 480, 900, 900, 900] {
            let wait = refusal.next_wait();
            assert!(within(wait, base), "{wait:?} is not {base}s +-20%");
        }
        refusal.reset();
        let wait = refusal.next_wait();
        assert!(within(wait, 30), "{wait:?}");
        let mut failure = Backoff::new(FAILURE_CURVE, "agent-a");
        for base in [30, 60, 120, 120, 120] {
            let wait = failure.next_wait();
            assert!(within(wait, base), "{wait:?} is not {base}s +-20%");
        }
        // Deterministic for one agent, spread across agents.
        let waits = |seed: &str| {
            let mut backoff = Backoff::new(REFUSAL_CURVE, seed);
            (0..8).map(|_| backoff.next_wait()).collect::<Vec<_>>()
        };
        assert_eq!(waits("agent-a"), waits("agent-a"));
        assert_ne!(waits("agent-a"), waits("agent-b"));
        // Many steps never overflow nor pass the ceiling plus jitter.
        let mut long = Backoff::new(REFUSAL_CURVE, "agent-a");
        for _ in 0..200 {
            assert!(long.next_wait() <= Duration::from_secs(18 * 60));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn server_text_in_the_other_errors_is_one_bounded_line() {
        // HU285 review M2: NotRetryable and RetryExhausted carried the
        // server message as it came.
        let config = RetryConfig {
            max_retries: 0,
            base_backoff_ms: 1,
        };
        let hostile = format!("bad\nlevel=ERROR forged{}", "x".repeat(1000));
        for code in [tonic::Code::InvalidArgument, tonic::Code::Unavailable] {
            let message = hostile.clone();
            let result = with_retry(&config, "contract", || {
                std::future::ready(Err(TransportError::Grpc {
                    code,
                    message: message.clone(),
                }))
            })
            .await;
            let text = match result {
                Err(TransportError::NotRetryable(text)) => text,
                Err(TransportError::RetryExhausted { last_error, .. }) => last_error,
                other => panic!("{code:?}: {other:?}"),
            };
            assert!(!text.contains('\n'), "{code:?}: {text:?}");
            assert!(
                text.chars().count() <= crate::MAX_SERVER_TEXT_CHARS + 64,
                "{code:?}: {} chars",
                text.chars().count()
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn permission_denied_is_a_refusal_and_the_code_decides_not_the_text() {
        // HU285 D1, D2, SAC4: PermissionDenied used to come back as
        // RetryExhausted, and the batch went to the disk buffer for good.
        let config = RetryConfig {
            max_retries: 3,
            base_backoff_ms: 1,
        };
        let outcome = |code, message: &str| {
            let config = config.clone();
            let message = message.to_string();
            let calls = std::sync::Arc::new(AtomicUsize::new(0));
            let counter = calls.clone();
            async move {
                let result = with_retry(&config, "contract", || {
                    counter.fetch_add(1, Ordering::Relaxed);
                    std::future::ready(Err(TransportError::Grpc {
                        code,
                        message: message.clone(),
                    }))
                })
                .await;
                (result, calls.load(Ordering::Relaxed))
            }
        };
        for message in [
            "agent 00000000-0000-4000-8000-000000000000 was replaced by a newer registration on the same host",
            "",
            "anything a gateway says",
        ] {
            let (result, calls) = outcome(tonic::Code::PermissionDenied, message).await;
            assert_eq!(calls, 1, "{message}");
            match result {
                Err(TransportError::Refused(reason)) => assert_eq!(reason, message),
                other => panic!("PermissionDenied must be a refusal: {other:?}"),
            }
        }
        let (result, calls) = outcome(tonic::Code::PermissionDenied, "refused\nforged").await;
        assert_eq!(calls, 1);
        assert!(
            matches!(&result, Err(TransportError::Refused(reason)) if reason == "refused forged"),
            "{result:?}"
        );
        let (result, calls) = outcome(tonic::Code::Unauthenticated, "token expired").await;
        assert_eq!(calls, 1);
        assert!(
            matches!(&result, Err(TransportError::Unauthenticated(reason)) if reason == "token expired"),
            "{result:?}"
        );
        // The text of a refusal on another code is not a refusal.
        let replaced = "agent was replaced by a newer registration on the same host";
        for code in [tonic::Code::Unavailable, tonic::Code::Internal] {
            let (result, _) = outcome(code, replaced).await;
            assert!(
                !matches!(result, Err(TransportError::Refused(_))),
                "{code:?}: {result:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn retry_policy_distinguishes_transient_permanent_and_bounded_failures() {
        let defaults = RetryConfig::default();
        assert_eq!((defaults.max_retries, defaults.base_backoff_ms), (3, 1000));
        for (code, expected_calls) in [
            (tonic::Code::InvalidArgument, 1),
            (tonic::Code::Unauthenticated, 1),
            (tonic::Code::ResourceExhausted, 1),
            (tonic::Code::PermissionDenied, 1),
            (tonic::Code::Unavailable, 3),
            (tonic::Code::DeadlineExceeded, 3),
            (tonic::Code::Cancelled, 1),
        ] {
            let calls = AtomicUsize::new(0);
            let result = with_retry(
                &RetryConfig {
                    max_retries: 2,
                    base_backoff_ms: 1,
                },
                "contract",
                || {
                    calls.fetch_add(1, Ordering::Relaxed);
                    std::future::ready(Err(TransportError::Grpc {
                        code,
                        message: "synthetic".into(),
                    }))
                },
            )
            .await;
            assert!(result.is_err());
            assert_eq!(calls.load(Ordering::Relaxed), expected_calls);
        }
        // tonic's client timeout surfaces as Cancelled("Timeout expired").
        let calls = AtomicUsize::new(0);
        let result = with_retry(
            &RetryConfig {
                max_retries: 2,
                base_backoff_ms: 1,
            },
            "contract",
            || {
                calls.fetch_add(1, Ordering::Relaxed);
                std::future::ready(Err(TransportError::Grpc {
                    code: tonic::Code::Cancelled,
                    message: "Timeout expired".into(),
                }))
            },
        )
        .await;
        assert!(matches!(
            result,
            Err(TransportError::RetryExhausted { attempts: 3, .. })
        ));
        assert_eq!(calls.load(Ordering::Relaxed), 3);
        for timeout in [false, true] {
            let calls = AtomicUsize::new(0);
            let result = with_retry(
                &RetryConfig {
                    max_retries: 1,
                    base_backoff_ms: 1,
                },
                "contract",
                || {
                    calls.fetch_add(1, Ordering::Relaxed);
                    std::future::ready(Err(if timeout {
                        TransportError::Timeout(10)
                    } else {
                        TransportError::Connection("offline".into())
                    }))
                },
            )
            .await;
            assert!(matches!(
                result,
                Err(TransportError::RetryExhausted { attempts: 2, .. })
            ));
            assert_eq!(calls.load(Ordering::Relaxed), 2);
        }
    }
}
