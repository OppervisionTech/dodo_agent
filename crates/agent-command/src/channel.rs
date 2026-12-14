//! CommandChannel — maintains the bidirectional gRPC stream with CommandService.
//!
//! Connects on startup, reconnects with exponential backoff on failure.
//! Reads AgentCommand from server, dispatches to CommandExecutor, sends results back.

use std::sync::Arc;
use std::time::Duration;

use agent_transport::proto::{AgentCommandResult, CommandServiceClient};
use agent_transport::tls::build_grpc_channel;
use agent_transport::TransportConfig;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tracing::{error, info, warn};

use crate::executor::CommandExecutor;
use crate::CommandError;

/// Manages the persistent bidirectional command stream.
/// Spawn via [`CommandChannel::run`] as a background task.
pub struct CommandChannel {
    agent_id: String,
    config: TransportConfig,
    executor: Arc<CommandExecutor>,
}

/// Normal reconnect backoff: 1 s, doubling up to 60 s.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// A refusal comes back within a round trip of the registration (the
/// ingestor checks the agent right after it). A stream still open after
/// this long was accepted, even if the ingestor, which only sends headers
/// with the first command, has said nothing yet (HU285 review I3).
const ACCEPTED_AFTER: Duration = Duration::from_secs(15);

/// What a refused CommandStream means, and what to do about it (HU285 D8).
const REFUSAL_HELP: &str = "remote commands are unavailable until it is accepted again. \
Possible causes: replaced by a newer registration on the same host, agent revoked/disabled/suspended, \
API key revoked, without ingest:write or not the one this agent registered with; as Unauthenticated, \
agent removed or its token expired after a refused refresh or while telemetry is refused. \
If it was replaced and should keep monitoring this host, restart it: it registers again and \
replaces the other registration";

/// The wait before the next connect (HU285 D7): the refusal curve while the
/// server refuses this agent, the normal backoff for anything else.
struct Reconnect {
    normal: Duration,
    refusals: agent_transport::retry::Backoff,
    /// The current wait while refused.
    refused: Option<Duration>,
    credentials: agent_transport::SharedCredentialStatus,
}

impl Reconnect {
    fn new(seed: &str, credentials: agent_transport::SharedCredentialStatus) -> Self {
        Self {
            normal: Duration::from_secs(1),
            refusals: agent_transport::retry::Backoff::new(
                agent_transport::retry::REFUSAL_CURVE,
                seed,
            ),
            refused: None,
            credentials,
        }
    }

    /// The wait after an attempt that ended with `outcome`, which it logs:
    /// one ERROR when a refusal starts, a WARN per attempt after that.
    /// `established` says the server accepted the stream before it ended.
    fn after(
        &mut self,
        agent_id: &str,
        established: bool,
        outcome: &Result<(), CommandError>,
    ) -> Duration {
        let refusal = match outcome {
            Err(CommandError::Refused(reason)) => Some(("PermissionDenied", reason)),
            // During a refusal, after a refused token refresh (review I4) or
            // while the transport is refused (review Q5a: a revoked API key
            // answers 401 on the refresh), an expired JWT is the same refusal.
            Err(CommandError::Unauthenticated(reason))
                if self.refused.is_some()
                    || self.credentials.is_refused()
                    || self.credentials.is_transport_refused() =>
            {
                Some(("Unauthenticated", reason))
            }
            _ => None,
        };
        if let Some((code, reason)) = refusal {
            let wait = self.refusals.next_wait();
            if self.refused.is_some() {
                warn!(
                    agent_id = %agent_id,
                    code = code,
                    reason = %reason,
                    next_attempt_secs = wait.as_secs(),
                    "CommandStream still refused"
                );
            } else {
                error!(
                    agent_id = %agent_id,
                    code = code,
                    reason = %reason,
                    next_attempt_secs = wait.as_secs(),
                    "ingestor refused this agent's CommandStream; {REFUSAL_HELP}"
                );
            }
            self.refused = Some(wait);
            return wait;
        }
        if established {
            // Only a stream the server accepted ends a refusal, and it is
            // also what resets the normal backoff (review I3).
            if self.refused.take().is_some() {
                info!(agent_id = %agent_id, "ingestor accepts this agent's CommandStream again");
            }
            self.refusals.reset();
            self.normal = Duration::from_secs(1);
        } else if let Some(wait) = self.refused {
            // Gateway 502/503, connect timeout, network: it says nothing
            // about the refusal, so the wait stays the same (as the
            // transport's probes, AC6).
            if let Err(e) = outcome {
                warn!(
                    agent_id = %agent_id,
                    error = %e,
                    next_attempt_secs = wait.as_secs(),
                    "CommandStream attempt failed while refused; retrying at the same interval"
                );
            }
            return wait;
        }
        let wait = self.normal;
        self.normal = (self.normal * 2).min(MAX_BACKOFF);
        if let Err(e) = outcome {
            warn!(
                agent_id = %agent_id,
                error = %e,
                backoff_s = wait.as_secs(),
                "CommandStream error, reconnecting"
            );
        }
        wait
    }
}

/// What one connection attempt learned about the server's answer.
#[derive(Default)]
struct Attempt {
    /// When the stream was requested, once connected.
    asked: Option<tokio::time::Instant>,
    /// gRPC response headers arrived.
    answered: bool,
}

impl Attempt {
    /// The server accepted the stream: it answered with gRPC headers, or it
    /// kept the stream open past the time a refusal takes.
    fn established(&self) -> bool {
        self.answered
            || self
                .asked
                .is_some_and(|asked| asked.elapsed() >= ACCEPTED_AFTER)
    }
}

/// Response headers from a gRPC server, not a gateway's HTTP error page.
fn answered_by_grpc(headers: &tonic::metadata::MetadataMap) -> bool {
    headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/grpc"))
}

/// A status that ended the stream. Before the first command, PermissionDenied
/// and Unauthenticated are about this agent's identity, so the code decides
/// and the message only travels sanitized (HU285 D1, D7). After a command,
/// they may be about a result, so they are ordinary transport errors.
fn stream_error(status: &tonic::Status, delivered: bool) -> CommandError {
    let reason = || agent_transport::sanitize_server_text(status.message());
    match status.code() {
        tonic::Code::PermissionDenied if !delivered => CommandError::Refused(reason()),
        tonic::Code::Unauthenticated if !delivered => CommandError::Unauthenticated(reason()),
        // Any other code: the code and the message, as one bounded line.
        code => CommandError::Transport(format!("{code:?}: {}", reason())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Counts the ERROR and WARN events emitted under it.
    #[derive(Clone, Default)]
    struct Levels {
        errors: Arc<AtomicUsize>,
        warnings: Arc<AtomicUsize>,
    }

    impl tracing::Subscriber for Levels {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            match *event.metadata().level() {
                tracing::Level::ERROR => self.errors.fetch_add(1, Ordering::SeqCst),
                tracing::Level::WARN => self.warnings.fetch_add(1, Ordering::SeqCst),
                _ => 0,
            };
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn reconnects_follow_the_refusal_curve_only_while_refused() {
        // HU285 AC12 and D7: one ERROR per refusal, the refusal curve while
        // refused, the normal backoff for anything else. Review I3: during a
        // refusal, an attempt that fails for another reason (gateway 502/503,
        // network) is neutral; only an established stream ends the refusal.
        // Review I4: after a refused token refresh, Unauthenticated is one.
        let levels = Levels::default();
        let around = |wait: Duration, base: u64| {
            let base = Duration::from_secs(base);
            wait >= base.mul_f64(0.8) && wait <= base.mul_f64(1.2) + Duration::from_millis(1)
        };
        let credentials = agent_transport::SharedCredentialStatus::default();
        tracing::subscriber::with_default(levels.clone(), || {
            let mut reconnect = Reconnect::new("agent", credentials.clone());
            let refused = || Err(CommandError::Refused("agent was replaced".into()));
            let unauthenticated = || Err(CommandError::Unauthenticated("expired".into()));
            let broken = || Err(CommandError::Transport("Unavailable: bad gateway".into()));
            for base in [30, 60, 120, 240, 480, 900, 900] {
                let wait = reconnect.after("agent", false, &refused());
                assert!(around(wait, base), "{wait:?} is not {base}s +-20%");
                assert_eq!(
                    reconnect.after("agent", false, &broken()),
                    wait,
                    "a failure that is not a refusal must keep the refusal and its wait"
                );
            }
            // Unauthenticated during a refusal still counts as one.
            let wait = reconnect.after("agent", false, &unauthenticated());
            assert!(around(wait, 900), "{wait:?}");
            assert_eq!(levels.errors.load(Ordering::SeqCst), 1);
            // An established stream ends the refusal and resets both curves,
            // however it ends later.
            assert_eq!(
                reconnect.after("agent", true, &broken()),
                Duration::from_secs(1)
            );
            assert_eq!(
                reconnect.after("agent", false, &broken()),
                Duration::from_secs(2)
            );
            // Outside a refusal, Unauthenticated is an expired JWT.
            assert_eq!(
                reconnect.after("agent", false, &unauthenticated()),
                Duration::from_secs(4)
            );
            assert_eq!(
                reconnect.after("agent", true, &Ok(())),
                Duration::from_secs(1)
            );
            // After a refused token refresh, it is a refusal (review I4).
            credentials.mark_refused();
            let wait = reconnect.after("agent", false, &unauthenticated());
            assert!(around(wait, 30), "a new refusal waited {wait:?}");
        });
        assert_eq!(
            levels.errors.load(Ordering::SeqCst),
            2,
            "one ERROR per refusal"
        );
    }

    #[test]
    fn unauthenticated_while_the_transport_is_refused_is_a_refusal() {
        // HU285 review Q5a: a revoked API key answers 401 on the refresh,
        // which marks nothing, and the transport is refused by
        // PermissionDenied. An idle stream outlives the JWT; when it opens
        // again, Unauthenticated took the normal backoff: a WARN every 60 s,
        // for good. With the transport refused, it is a refusal.
        let around = |wait: Duration, base: u64| {
            let base = Duration::from_secs(base);
            wait >= base.mul_f64(0.8) && wait <= base.mul_f64(1.2) + Duration::from_millis(1)
        };
        let unauthenticated = || Err(CommandError::Unauthenticated("token expired".into()));
        let levels = Levels::default();
        let credentials = agent_transport::SharedCredentialStatus::default();
        credentials.set_transport_refused(true);
        tracing::subscriber::with_default(levels.clone(), || {
            let mut reconnect = Reconnect::new("agent", credentials.clone());
            for base in [30, 60, 120, 240, 480, 900] {
                let wait = reconnect.after("agent", false, &unauthenticated());
                assert!(around(wait, base), "{wait:?} is not {base}s +-20%");
            }
        });
        assert_eq!(levels.errors.load(Ordering::SeqCst), 1);
        assert_eq!(levels.warnings.load(Ordering::SeqCst), 5);
        // The transport accepted: an expired JWT, the normal backoff.
        credentials.set_transport_refused(false);
        let mut reconnect = Reconnect::new("agent", credentials.clone());
        assert_eq!(
            reconnect.after("agent", false, &unauthenticated()),
            Duration::from_secs(1)
        );
        assert_eq!(
            reconnect.after("agent", false, &unauthenticated()),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn a_capture_keeps_the_refusal_error_another_thread_reached_first() {
        // HU300 AC2 (probe A of the HU292 review): tracing caches, for the
        // whole process, whether a callsite is enabled. A thread without a
        // capture that reaches the refusal ERROR first must not hide it from
        // the capture of this thread, which gets its own events only.
        fn refused_once() {
            let refused: Result<(), CommandError> = Err(CommandError::Refused("replaced".into()));
            Reconnect::new("agent", Default::default()).after("agent", false, &refused);
        }
        let levels = Levels::default();
        tracing::subscriber::with_default(levels.clone(), || {
            std::thread::spawn(refused_once)
                .join()
                .expect("other thread");
            refused_once();
        });
        assert_eq!(levels.errors.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn gateway_errors_between_refusals_keep_one_refusal() {
        // HU285 review I3 and M6(c), through run(): a gateway answers 503
        // between the refusals. Each 503 used to end the refusal: one ERROR
        // per refusal and a reconnect every few seconds, for good.
        use crate::test_network::Reply;
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let server = crate::test_network::grpc_reply(move |_| {
            if counted.fetch_add(1, Ordering::SeqCst) % 2 == 0 {
                Reply::TrailersOnly {
                    status: 7,
                    message: "agent was replaced".into(),
                }
            } else {
                Reply::Http(503)
            }
        })
        .await;
        // As main.rs sets it for the channel: no deadline on the stream.
        let config = TransportConfig {
            endpoint_address: server.address.clone(),
            tls_enabled: false,
            timeout_ms: 0,
            ..Default::default()
        };
        let levels = Levels::default();
        let _guard = tracing::subscriber::set_default(levels.clone());
        let cancel = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(CommandChannel::new("agent".into(), config).run(cancel.clone()));
        tokio::time::sleep(Duration::from_secs(3600)).await;
        cancel.cancel();
        task.await.unwrap();
        let connections = calls.load(Ordering::SeqCst);
        assert_eq!(
            levels.errors.load(Ordering::SeqCst),
            1,
            "one ERROR for the whole refusal ({connections} connections)"
        );
        // Waits of 30, 30, 60, 60, ..., 480, 480 s, then 900 s (+-20%):
        // about 13 attempts in an hour.
        assert!(
            (8..=16).contains(&connections),
            "{connections} connections in an hour"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_the_server_accepted_ends_the_refusal_even_without_commands() {
        // HU285 review I3: the ingestor sends no headers before the first
        // command, so an accepted stream may only end, idle, when a gateway
        // times it out. It still ends the refusal, as gRPC headers do.
        use crate::test_network::Reply;
        let refused = || Reply::TrailersOnly {
            status: 7,
            message: "agent was replaced".into(),
        };
        let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = starts.clone();
        let server = crate::test_network::grpc_reply(move |_| {
            let mut seen = seen.lock().unwrap();
            seen.push(tokio::time::Instant::now());
            match seen.len() {
                // Accepted and idle until the gateway gives up.
                2 => Reply::Late {
                    after: Duration::from_secs(60),
                    reply: Box::new(Reply::Http(504)),
                },
                // Accepted: gRPC headers, then a status that is not a refusal.
                4 => Reply::Grpc {
                    status: 14,
                    message: "server shutting down".into(),
                    payload: vec![],
                },
                _ => refused(),
            }
        })
        .await;
        // As main.rs sets it for the channel: no deadline on the stream.
        let config = TransportConfig {
            endpoint_address: server.address.clone(),
            tls_enabled: false,
            timeout_ms: 0,
            ..Default::default()
        };
        let levels = Levels::default();
        let _guard = tracing::subscriber::set_default(levels.clone());
        let cancel = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(CommandChannel::new("agent".into(), config).run(cancel.clone()));
        let five = async {
            while starts.lock().unwrap().len() < 5 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        let reached = tokio::time::timeout(Duration::from_secs(3600), five).await;
        cancel.cancel();
        task.await.unwrap();
        let starts = starts.lock().unwrap().clone();
        assert!(reached.is_ok(), "{} connections in an hour", starts.len());
        // Each acceptance reset the backoff: 1 s, not a refusal wait.
        let idle_ended = starts[1] + Duration::from_secs(60);
        assert!(
            starts[2] - idle_ended <= Duration::from_secs(2),
            "after the idle stream: {:?}",
            starts[2] - idle_ended
        );
        assert!(
            starts[4] - starts[3] <= Duration::from_secs(2),
            "after the gRPC answer: {:?}",
            starts[4] - starts[3]
        );
        assert_eq!(
            levels.errors.load(Ordering::SeqCst),
            3,
            "one ERROR per refusal, and each acceptance ended one"
        );
    }

    #[tokio::test]
    async fn a_refusal_before_the_first_command_is_typed_and_later_ones_are_not() {
        // HU285 AC12, D7 and SAC4: the status code decides; the message only
        // travels sanitized. After a command, PermissionDenied may be about a
        // result, so it is an ordinary transport error.
        use crate::test_network::Reply;
        let command = agent_transport::proto::AgentCommand {
            command_id: "command".into(),
            ..Default::default()
        }
        .encode_to_vec();
        type Case = (Box<dyn Fn() -> Reply + Send + Sync>, &'static str);
        let cases: Vec<Case> = vec![
            (
                Box::new(|| Reply::TrailersOnly {
                    status: 7,
                    message: "agent%20was%20replaced%0Aforged".into(),
                }),
                "refused",
            ),
            (
                Box::new(|| Reply::Grpc {
                    status: 7,
                    message: String::new(),
                    payload: vec![],
                }),
                "refused",
            ),
            (Box::new(|| Reply::Http(403)), "refused"),
            (
                Box::new(|| Reply::TrailersOnly {
                    status: 16,
                    message: String::new(),
                }),
                "unauthenticated",
            ),
            (
                Box::new(move || Reply::Grpc {
                    status: 7,
                    message: "result is not a pending command".into(),
                    payload: command.clone(),
                }),
                "transport",
            ),
            (
                Box::new(|| Reply::Grpc {
                    status: 14,
                    message: "was replaced by a newer registration on the same host".into(),
                    payload: vec![],
                }),
                "transport",
            ),
            (
                Box::new(|| Reply::TrailersOnly {
                    status: 13,
                    message: format!("internal%0Alevel=ERROR forged{}", "x".repeat(1000)),
                }),
                "transport",
            ),
        ];
        for (reply, expected) in cases {
            let server = crate::test_network::grpc_reply(move |_| reply()).await;
            let config = TransportConfig {
                endpoint_address: server.address.clone(),
                tls_enabled: false,
                ..Default::default()
            };
            let channel = CommandChannel::new("agent".into(), config);
            let cancel = tokio_util::sync::CancellationToken::new();
            let result = tokio::time::timeout(
                Duration::from_secs(5),
                channel.connect_and_run(&cancel, &mut Attempt::default()),
            )
            .await
            .expect("the stream must end");
            let kind = match &result {
                Err(CommandError::Refused(reason)) => {
                    assert!(!reason.chars().any(char::is_control), "{reason:?}");
                    "refused"
                }
                Err(CommandError::Unauthenticated(_)) => "unauthenticated",
                Err(CommandError::Transport(text)) => {
                    // HU285 review M2: one bounded line, as the refusals.
                    assert!(!text.contains('\n'), "{text:?}");
                    assert!(
                        text.chars().count() <= agent_transport::MAX_SERVER_TEXT_CHARS + 32,
                        "{} chars",
                        text.chars().count()
                    );
                    "transport"
                }
                _ => "other",
            };
            assert_eq!(kind, expected, "{result:?}");
        }
    }

    #[tokio::test]
    async fn a_mute_server_fails_the_connect_so_the_channel_can_back_off() {
        // HU281 AC4: a server that accepts TCP and never answers the TLS
        // handshake used to hold connect_and_run forever, so the reconnect
        // loop never reached its backoff. It now fails within the deadline.
        let server = crate::test_network::mute().await;
        let config = TransportConfig {
            endpoint_address: server.address.clone(),
            timeout_ms: 0,
            ..Default::default()
        };
        let channel = CommandChannel::new("agent".into(), config);
        let cancel = tokio_util::sync::CancellationToken::new();
        let result = tokio::time::timeout(
            Duration::from_secs(15),
            channel.connect_and_run(&cancel, &mut Attempt::default()),
        )
        .await
        .expect("connect_and_run must give up within the connect deadline");
        let Err(CommandError::Transport(message)) = result else {
            panic!("expected a transport error: {result:?}");
        };
        assert!(message.contains("timed out"), "{message}");
    }

    #[tokio::test]
    async fn shutdown_interrupts_initial_connect_and_reconnect_backoff() {
        let cancel = tokio_util::sync::CancellationToken::new();
        cancel.cancel();
        CommandChannel::new("agent".into(), TransportConfig::default())
            .run(cancel)
            .await;
        let config = TransportConfig {
            endpoint_address: "127.0.0.1:1".into(),
            tls_enabled: false,
            ..Default::default()
        };
        let cancel = tokio_util::sync::CancellationToken::new();
        let channel = CommandChannel::new("agent".into(), config);
        let task = tokio::spawn(channel.run(cancel.clone()));
        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn actual_stream_registers_authenticated_agent_and_cancels_without_commands() {
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let server = crate::test_network::grpc(move |request| {
            assert_eq!(
                request.uri().path(),
                "/dodo.proto.v1.CommandService/CommandStream"
            );
            assert_eq!(request.headers()["authorization"], "Bearer synthetic-token");
            assert_eq!(request.headers()["x-api-key"], "synthetic-key");
            let registration = AgentCommandResult::decode(&request.body()[5..]).unwrap();
            assert_eq!(registration.agent_id, "agent");
            assert!(registration.success);
            observed.fetch_add(1, Ordering::SeqCst);
            (
                0,
                agent_transport::proto::AgentCommand {
                    command_id: "empty-command".into(),
                    ..Default::default()
                }
                .encode_to_vec(),
            )
        })
        .await;
        let config = TransportConfig {
            endpoint_address: server.address.clone(),
            tls_enabled: false,
            api_key: Some("synthetic-key".into()),
            ..Default::default()
        };
        *config.agent_jwt.write().unwrap() = Some("synthetic-token".into());
        let cancel = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(CommandChannel::new("agent".into(), config).run(cancel.clone()));
        tokio::time::timeout(Duration::from_secs(2), async {
            while calls.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

impl CommandChannel {
    pub fn new(agent_id: String, config: TransportConfig) -> Self {
        Self {
            agent_id,
            config,
            executor: Arc::new(CommandExecutor::default()),
        }
    }

    /// Run the command channel loop. Reconnects automatically.
    /// Exits only when the cancellation token is triggered.
    pub async fn run(self, cancel: tokio_util::sync::CancellationToken) {
        let mut reconnect = Reconnect::new(&self.agent_id, self.config.credentials.clone());

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    info!(agent_id = %self.agent_id, "CommandChannel shutting down");
                    return;
                }
                _ = async {} => {}
            }

            info!(agent_id = %self.agent_id, "connecting CommandStream");

            // A hung DNS/TCP/TLS handshake inside connect_and_run is otherwise
            // uninterruptible: tls.rs's connect_timeout bounds it eventually,
            // but shutdown must not have to wait that long — select against
            // cancellation so a shutdown mid-connect returns immediately.
            let mut attempt = Attempt::default();
            let connect_result = tokio::select! {
                _ = cancel.cancelled() => {
                    info!(agent_id = %self.agent_id, "CommandChannel shutting down mid-connect");
                    return;
                }
                result = self.connect_and_run(&cancel, &mut attempt) => result,
            };

            if connect_result.is_ok() {
                info!(agent_id = %self.agent_id, "CommandStream closed cleanly");
            }
            if cancel.is_cancelled() {
                return;
            }
            let wait = reconnect.after(&self.agent_id, attempt.established(), &connect_result);

            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// One connection. `attempt` records what the server answered, for the
    /// caller to tell an accepted stream from a refused one.
    async fn connect_and_run(
        &self,
        cancel: &tokio_util::sync::CancellationToken,
        attempt: &mut Attempt,
    ) -> Result<(), CommandError> {
        let channel = build_grpc_channel(&self.config)
            .await
            .map_err(|e| CommandError::Transport(e.to_string()))?;

        let mut client = CommandServiceClient::new(channel);

        // Channel for result messages from executor → stream sender
        let (result_tx, result_rx) = mpsc::channel::<AgentCommandResult>(32);

        // Send a registration ping so the server learns our agent_id
        result_tx
            .send(AgentCommandResult {
                command_id: String::new(),
                agent_id: self.agent_id.clone(),
                success: true,
                output: String::new(),
                error: String::new(),
            })
            .await
            .map_err(|_| CommandError::Transport("result channel closed".into()))?;

        let outbound = ReceiverStream::new(result_rx);
        let mut request = tonic::Request::new(outbound);
        agent_transport::attach_auth_metadata(&mut request, &self.config);

        attempt.asked = Some(tokio::time::Instant::now());
        let response = client
            .command_stream(request)
            .await
            .map_err(|status| stream_error(&status, false))?;

        // gRPC headers: the server accepted this agent, so the caller ends a
        // refusal and resets the backoff (HU285 review I3). A gateway's HTTP
        // error also gets here, without them; its status comes with the
        // first message.
        attempt.answered = answered_by_grpc(response.metadata());
        if attempt.answered {
            info!(agent_id = %self.agent_id, "CommandStream established");
        }
        let mut inbound = response.into_inner();

        let mut delivered = false;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                result = inbound.message() => {
                    match result {
                        Ok(Some(cmd)) => {
                            delivered = true;
                            let agent_id = self.agent_id.clone();
                            let executor = self.executor.clone();
                            let tx = result_tx.clone();

                            tokio::spawn(async move {
                                let command_id = cmd.command_id.clone();
                                let timeout_s = cmd.timeout_s;

                                let (success, output, error) = if let Some(ref payload) = cmd.payload {
                                    match executor.execute(payload, timeout_s).await {
                                        Ok(out) => (true, out, String::new()),
                                        Err(e) => (false, String::new(), e.to_string()),
                                    }
                                } else {
                                    (false, String::new(), "no command payload".into())
                                };

                                let result = AgentCommandResult {
                                    command_id,
                                    agent_id,
                                    success,
                                    output,
                                    error,
                                };

                                if let Err(e) = tx.send(result).await {
                                    error!(error = %e, "failed to send command result");
                                }
                            });
                        }
                        Ok(None) => {
                            info!(agent_id = %self.agent_id, "CommandStream server closed");
                            return Ok(());
                        }
                        Err(status) => {
                            return Err(stream_error(&status, delivered));
                        }
                    }
                }
            }
        }
    }
}
