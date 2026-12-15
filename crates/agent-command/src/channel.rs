//! CommandChannel — maintains the bidirectional gRPC stream with CommandService.
//!
//! Connects on startup, reconnects with exponential backoff on failure.
//! Reads AgentCommand from server, dispatches to CommandExecutor, sends results back.

use std::sync::atomic::{AtomicUsize, Ordering};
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
    /// How often the open stream checks whether the agent JWT was renewed.
    token_check: Duration,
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

    /// The `authorization` of each stream and the messages it sent, recorded
    /// once the client half-closes. Like the ingestor, it sends headers only
    /// with a command: here one, on the first stream.
    type Streams = Arc<std::sync::Mutex<Vec<(String, Vec<AgentCommandResult>)>>>;

    async fn command_server() -> (String, Streams, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let ended: Streams = Default::default();
        let opened = Arc::new(AtomicUsize::new(0));
        let (streams, count) = (ended.clone(), opened.clone());
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (streams, count) = (streams.clone(), count.clone());
                tokio::spawn(async move {
                    let mut connection = h2::server::handshake(socket).await.unwrap();
                    while let Some(Ok((request, mut response))) = connection.accept().await {
                        let (streams, count) = (streams.clone(), count.clone());
                        tokio::spawn(async move {
                            let (parts, mut body) = request.into_parts();
                            let token = parts.headers["authorization"].to_str().unwrap().into();
                            let first = count.fetch_add(1, Ordering::SeqCst) == 0;
                            let headers = http::Response::builder()
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let mut reply = None;
                            if first {
                                let command = agent_transport::proto::AgentCommand {
                                    command_id: "command".into(),
                                    ..Default::default()
                                }
                                .encode_to_vec();
                                let mut frame = vec![0];
                                frame.extend_from_slice(&(command.len() as u32).to_be_bytes());
                                frame.extend_from_slice(&command);
                                let mut stream =
                                    response.send_response(headers.clone(), false).unwrap();
                                stream.send_data(frame.into(), false).unwrap();
                                reply = Some(stream);
                            }
                            let mut data = Vec::new();
                            while let Some(Ok(bytes)) = body.data().await {
                                data.extend_from_slice(&bytes);
                                let _ = body.flow_control().release_capacity(bytes.len());
                            }
                            let mut messages = Vec::new();
                            let mut rest = &data[..];
                            while rest.len() >= 5 {
                                let end =
                                    5 + u32::from_be_bytes(rest[1..5].try_into().unwrap()) as usize;
                                messages.push(AgentCommandResult::decode(&rest[5..end]).unwrap());
                                rest = &rest[end..];
                            }
                            streams.lock().unwrap().push((token, messages));
                            let mut reply = reply
                                .unwrap_or_else(|| response.send_response(headers, false).unwrap());
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            let _ = reply.send_trailers(trailers);
                        });
                    }
                });
            }
        });
        (address, ended, opened)
    }

    async fn until(mut condition: impl FnMut() -> bool) -> bool {
        tokio::time::timeout(Duration::from_secs(20), async {
            while !condition() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn a_renewed_token_reopens_the_stream_after_the_results_are_sent() {
        // HU311: the stream kept the token it was opened with, so commands
        // stopped working once that token expired.
        let (address, ended, opened) = command_server().await;
        let config = TransportConfig {
            endpoint_address: address,
            tls_enabled: false,
            ..Default::default()
        };
        let token = config.agent_jwt.clone();
        *token.write().unwrap() = Some("first".into());
        let mut channel = CommandChannel::new("agent".into(), config);
        channel.token_check = Duration::from_millis(20);
        let cancel = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(channel.run(cancel.clone()));
        assert!(until(|| opened.load(Ordering::SeqCst) == 1).await);
        // Time for the command to arrive and be answered; the same token
        // keeps the stream open.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(ended.lock().unwrap().is_empty());

        *token.write().unwrap() = Some("second".into());
        assert!(
            until(|| opened.load(Ordering::SeqCst) == 2).await,
            "the stream was not reopened"
        );
        *token.write().unwrap() = Some("third".into());
        assert!(until(|| ended.lock().unwrap().len() == 2).await);
        cancel.cancel();
        task.await.unwrap();

        let ended = ended.lock().unwrap();
        assert_eq!(ended[0].0, "Bearer first");
        let answered: Vec<_> = ended[0].1.iter().map(|m| m.command_id.as_str()).collect();
        assert_eq!(answered, ["", "command"], "registration, then the result");
        assert_eq!(ended[1].0, "Bearer second");
    }

    #[tokio::test(start_paused = true)]
    async fn the_stream_is_not_reopened_while_a_command_runs() {
        let token = agent_transport::SharedToken::default();
        *token.write().unwrap() = Some("second".into());
        let used = Some("first".to_string());
        let running = AtomicUsize::new(1);
        let renewed = token_renewed(&token, &used, &running, Duration::from_secs(1));
        tokio::pin!(renewed);
        let hour = Duration::from_secs(3600);
        assert!(tokio::time::timeout(hour, &mut renewed).await.is_err());
        running.store(0, Ordering::SeqCst);
        assert!(tokio::time::timeout(hour, &mut renewed).await.is_ok());

        // A token that was not renewed (same, or gone) never reopens it.
        for current in [Some("first".to_string()), None] {
            *token.write().unwrap() = current;
            let idle = token_renewed(&token, &used, &running, Duration::from_secs(1));
            assert!(tokio::time::timeout(hour, idle).await.is_err());
        }
    }

    #[test]
    fn reconnects_follow_the_refusal_curve_only_while_refused() {
        // HU285 AC12 and D7: one ERROR per refusal, the refusal curve while
        // refused, the normal backoff for anything else. Review I3: during a
        // refusal, an attempt that fails for another reason (gateway 502/503,
        // network) is neutral; only an established stream ends the refusal.
        // Review I4: after a refused token refresh, Unauthenticated is one.
        let (logs, _guard) = crate::test_logs::capture();
        let around = |wait: Duration, base: u64| {
            let base = Duration::from_secs(base);
            wait >= base.mul_f64(0.8) && wait <= base.mul_f64(1.2) + Duration::from_millis(1)
        };
        let credentials = agent_transport::SharedCredentialStatus::default();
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
        let errors = logs.agent_at("ERROR");
        assert_eq!(errors.len(), 1, "{errors:?}");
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
        let errors = logs.agent_at("ERROR");
        assert_eq!(errors.len(), 2, "one ERROR per refusal: {errors:?}");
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
        let credentials = agent_transport::SharedCredentialStatus::default();
        credentials.set_transport_refused(true);
        let (logs, capturing) = crate::test_logs::capture();
        let mut reconnect = Reconnect::new("agent", credentials.clone());
        for base in [30, 60, 120, 240, 480, 900] {
            let wait = reconnect.after("agent", false, &unauthenticated());
            assert!(around(wait, base), "{wait:?} is not {base}s +-20%");
        }
        drop(capturing);
        let errors = logs.agent_at("ERROR");
        assert_eq!(errors.len(), 1, "{errors:?}");
        let warns = logs.agent_at("WARN");
        assert_eq!(warns.len(), 5, "{warns:?}");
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
        let (logs, _guard) = crate::test_logs::capture();
        std::thread::spawn(refused_once)
            .join()
            .expect("other thread");
        refused_once();
        let errors = logs.agent_at("ERROR");
        assert_eq!(errors.len(), 1, "the ERROR of this thread: {errors:?}");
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
        let (logs, _guard) = crate::test_logs::capture();
        let cancel = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(CommandChannel::new("agent".into(), config).run(cancel.clone()));
        tokio::time::sleep(Duration::from_secs(3600)).await;
        cancel.cancel();
        task.await.unwrap();
        let connections = calls.load(Ordering::SeqCst);
        assert_eq!(
            logs.agent_at("ERROR").len(),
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
        let (logs, _guard) = crate::test_logs::capture();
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
            logs.agent_at("ERROR").len(),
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
                Duration::from_secs(30),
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
            Duration::from_secs(30),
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
            token_check: Duration::from_secs(1),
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
        // Taking the sender half-closes the stream once the results in
        // flight are sent (HU311).
        let results = std::sync::Mutex::new(Some(result_tx));
        let running = Arc::new(AtomicUsize::new(0));
        let used = current_token(&self.config.agent_jwt);
        let mut request = tonic::Request::new(outbound);
        agent_transport::attach_auth_metadata(&mut request, &self.config);

        let serve = async {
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
                                let Some(tx) = results.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
                                    warn!(command_id = %cmd.command_id, "command arrived while the CommandStream was reopening: not executed");
                                    continue;
                                };
                                let guard = Running::new(running.clone());
                                let agent_id = self.agent_id.clone();
                                let executor = self.executor.clone();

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
                                    drop(guard);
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
        };
        // The stream keeps the token it was opened with, and the ingestor
        // checks it on every command and result: reopen once it is renewed.
        let reopen = async {
            token_renewed(&self.config.agent_jwt, &used, &running, self.token_check).await;
            info!(agent_id = %self.agent_id, "agent token renewed: reopening CommandStream");
            results.lock().unwrap_or_else(|e| e.into_inner()).take();
            std::future::pending().await
        };
        tokio::select! {
            result = serve => result,
            never = reopen => never,
        }
    }
}

fn current_token(token: &agent_transport::SharedToken) -> Option<String> {
    token.read().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Completes once there is a token other than `used` and no command is
/// running, so no result is left to go out on the old stream.
async fn token_renewed(
    token: &agent_transport::SharedToken,
    used: &Option<String>,
    running: &AtomicUsize,
    check: Duration,
) {
    loop {
        tokio::time::sleep(check).await;
        let current = current_token(token);
        if current.is_some() && current != *used && running.load(Ordering::SeqCst) == 0 {
            return;
        }
    }
}

/// Counts a command as running until dropped, also if its task panics.
struct Running(Arc<AtomicUsize>);

impl Running {
    fn new(count: Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(count)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
