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

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        let result =
            tokio::time::timeout(Duration::from_secs(15), channel.connect_and_run(&cancel))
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
        let mut backoff = Duration::from_secs(1);
        const MAX_BACKOFF: Duration = Duration::from_secs(60);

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
            let connect_result = tokio::select! {
                _ = cancel.cancelled() => {
                    info!(agent_id = %self.agent_id, "CommandChannel shutting down mid-connect");
                    return;
                }
                result = self.connect_and_run(&cancel) => result,
            };

            match connect_result {
                Ok(()) => {
                    info!(agent_id = %self.agent_id, "CommandStream closed cleanly");
                    if cancel.is_cancelled() {
                        return;
                    }
                }
                Err(e) => {
                    if cancel.is_cancelled() {
                        return;
                    }
                    warn!(
                        agent_id = %self.agent_id,
                        error = %e,
                        backoff_s = backoff.as_secs(),
                        "CommandStream error, reconnecting"
                    );
                }
            }

            // Exponential backoff before reconnect
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    }

    async fn connect_and_run(
        &self,
        cancel: &tokio_util::sync::CancellationToken,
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

        let response = client
            .command_stream(request)
            .await
            .map_err(|e| CommandError::Transport(e.to_string()))?;

        let mut inbound = response.into_inner();

        // Reset backoff on successful connect (done by caller via Ok return)
        info!(agent_id = %self.agent_id, "CommandStream established");

        loop {
            tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                result = inbound.message() => {
                    match result {
                        Ok(Some(cmd)) => {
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
                        Err(e) => {
                            return Err(CommandError::Transport(e.to_string()));
                        }
                    }
                }
            }
        }
    }
}
