use crate::proto::{self, IngestorServiceClient};
use crate::retry::{with_retry, RetryConfig};
use crate::{attach_auth_metadata, SubmitResult, TransportConfig, TransportError, TransportResult};
use agent_core::Envelope;
use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

/// Upper bound for one SubmitBatch request, under the ingestor's 4 MB default.
const MAX_REQUEST_BYTES: usize = 3 * 1024 * 1024;

/// Split envelopes into chunks whose encoded size stays under `max_bytes`.
/// A single envelope larger than the limit goes alone (the server decides).
fn split_by_size(
    envelopes: Vec<proto::AgentEnvelope>,
    max_bytes: usize,
) -> Vec<Vec<proto::AgentEnvelope>> {
    use prost::Message;
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut size = 0usize;
    for env in envelopes {
        // field tag + length prefix per repeated element
        let len = env.encoded_len() + 10;
        if !current.is_empty() && size + len > max_bytes {
            chunks.push(std::mem::take(&mut current));
            size = 0;
        }
        size += len;
        current.push(env);
    }
    if !current.is_empty() || chunks.is_empty() {
        chunks.push(current);
    }
    chunks
}

/// gRPC client for submitting batches to the Ingestor via Kong.
pub struct GrpcClient {
    config: TransportConfig,
    channel: Arc<Mutex<Option<tonic::transport::Channel>>>,
}

impl GrpcClient {
    pub fn new(config: TransportConfig) -> Self {
        Self {
            config,
            channel: Arc::new(Mutex::new(None)),
        }
    }

    /// Ensure connection is established, reconnecting if needed.
    async fn ensure_connected(&self) -> TransportResult<tonic::transport::Channel> {
        let mut guard = self.channel.lock().await;
        if let Some(ref ch) = *guard {
            return Ok(ch.clone());
        }

        info!(
            endpoint = %self.config.endpoint_address,
            "connecting to ingestor via gRPC+mTLS"
        );

        let channel = crate::tls::build_grpc_channel(&self.config).await?;
        *guard = Some(channel.clone());
        Ok(channel)
    }

    /// Submit a batch of envelopes to the ingestor.
    pub async fn submit_batch(
        &self,
        envelopes: Vec<Envelope>,
        agent_state: &agent_core::AgentState,
    ) -> TransportResult<SubmitResult> {
        let batch_size = envelopes.len();
        let start = std::time::Instant::now();

        let proto_envelopes = Self::build_proto_envelopes(&envelopes, agent_state);

        let retry_config = RetryConfig {
            max_retries: self.config.retry_max,
            base_backoff_ms: self.config.retry_backoff_ms,
        };

        // The ingestor rejects requests above its gRPC limit (4 MB by
        // default) as non-retryable, so a busy node's log batch would never
        // drain. Send it in size-bounded chunks instead.
        let mut result: TransportResult<SubmitResult> = Ok(SubmitResult {
            accepted: 0,
            rejected: 0,
            errors: Vec::new(),
        });
        for chunk in split_by_size(proto_envelopes, MAX_REQUEST_BYTES) {
            let part = with_retry(&retry_config, "submit_batch", || {
                let batch = chunk.clone();
                let this = &self;
                async move { this.attempt(batch).await }
            })
            .await;
            match (&mut result, part) {
                (Ok(total), Ok(p)) => {
                    total.accepted += p.accepted;
                    total.rejected += p.rejected;
                    total.errors.extend(p.errors);
                }
                (_, Err(e)) => {
                    result = Err(e);
                    break;
                }
                _ => {}
            }
        }

        let elapsed = start.elapsed();
        match &result {
            Ok(r) => {
                info!(
                    batch_size = batch_size,
                    accepted = r.accepted,
                    rejected = r.rejected,
                    latency_ms = elapsed.as_millis() as u64,
                    "batch submitted successfully"
                );
            }
            // A refusal is logged once by the transport loop (HU285 D8).
            Err(e @ TransportError::Refused(_)) => {
                debug!(
                    batch_size = batch_size,
                    error = %e,
                    latency_ms = elapsed.as_millis() as u64,
                    "batch refused"
                );
                // Clear channel to force reconnect on next attempt
                let mut guard = self.channel.lock().await;
                *guard = None;
            }
            Err(e) => {
                warn!(
                    batch_size = batch_size,
                    error = %e,
                    latency_ms = elapsed.as_millis() as u64,
                    "batch submission failed"
                );
                // Clear channel to force reconnect on next attempt
                let mut guard = self.channel.lock().await;
                *guard = None;
            }
        }

        result
    }

    /// One send, with a deadline that also covers the cached channel's own
    /// reconnects: the connect deadline only bounds the first connect, and
    /// `timeout_ms` starts only once the channel is ready (HU281). A stuck
    /// channel is dropped so the next attempt connects from scratch.
    async fn attempt(&self, batch: Vec<proto::AgentEnvelope>) -> TransportResult<SubmitResult> {
        let deadline = self.attempt_deadline();
        let sent = tokio::time::timeout(deadline, async {
            let channel = self.ensure_connected().await?;
            self.do_submit(channel, batch).await
        })
        .await;
        match sent {
            Ok(Err(e @ TransportError::Unresponsive(_))) => {
                self.disconnect().await;
                Err(e)
            }
            Ok(result) => result,
            Err(_) => {
                self.disconnect().await;
                Err(TransportError::Unresponsive(format!(
                    "{}: no answer within {}s",
                    self.config.endpoint_address,
                    deadline.as_secs()
                )))
            }
        }
    }

    /// Connect deadline plus the per-call timeout (30 s when there is none).
    fn attempt_deadline(&self) -> std::time::Duration {
        let call = if self.config.timeout_ms > 0 {
            std::time::Duration::from_millis(u64::from(self.config.timeout_ms))
        } else {
            std::time::Duration::from_secs(30)
        };
        crate::tls::CONNECT_DEADLINE + call
    }

    async fn do_submit(
        &self,
        channel: tonic::transport::Channel,
        envelopes: Vec<proto::AgentEnvelope>,
    ) -> TransportResult<SubmitResult> {
        let count = envelopes.len();
        let mut client = IngestorServiceClient::new(channel);
        let mut request = tonic::Request::new(proto::SubmitBatchRequest { envelopes });

        attach_auth_metadata(&mut request, &self.config);

        let response = client
            .submit_batch(request)
            .await
            .map_err(|e| TransportError::Grpc {
                code: e.code(),
                message: e.message().to_string(),
            })?;
        let resp = response.into_inner();
        if u64::from(resp.accepted) + u64::from(resp.rejected) != count as u64 {
            return Err(TransportError::NotRetryable(
                "invalid upstream acknowledgement count".into(),
            ));
        }
        Ok(SubmitResult {
            accepted: resp.accepted,
            rejected: resp.rejected,
            errors: resp.errors,
        })
    }

    fn build_proto_envelopes(
        envelopes: &[Envelope],
        agent_state: &agent_core::AgentState,
    ) -> Vec<proto::AgentEnvelope> {
        envelopes
            .iter()
            .map(|env| proto::AgentEnvelope {
                agent_id: agent_state.agent_id.clone(),
                agent_version: agent_state.agent_version.clone(),
                agent_variant: agent_state.agent_variant.clone(),
                host_id: agent_state.host_id.clone(),
                hostname: agent_state.hostname.clone(),
                os_family: agent_state.os_family.clone(),
                cluster_id: String::new(),
                timestamp_unix_ns: env.timestamp_unix_ns,
                sequence_id: 0,
                signal_type: match env.signal_type {
                    agent_core::SignalType::Metric => proto::SignalType::Metric as i32,
                    agent_core::SignalType::Log => proto::SignalType::Log as i32,
                    agent_core::SignalType::Trace => proto::SignalType::Trace as i32,
                    agent_core::SignalType::Event => proto::SignalType::Event as i32,
                    agent_core::SignalType::Inventory => proto::SignalType::Inventory as i32,
                    agent_core::SignalType::Heartbeat => proto::SignalType::Heartbeat as i32,
                    agent_core::SignalType::SecurityEvent => {
                        proto::SignalType::SecurityEvent as i32
                    }
                    agent_core::SignalType::CustomEvent => proto::SignalType::CustomEvent as i32,
                },
                payload: env.payload.clone(),
                compression: proto::Compression::None as i32,
                buffered: env.buffered,
                retry_count: env.retry_count,
            })
            .collect()
    }

    /// Disconnect and clean up.
    pub async fn disconnect(&self) {
        let mut guard = self.channel.lock().await;
        *guard = None;
        info!("gRPC client disconnected");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_oversized_batches_by_encoded_size() {
        let env = |n: usize| proto::AgentEnvelope {
            payload: vec![7; n],
            ..Default::default()
        };
        let chunks = split_by_size((0..10).map(|_| env(1000)).collect(), 3000);
        assert!(chunks.len() > 1);
        assert_eq!(chunks.iter().map(Vec::len).sum::<usize>(), 10);
        for c in &chunks {
            let bytes: usize = c.iter().map(|e| prost::Message::encoded_len(e) + 10).sum();
            assert!(bytes <= 3000 || c.len() == 1);
        }
        assert_eq!(split_by_size(vec![], 3000).len(), 1);
    }
    use prost::Message;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn state() -> agent_core::AgentState {
        agent_core::AgentState::new(
            "agent".into(),
            "version".into(),
            "linux".into(),
            "hostname".into(),
            "host-id".into(),
            "linux".into(),
        )
    }
    fn envelopes() -> Vec<Envelope> {
        [
            agent_core::SignalType::Metric,
            agent_core::SignalType::Log,
            agent_core::SignalType::Trace,
            agent_core::SignalType::Event,
            agent_core::SignalType::Inventory,
            agent_core::SignalType::Heartbeat,
            agent_core::SignalType::SecurityEvent,
            agent_core::SignalType::CustomEvent,
        ]
        .into_iter()
        .map(|signal_type| Envelope {
            signal_type,
            payload: vec![42],
            timestamp_unix_ns: 123,
            buffered: true,
            retry_count: 2,
        })
        .collect()
    }

    #[test]
    fn wire_envelopes_carry_only_enrolled_identity_and_canonical_compression() {
        let messages = GrpcClient::build_proto_envelopes(&envelopes(), &state());
        for (index, message) in messages.iter().enumerate() {
            assert_eq!(message.signal_type, index as i32 + 1);
            assert_eq!(message.compression, 1);
            assert_eq!(message.agent_id, "agent");
            assert_eq!(message.host_id, "host-id");
            assert_eq!(message.hostname, "hostname");
            assert_eq!(message.agent_version, "version");
            assert_eq!(message.agent_variant, "linux");
            assert_eq!(message.os_family, "linux");
            assert_eq!(message.timestamp_unix_ns, 123);
            assert_eq!(message.payload, vec![42]);
            assert!(message.buffered);
            assert_eq!(message.retry_count, 2);
        }
    }

    /// A TLS gRPC server that answers one SubmitBatch on the first connection,
    /// drops it, and then accepts every later connection without ever answering
    /// the TLS handshake: Kong restarting behind a stuck LB (HU281 review).
    /// Returns the address and the CA file to trust.
    async fn answers_once_then_mute(
        directory: &crate::test_network::Directory,
    ) -> (String, String, tokio::task::JoinHandle<()>) {
        use tokio_rustls::rustls;
        let mut ca_params = rcgen::CertificateParams::default();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::Certificate::from_params(ca_params).expect("CA");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new());
        params.subject_alt_names = vec![rcgen::SanType::IpAddress(
            std::net::Ipv4Addr::LOCALHOST.into(),
        )];
        let cert = rcgen::Certificate::from_params(params).expect("server cert");
        let chain = vec![rustls::pki_types::CertificateDer::from(
            cert.serialize_der_with_signer(&ca).expect("sign"),
        )];
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.serialize_private_key_der().into());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server TLS");
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let ca_path = directory.0.join("ca.pem");
        std::fs::write(&ca_path, ca.serialize_pem().expect("CA pem")).expect("write CA");
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            let mut first = true;
            while let Ok((socket, _)) = listener.accept().await {
                if !first {
                    held.push(socket);
                    continue;
                }
                first = false;
                let Ok(stream) = acceptor.accept(socket).await else {
                    continue;
                };
                let Ok(mut connection) = h2::server::handshake(stream).await else {
                    continue;
                };
                if let Some(Ok((request, mut respond))) = connection.accept().await {
                    let mut body = request.into_body();
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                    let headers = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .expect("headers");
                    if let Ok(mut stream) = respond.send_response(headers, false) {
                        let payload = proto::SubmitBatchResponse {
                            accepted: 1,
                            rejected: 0,
                            errors: vec![],
                        }
                        .encode_to_vec();
                        let mut frame = vec![0];
                        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                        frame.extend_from_slice(&payload);
                        let _ = stream.send_data(frame.into(), false);
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse().expect("status"));
                        let _ = stream.send_trailers(trailers);
                    }
                    // Drive the connection long enough to flush the answer.
                    let _ =
                        tokio::time::timeout(Duration::from_millis(300), connection.accept()).await;
                }
            }
        });
        (address, ca_path.to_str().expect("path").to_string(), task)
    }

    #[tokio::test]
    async fn a_channel_that_goes_mute_after_connecting_gives_up_within_the_attempt_deadline() {
        // HU281 review: the connect deadline covered only the first connect.
        // The cached channel reconnects on its own, and that reconnect had no
        // deadline at all: the second send hung for good (timeout_ms starts
        // only once the channel is ready).
        let directory = crate::test_network::Directory::new();
        let (address, ca, _server) = answers_once_then_mute(&directory).await;
        let client = GrpcClient::new(TransportConfig {
            endpoint_address: address,
            ca_cert_path: ca,
            timeout_ms: 2000,
            retry_max: 0,
            ..Default::default()
        });
        let state = state();
        client
            .submit_batch(envelopes()[..1].to_vec(), &state)
            .await
            .expect("the first send is answered");
        // Let the channel notice the dropped connection and start its own
        // reconnect, which now meets a mute TLS handshake.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut outcomes = Vec::new();
        for _ in 0..3 {
            let started = std::time::Instant::now();
            let outcome = tokio::time::timeout(
                Duration::from_secs(20),
                client.submit_batch(envelopes()[..1].to_vec(), &state),
            )
            .await
            .expect("no send may hang past the attempt deadline");
            assert!(started.elapsed() < Duration::from_secs(15), "{outcome:?}");
            let unresponsive = matches!(outcome, Err(TransportError::Unresponsive(_)));
            outcomes.push(format!("{outcome:?}"));
            if unresponsive {
                return;
            }
        }
        panic!("the stuck upstream was never reported as unresponsive: {outcomes:?}");
    }

    #[tokio::test]
    async fn an_unresponsive_upstream_is_not_retried() {
        // HU281 review: with retry_max 3 (the staging config) a mute upstream
        // took 4 x 10 s plus backoff per batch; the disk is where it belongs.
        let server = crate::test_network::mute().await;
        let client = GrpcClient::new(TransportConfig {
            endpoint_address: server.address.clone(),
            timeout_ms: 2000,
            retry_max: 3,
            retry_backoff_ms: 1000,
            ..Default::default()
        });
        let state = state();
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            client.submit_batch(envelopes()[..1].to_vec(), &state),
        )
        .await
        .expect("the send must give up");
        assert!(
            matches!(result, Err(TransportError::Unresponsive(_))),
            "{result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(13),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_refusal_from_the_ingestor_or_a_gateway_is_not_retried() {
        // HU285 SAC3, SAC4: PermissionDenied with a message (percent-encoded
        // line break included), without one (trailers only), or an HTTP 403
        // with no gRPC status at all is a refusal, sent once.
        use crate::test_network::Reply;
        type Case = (fn() -> Reply, &'static str);
        let cases: [Case; 3] = [
            (
                || Reply::Grpc {
                    status: 7,
                    message: "agent%20was%20replaced%0Aforged".into(),
                    payload: vec![],
                },
                "agent was replaced forged",
            ),
            (
                || Reply::TrailersOnly {
                    status: 7,
                    message: String::new(),
                },
                "",
            ),
            (|| Reply::Http(403), "403"),
        ];
        for (reply, expected) in cases {
            let calls = Arc::new(AtomicUsize::new(0));
            let observed = calls.clone();
            let server = crate::test_network::grpc_reply(move |_| {
                observed.fetch_add(1, Ordering::SeqCst);
                reply()
            })
            .await;
            let client = GrpcClient::new(TransportConfig {
                endpoint_address: server.address.clone(),
                tls_enabled: false,
                timeout_ms: 2000,
                retry_max: 3,
                retry_backoff_ms: 1,
                ..Default::default()
            });
            let result = client
                .submit_batch(envelopes()[..1].to_vec(), &state())
                .await;
            match &result {
                Err(TransportError::Refused(reason)) => {
                    assert!(reason.contains(expected), "{reason:?}");
                    assert!(!reason.chars().any(char::is_control), "{reason:?}");
                }
                other => panic!("expected a refusal: {other:?}"),
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn actual_grpc_retries_unavailable_and_reuses_connection_with_auth() {
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let server = crate::test_network::grpc(move |request| {
            assert_eq!(
                request.uri().path(),
                "/dodo.proto.v1.IngestorService/SubmitBatch"
            );
            assert_eq!(request.headers()["authorization"], "Bearer synthetic-jwt");
            assert_eq!(request.headers()["x-api-key"], "synthetic-key");
            let batch = proto::SubmitBatchRequest::decode(&request.body()[5..]).unwrap();
            assert_eq!(batch.envelopes[0].agent_id, "agent");
            if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                return (14, vec![]);
            }
            (
                0,
                proto::SubmitBatchResponse {
                    accepted: batch.envelopes.len() as u32,
                    rejected: 0,
                    errors: vec![],
                }
                .encode_to_vec(),
            )
        })
        .await;
        let config = TransportConfig {
            endpoint_address: server.address.clone(),
            tls_enabled: false,
            timeout_ms: 1000,
            retry_max: 1,
            retry_backoff_ms: 1,
            api_key: Some("synthetic-key".into()),
            ..Default::default()
        };
        *config.agent_jwt.write().unwrap() = Some("synthetic-jwt".into());
        let client = GrpcClient::new(config);
        assert_eq!(
            client
                .submit_batch(envelopes(), &state())
                .await
                .unwrap()
                .accepted,
            8
        );
        assert_eq!(
            client
                .submit_batch(envelopes(), &state())
                .await
                .unwrap()
                .accepted,
            8
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        client.disconnect().await;
        assert!(client.channel.lock().await.is_none());
    }

    #[tokio::test]
    async fn partial_and_invalid_acknowledgements_never_duplicate_accepted_data() {
        for invalid in [false, true] {
            let calls = Arc::new(AtomicUsize::new(0));
            let observed = calls.clone();
            let server = crate::test_network::grpc(move |_| {
                observed.fetch_add(1, Ordering::SeqCst);
                (
                    0,
                    proto::SubmitBatchResponse {
                        accepted: 3,
                        rejected: if invalid { 0 } else { 5 },
                        errors: vec!["explicit upstream rejection".into()],
                    }
                    .encode_to_vec(),
                )
            })
            .await;
            let client = GrpcClient::new(TransportConfig {
                endpoint_address: server.address.clone(),
                tls_enabled: false,
                retry_max: 3,
                retry_backoff_ms: 1,
                ..Default::default()
            });
            let result = client.submit_batch(envelopes(), &state()).await;
            if invalid {
                assert!(matches!(result, Err(TransportError::NotRetryable(_))));
                assert!(client.channel.lock().await.is_none());
            } else {
                let result = result.unwrap();
                assert_eq!((result.accepted, result.rejected), (3, 5));
                assert_eq!(result.errors, ["explicit upstream rejection"]);
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }
}
