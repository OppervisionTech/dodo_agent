use crate::{TransportConfig, TransportError, TransportResult};

/// Load PEM file contents as bytes.
fn load_pem_bytes(path: &str, label: &str) -> TransportResult<Vec<u8>> {
    std::fs::read(path)
        .map_err(|e| TransportError::Tls(format!("cannot read {label} from {path}: {e}")))
}

/// tonic 0.13 silently skips CA certificates it cannot parse (0.12 refused
/// them). Keep failing closed: every CERTIFICATE section of the CA file must
/// decode and parse as X.509. A file without sections is accepted, as before;
/// the native roots still apply.
fn check_ca_pem(pem: &[u8]) -> TransportResult<()> {
    use rustls_pki_types::pem::PemObject as _;
    for section in rustls_pki_types::CertificateDer::pem_slice_iter(pem) {
        let der = section.map_err(|_| TransportError::Tls("CA cert: malformed PEM".into()))?;
        x509_parser::parse_x509_certificate(&der)
            .map_err(|_| TransportError::Tls("CA cert: not a valid X.509 certificate".into()))?;
    }
    Ok(())
}

/// An error and its causes ("transport error: invalid peer certificate:
/// UnknownIssuer"); tonic's own message is only "transport error".
fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HU279: an HTTP/2 stream reset keeps its gRPC code, as with tonic 0.12.
    /// The retry policy repeats Unavailable (REFUSED_STREAM while Kong or the
    /// ingestor roll out) and must not get Unknown instead; tonic 0.13 only
    /// maps h2 errors with its `server` feature.
    #[tokio::test]
    async fn http2_resets_keep_their_grpc_codes() {
        for (reason, expected) in [
            (h2::Reason::REFUSED_STREAM, tonic::Code::Unavailable),
            (
                h2::Reason::ENHANCE_YOUR_CALM,
                tonic::Code::ResourceExhausted,
            ),
            (h2::Reason::CANCEL, tonic::Code::Cancelled),
            (h2::Reason::INTERNAL_ERROR, tonic::Code::Internal),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let address = listener.local_addr().expect("address").to_string();
            let server = tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let Ok(mut connection) = h2::server::handshake(socket).await else {
                            return;
                        };
                        while let Some(Ok((_, mut respond))) = connection.accept().await {
                            respond.send_reset(reason);
                        }
                    });
                }
            });
            let config = TransportConfig {
                endpoint_address: address,
                tls_enabled: false,
                timeout_ms: 0,
                ..Default::default()
            };
            let channel = build_grpc_channel(&config).await.expect("channel");
            let status = crate::proto::IngestorServiceClient::new(channel)
                .submit_batch(crate::proto::SubmitBatchRequest::default())
                .await
                .expect_err("stream reset");
            assert_eq!(status.code(), expected, "{reason:?}: {status:?}");
            server.abort();
        }
    }

    /// HU279: tonic 0.13 silently skips CA certificates it cannot parse (0.12
    /// refused them). A broken ca.pem must still fail when the channel is
    /// built, not later as an opaque connection error.
    #[tokio::test]
    async fn unparsable_ca_certificates_fail_closed() {
        let directory = crate::test_network::Directory::new();
        let path = directory.0.join("ca.pem");
        let good = rcgen::Certificate::from_params(rcgen::CertificateParams::default())
            .expect("CA")
            .serialize_pem()
            .expect("CA pem");
        let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let config = TransportConfig {
            endpoint_address: "127.0.0.1:1".into(),
            timeout_ms: 0,
            ca_cert_path: path.to_str().expect("path").into(),
            ..Default::default()
        };
        for (label, contents) in [
            ("DER that is not a certificate", broken.to_string()),
            (
                "empty section",
                "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n".to_string(),
            ),
            (
                "good CA followed by a broken one",
                format!("{good}{broken}"),
            ),
            (
                "corrupt base64",
                "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".to_string(),
            ),
        ] {
            std::fs::write(&path, contents).expect("write CA");
            let result = build_grpc_channel(&config).await;
            assert!(
                matches!(result, Err(TransportError::Tls(_))),
                "{label}: {result:?}"
            );
        }
        std::fs::write(&path, good).expect("write CA");
        let result = build_grpc_channel(&config).await;
        assert!(
            matches!(result, Err(TransportError::Connection(_))),
            "a good CA reaches the connect: {result:?}"
        );
    }

    /// SAC1 (HU279): a server whose certificate chains to a CA that is neither
    /// `ca_cert_path` nor a system root is refused, with no plaintext fallback.
    /// The same server is accepted once its CA is configured, so the refusal
    /// comes from the trust check and from nothing else.
    #[tokio::test]
    async fn server_outside_the_trusted_cas_is_refused() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio_rustls::rustls;

        let ca = |name: &str| {
            let mut params = rcgen::CertificateParams::default();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            rcgen::Certificate::from_params(params).expect("CA")
        };
        let server_ca = ca("server CA");
        let unrelated_ca = ca("unrelated CA");
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new());
        params.subject_alt_names = vec![rcgen::SanType::IpAddress(
            std::net::Ipv4Addr::LOCALHOST.into(),
        )];
        let server_cert = rcgen::Certificate::from_params(params).expect("server cert");
        let chain = vec![rustls::pki_types::CertificateDer::from(
            server_cert
                .serialize_der_with_signer(&server_ca)
                .expect("sign server cert"),
        )];
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(server_cert.serialize_private_key_der().into());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("server TLS config");
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let handshakes = Arc::new(AtomicUsize::new(0));
        let counter = handshakes.clone();
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (acceptor, counter) = (acceptor.clone(), counter.clone());
                tokio::spawn(async move {
                    if let Ok(stream) = acceptor.accept(socket).await {
                        counter.fetch_add(1, Ordering::SeqCst);
                        if let Ok(mut connection) = h2::server::handshake(stream).await {
                            while let Some(Ok(_)) = connection.accept().await {}
                        }
                    }
                });
            }
        });

        let directory = crate::test_network::Directory::new();
        let write_ca = |name: &str, ca: &rcgen::Certificate| {
            let path = directory.0.join(name);
            std::fs::write(&path, ca.serialize_pem().expect("CA pem")).expect("write CA");
            path.to_str().expect("path").to_string()
        };
        let mut config = TransportConfig {
            endpoint_address: address,
            timeout_ms: 0,
            ca_cert_path: write_ca("unrelated-ca.pem", &unrelated_ca),
            ..Default::default()
        };
        let refused = build_grpc_channel(&config).await;
        let Err(TransportError::Connection(message)) = refused else {
            panic!("expected a refused connection: {refused:?}");
        };
        assert!(message.contains("UnknownIssuer"), "{message}");
        assert_eq!(
            handshakes.load(Ordering::SeqCst),
            0,
            "TLS must not complete"
        );

        config.ca_cert_path = write_ca("server-ca.pem", &server_ca);
        let accepted = build_grpc_channel(&config).await;
        assert!(accepted.is_ok(), "{accepted:?}");
        // With TLS 1.3 the client finishes first; wait for the server side.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while handshakes.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server completed the TLS handshake");
        server.abort();
    }

    #[tokio::test]
    async fn missing_or_invalid_tls_material_and_endpoints_fail_closed() {
        let directory = crate::test_network::Directory::new();
        let mut config = TransportConfig {
            endpoint_address: "127.0.0.1:1".into(),
            ca_cert_path: directory.0.join("missing.pem").to_str().unwrap().into(),
            ..Default::default()
        };
        assert!(matches!(
            build_grpc_channel(&config).await,
            Err(TransportError::Tls(_))
        ));
        let cert = rcgen::Certificate::from_params(rcgen::CertificateParams::default()).unwrap();
        let path = directory.0.join("ca.pem");
        std::fs::write(&path, cert.serialize_pem().unwrap()).unwrap();
        config.ca_cert_path = path.to_str().unwrap().into();
        config.client_cert_path = path.to_str().unwrap().into();
        config.client_key_path = directory.0.join("missing-key.pem").to_str().unwrap().into();
        assert!(matches!(
            build_grpc_channel(&config).await,
            Err(TransportError::Tls(_))
        ));
        let key = directory.0.join("key.pem");
        std::fs::write(&key, cert.serialize_private_key_pem()).unwrap();
        config.client_key_path = key.to_str().unwrap().into();
        config.timeout_ms = 0;
        let result = build_grpc_channel(&config).await;
        assert!(
            matches!(result, Err(TransportError::Connection(_))),
            "{result:?}"
        );
        config.endpoint_address = "not a valid authority".into();
        assert!(matches!(
            build_grpc_channel(&config).await,
            Err(TransportError::Connection(_))
        ));
        config.tls_enabled = false;
        assert!(matches!(
            build_grpc_channel(&config).await,
            Err(TransportError::Connection(_))
        ));
        config.endpoint_address = "127.0.0.1:1".into();
        assert!(matches!(
            build_grpc_channel(&config).await,
            Err(TransportError::Connection(_))
        ));
    }
}

/// Build a tonic Channel for connecting to the ingestor.
///
/// When TLS is enabled (production), uses mTLS with PEM certificates.
/// When TLS is disabled (local dev), uses plaintext gRPC.
pub async fn build_grpc_channel(
    config: &TransportConfig,
) -> TransportResult<tonic::transport::Channel> {
    if !config.tls_enabled {
        // Plaintext gRPC for local development
        let mut endpoint =
            tonic::transport::Channel::from_shared(format!("http://{}", config.endpoint_address))
                .map_err(|e| TransportError::Connection(format!("invalid endpoint: {e}")))?
                .keep_alive_timeout(std::time::Duration::from_secs(30))
                .http2_keep_alive_interval(std::time::Duration::from_secs(30));
        if config.timeout_ms > 0 {
            endpoint = endpoint.timeout(std::time::Duration::from_millis(config.timeout_ms as u64));
        }
        // Unconditional: bounds the initial connect even when timeout_ms == 0
        // (the command channel's deliberate "no per-call deadline, stream
        // stays open indefinitely" setting) — otherwise a hung TCP/TLS
        // handshake blocks forever, uninterruptible even by shutdown.
        endpoint = endpoint.connect_timeout(std::time::Duration::from_secs(10));

        let channel = endpoint.connect().await.map_err(|e| {
            TransportError::Connection(format!(
                "failed to connect to {}: {}",
                config.endpoint_address,
                error_chain(&e)
            ))
        })?;

        return Ok(channel);
    }

    // mTLS for production (via Kong)
    //
    // Kong's server certificate is a normal publicly-issued one (Let's
    // Encrypt), verified against the OS/Mozilla root store — NOT against
    // `ca_cert_path`, which is the AegisOps internal CA that *issues this
    // agent's own client certificate* (so Kong can verify us), unrelated to
    // verifying Kong's server cert. tonic only trusts what you explicitly
    // add: without `.with_native_roots()`, the connection had exactly one
    // trusted issuer (the internal CA), so Kong's real cert could never
    // validate — every gRPC connect failed here, silently, with no TLS
    // alert (confirmed live: curl using the system trust store connected
    // fine against the same host/cert every time; this channel never did).
    let mut tls = tonic::transport::ClientTlsConfig::new().with_native_roots();

    // Internal AegisOps CA — kept as an additional trusted issuer (harmless,
    // and covers the case Kong ever sits behind a private CA instead), but
    // NOT a substitute for the native roots above.
    if !config.ca_cert_path.is_empty() {
        let ca_pem = load_pem_bytes(&config.ca_cert_path, "CA cert")?;
        check_ca_pem(&ca_pem)?;
        let ca_cert = tonic::transport::Certificate::from_pem(ca_pem);
        tls = tls.ca_certificate(ca_cert);
    }

    // Client certificate + key for mTLS
    if !config.client_cert_path.is_empty() && !config.client_key_path.is_empty() {
        let cert_pem = load_pem_bytes(&config.client_cert_path, "client cert")?;
        let key_pem = load_pem_bytes(&config.client_key_path, "client key")?;
        let identity = tonic::transport::Identity::from_pem(cert_pem, key_pem);
        tls = tls.identity(identity);
    }

    let mut endpoint =
        tonic::transport::Channel::from_shared(format!("https://{}", config.endpoint_address))
            .map_err(|e| TransportError::Connection(format!("invalid endpoint: {e}")))?
            .tls_config(tls)
            .map_err(|e| TransportError::Tls(format!("TLS config error: {e}")))?
            .keep_alive_timeout(std::time::Duration::from_secs(30))
            .http2_keep_alive_interval(std::time::Duration::from_secs(30));
    if config.timeout_ms > 0 {
        endpoint = endpoint.timeout(std::time::Duration::from_millis(config.timeout_ms as u64));
    }
    endpoint = endpoint.connect_timeout(std::time::Duration::from_secs(10));

    let channel = endpoint.connect().await.map_err(|e| {
        TransportError::Connection(format!(
            "failed to connect to {}: {}",
            config.endpoint_address,
            error_chain(&e)
        ))
    })?;

    Ok(channel)
}
