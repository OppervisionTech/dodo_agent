use anyhow::{bail, Context, Result};
use rcgen::{
    Certificate, CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P256_SHA256,
};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::io::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{info, warn};
use x509_parser::prelude::FromDer as _;

const RENEWAL_THRESHOLD_SECS: i64 = 7 * 86_400;

/// Returns true if the PEM cert at `path` exists and does not expire within 7 days.
pub fn cert_needs_renewal(path: &str) -> bool {
    let Ok(pem_bytes) = std::fs::read(path) else {
        return true;
    };
    // The first CERTIFICATE section decides. A section whose base64 does not
    // decode is skipped (as with rustls-pemfile); one that decodes to something
    // that is not a certificate is still chosen and fails below (renewal).
    let cert_der = CertificateDer::pem_slice_iter(&pem_bytes)
        .find_map(|r| r.ok())
        .map(|c| c.to_vec());

    let Some(der) = cert_der else { return true };

    let Ok((_, cert)) = x509_parser::certificate::X509Certificate::from_der(&der) else {
        return true;
    };

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    cert.validity().not_after.timestamp() - now_ts < RENEWAL_THRESHOLD_SECS
}

#[derive(serde::Serialize)]
struct EnrollRequest<'a> {
    agent_id: &'a str,
    host_id: &'a str,
    /// host | node | sidecar: several agents may share one host (systemd on
    /// the machine, a DaemonSet pod, an app sidecar); the server only
    /// replaces a previous agent of the same role on that host.
    role: &'a str,
    csr_pem: String,
}

/// This agent's role on its host. `DODO_AGENT_ROLE` overrides; otherwise a
/// pod with NODE_NAME (DaemonSet downward API) is a node agent, any other
/// pod a sidecar, and outside Kubernetes the host agent.
pub fn agent_role() -> &'static str {
    match std::env::var("DODO_AGENT_ROLE")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("host") => return "host",
        Some("node") => return "node",
        Some("sidecar") => return "sidecar",
        _ => {}
    }
    if std::env::var_os("KUBERNETES_SERVICE_HOST").is_none() {
        "host"
    } else if std::env::var_os("NODE_NAME").is_some() {
        "node"
    } else {
        "sidecar"
    }
}

#[derive(serde::Deserialize)]
struct EnrollResponse {
    ca_cert_pem: String,
    agent_cert_pem: String,
    expires_at: String,
    #[serde(default)]
    agent_jwt: Option<String>,
    #[serde(default)]
    #[allow(dead_code)] // parsed for completeness; refresh_token() re-derives its own schedule
    agent_jwt_expires_at: Option<String>,
}

#[derive(serde::Deserialize)]
struct RefreshResponse {
    agent_jwt: String,
    #[allow(dead_code)]
    agent_jwt_expires_at: String,
}

/// Generates an ECDSA P-256 key pair and a CSR with CN=agent_id.
/// Returns (key_pem, csr_pem).
fn generate_csr(agent_id: &str, existing_key: Option<&str>) -> Result<(String, String)> {
    let mut params = CertificateParams::default();
    params.alg = &PKCS_ECDSA_P256_SHA256;
    if let Some(key) = existing_key {
        params.key_pair = Some(KeyPair::from_pem(key).context("loading enrolled private key")?);
    }

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, agent_id);
    params.distinguished_name = dn;

    let cert = Certificate::from_params(params).context("generating ECDSA key pair and CSR")?;
    let key_pem = cert.serialize_private_key_pem();
    let csr_pem = cert
        .serialize_request_pem()
        .context("serializing CSR to PEM")?;
    Ok((key_pem, csr_pem))
}

/// The directory of `path`, created and private to the agent's user.
fn private_parent(path: &std::path::Path) -> Result<&std::path::Path> {
    let parent = path.parent().context("state file requires parent")?;
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(parent)
}

/// The enrolled private key, created once and never replaced by another one:
/// concurrent starts sharing `certs_dir` all use the same key, so whichever
/// certificate ends up on disk belongs to it (HU306).
fn load_or_create_key(key_path: &str, agent_id: &str) -> Result<String> {
    let path = std::path::Path::new(key_path);
    let read = || std::fs::read_to_string(path);
    match read() {
        Ok(key) => return Ok(key),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("reading enrolled private key"),
    }
    let (key_pem, _) = generate_csr(agent_id, None).context("generating key pair")?;
    private_parent(path)?;
    if agent_platform::common::publish_private_file(path, key_pem.as_bytes())? {
        return Ok(key_pem);
    }
    read().context("reading enrolled private key")
}

/// Replaces the file at `path` in one step, with mode 0600 on Unix.
fn write_private_file(path: &str, bytes: &[u8]) -> Result<()> {
    let path = std::path::Path::new(path);
    let parent = private_parent(path)?;
    let tmp = parent.join(format!(
        ".state-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Writes the private key, the CA cert and the agent cert to `certs_dir`.
fn write_certs(ca_pem: &str, cert_pem: &str, key_pem: &str, certs_dir: &str) -> Result<()> {
    // Key is stable across renewals; readers never observe a truncated file.
    write_private_file(&format!("{certs_dir}/agent-key.pem"), key_pem.as_bytes())?;
    write_private_file(&format!("{certs_dir}/ca.pem"), ca_pem.as_bytes())?;
    write_private_file(&format!("{certs_dir}/agent.pem"), cert_pem.as_bytes())?;
    Ok(())
}

/// PEM file with extra trust anchors for enrollment and token refresh, for
/// installs whose enrollment endpoint is signed by a private CA. Added to the
/// public roots; server verification is never disabled.
pub const ENROLLMENT_CA_ENV: &str = "DODO_ENROLLMENT_CA_FILE";

fn http_client(ca_file: Option<&std::path::Path>) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30));
    if let Some(path) = ca_file {
        // A configured CA that cannot be loaded is an error, never skipped.
        let pem = std::fs::read(path)
            .with_context(|| format!("reading {ENROLLMENT_CA_ENV} {}", path.display()))?;
        let certificates = reqwest::Certificate::from_pem_bundle(&pem)
            .with_context(|| format!("parsing {ENROLLMENT_CA_ENV}"))?;
        if certificates.is_empty() {
            bail!("{ENROLLMENT_CA_ENV} has no PEM certificate");
        }
        for certificate in certificates {
            builder = builder.add_root_certificate(certificate);
        }
    }
    builder.build().context("building enrollment HTTP client")
}

fn configured_ca_file() -> Option<std::path::PathBuf> {
    std::env::var_os(ENROLLMENT_CA_ENV)
        .filter(|value| !value.is_empty())
        .map(Into::into)
}

/// Checks whether certificates need to be obtained and, if so, performs enrollment.
///
/// Called at agent startup (before transport init) and by the config watcher for renewal.
/// No-ops if `enrollment_endpoint` is empty or `api_key` is missing.
///
/// On success, if the response includes a `jwt`, stores it into `token` — see
/// `refresh_token` for why that has to keep happening independently on a much
/// shorter cycle than certificate renewal.
pub async fn enroll_if_needed(
    enrollment_endpoint: &str,
    api_key: &str,
    agent_id: &str,
    host_id: &str,
    client_cert_path: &str,
    certs_dir: &str,
    token: &crate::SharedToken,
) -> Result<()> {
    if enrollment_endpoint.is_empty() || api_key.is_empty() {
        return Ok(());
    }

    // The server records host_id only on enrollment. A host id that changed
    // since then (e.g. DODO_HOST_ID set on a sidecar that already had certs)
    // would keep billing the machine under its old identity, so re-enroll.
    let host_id_path = format!("{certs_dir}/host-id");
    let host_changed = std::fs::read_to_string(&host_id_path)
        .map(|s| s.trim() != host_id)
        .unwrap_or(true);
    if !cert_needs_renewal(client_cert_path) && !host_changed {
        // JWT lives only in memory. Warm restarts must refresh before starting
        // transport even though their long-lived certificate is still valid.
        match refresh_token(enrollment_endpoint, api_key, agent_id, certs_dir, token).await {
            Ok(_) => return Ok(()),
            // 403: the server no longer accepts this agent (replaced by another
            // registration on the host, or revoked). Enrolling again with the
            // API key and the same key pair reactivates it instead of leaving
            // the pod crash-looping; a revoked agent is still refused there.
            // Only at boot: never while running (HU285 D9).
            Err(error) if enrolls_again(&error) => {
                warn!(error = %error, "boot token refresh rejected — enrolling again");
            }
            Err(RefreshError::Failed(e)) => return Err(e),
            Err(error) => return Err(error.into()),
        }
    }

    info!(
        endpoint = enrollment_endpoint,
        "certificates missing or expiring — starting enrollment"
    );

    let key_path = format!("{certs_dir}/agent-key.pem");
    // Persisted before the request: retries after a crash must prove the
    // same key.
    let existing_key = load_or_create_key(&key_path, agent_id)?;
    let (key_pem, csr_pem) =
        generate_csr(agent_id, Some(&existing_key)).context("generating CSR")?;

    let client = http_client(configured_ca_file().as_deref())?;

    let resp = client
        .post(enrollment_endpoint)
        .bearer_auth(api_key)
        .json(&EnrollRequest {
            agent_id,
            host_id,
            role: agent_role(),
            csr_pem,
        })
        .send()
        .await
        .context("sending enrollment request")?;

    if !resp.status().is_success() {
        let status = resp.status();
        return Err(EnrollRejected(status).into());
    }

    let enroll: EnrollResponse = resp.json().await.context("decoding enrollment response")?;

    write_certs(
        &enroll.ca_cert_pem,
        &enroll.agent_cert_pem,
        &key_pem,
        certs_dir,
    )
    .context("writing certificates to disk")?;

    if let Err(e) = write_private_file(&host_id_path, host_id.as_bytes()) {
        warn!(error = %e, "could not record enrolled host id");
    }

    info!(expires_at = %enroll.expires_at, "enrollment complete — mTLS certificates installed");

    if let Some(jwt) = enroll.agent_jwt {
        *token.write().unwrap_or_else(|e| e.into_inner()) = Some(jwt);
    } else {
        info!("enrollment response had no agent_jwt — jwt-guarded routes will fail until a refresh succeeds");
    }

    Ok(())
}

/// The enrollment endpoint answered with a non-success status.
#[derive(Debug, thiserror::Error)]
#[error("enrollment endpoint returned {0}")]
pub struct EnrollRejected(pub reqwest::StatusCode);

/// Whether an [`enroll_if_needed`] failure is the server refusing this agent or
/// its key: invalid key (401), limit reached (402), not allowed (403) or
/// identity conflict (409). Asking again soon does not change it (HU307).
pub fn is_refusal(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<EnrollRejected>()
        .is_some_and(|rejected| matches!(rejected.0.as_u16(), 401 | 402 | 403 | 409))
}

/// Why a token refresh produced no JWT (HU285 D6).
#[derive(Debug, thiserror::Error)]
pub enum RefreshError {
    /// HTTP 403: the server no longer accepts this agent. Carries the start
    /// of the response body, sanitized for the log.
    #[error("token refresh refused (403 Forbidden): {0}")]
    Refused(String),
    /// Anything else: network, timeout, 401, 429, 5xx, a malformed response
    /// or a local error building the proof.
    #[error(transparent)]
    Failed(#[from] anyhow::Error),
    /// HTTP 403 with a `Date` too far from the local clock: the ingestor
    /// rejects the proof's timestamp (±60 s), which says nothing about this
    /// agent (review N1). The host clock's offset in seconds, positive when
    /// it is ahead.
    #[error(
        "host clock differs from the ingestor by ~{}s; token refresh proofs are rejected until the clock is fixed (NTP)",
        .0.unsigned_abs()
    )]
    ClockSkew(i64),
}

/// Whether a boot refresh that failed with `error` enrolls again: a
/// refusal, decided by the status, never by the text (HU285 D6, D9, AC11).
/// Also a host clock off: enrolling needs no proof, so the agent starts and
/// buffers until the clock is fixed, as it did before (review N1).
fn enrolls_again(error: &RefreshError) -> bool {
    matches!(error, RefreshError::Refused(_) | RefreshError::ClockSkew(_))
}

/// A 403 with a `Date` further than this from the host clock is the clock,
/// not a refusal: the ingestor's proof window is ±60 s (review N1).
const MAX_CLOCK_SKEW_SECS: u64 = 50;

/// The host clock's offset from the server's `Date` header, in seconds
/// (positive: the host is ahead). `None` without a `Date` that parses.
fn clock_offset(headers: &reqwest::header::HeaderMap, now: SystemTime) -> Option<i64> {
    let date = headers.get(reqwest::header::DATE)?.to_str().ok()?;
    let server = httpdate::parse_http_date(date).ok()?;
    match now.duration_since(server) {
        Ok(ahead) => i64::try_from(ahead.as_secs()).ok(),
        Err(behind) => i64::try_from(behind.duration().as_secs())
            .ok()
            .map(|secs| -secs),
    }
}

/// Most of a refusal body read for the log (HU285 D8).
const MAX_REFUSAL_BODY: usize = 512;

/// The start of a refusal body, at most [`MAX_REFUSAL_BODY`] bytes read,
/// as one bounded log line.
async fn refusal_body(mut resp: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < MAX_REFUSAL_BODY {
        match resp.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            _ => break,
        }
    }
    body.truncate(MAX_REFUSAL_BODY);
    crate::sanitize_server_text(&String::from_utf8_lossy(&body))
}

/// Derives the `/v1/token/refresh` URL from the `/v1/enroll` URL, since both
/// live on the same no-mTLS enrollment endpoint (see aegis-kong-enrollment).
fn refresh_endpoint(enrollment_endpoint: &str) -> String {
    match enrollment_endpoint.rsplit_once("/v1/enroll") {
        Some((base, _)) => format!("{base}/v1/token/refresh"),
        None => format!(
            "{}/v1/token/refresh",
            enrollment_endpoint.trim_end_matches('/')
        ),
    }
}

/// Server-issued tokens are valid ~55m (see dodo_ingestor's
/// AgentTokenIssuer, under the Kong jwt plugin's 1h maximum_expiration cap).
/// Refreshing at 45m leaves comfortable margin without parsing
/// `agent_jwt_expires_at` (would need pulling in `time`/`chrono` for just
/// this), and errs toward refreshing a bit early rather than risking expiry.
const REFRESH_INTERVAL: Duration = Duration::from_secs(45 * 60);

/// Reissues the short-lived JWT that satisfies Kong's jwt plugin, without
/// touching the mTLS certificate. Must be called well before expiry — call
/// site is `main.rs`'s periodic refresh task.
///
/// Returns how long the caller should wait before refreshing again.
fn refresh_proof(agent_id: &str, certs_dir: &str) -> Result<(String, u64, String)> {
    use base64::Engine as _;
    let key_pem = std::fs::read_to_string(format!("{certs_dir}/agent-key.pem"))
        .context("reading refresh identity key")?;
    let (_, csr_pem) = generate_csr(agent_id, Some(&key_pem))?;
    let rng = ring::rand::SystemRandom::new();
    let key = signing_key(&key_pem, &rng)?;
    let proof_timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let message = format!("dodo-token-refresh\n{agent_id}\n{proof_timestamp}");
    let signature = key
        .sign(&rng, message.as_bytes())
        .map_err(|_| anyhow::anyhow!("signing refresh proof failed"))?;
    let proof_signature = base64::engine::general_purpose::STANDARD.encode(signature.as_ref());
    Ok((csr_pem, proof_timestamp, proof_signature))
}

/// The agent's ECDSA P-256 identity key: the first private key in its PEM file.
fn signing_key(
    key_pem: &str,
    rng: &dyn ring::rand::SecureRandom,
) -> Result<ring::signature::EcdsaKeyPair> {
    // Fixed messages, no source: the parser's error can quote the offending
    // line, and in this file that line is the private key.
    let der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| match e {
        rustls_pki_types::pem::Error::NoItemsFound => {
            anyhow::anyhow!("no private key in the identity key file")
        }
        _ => anyhow::anyhow!("malformed PEM in the identity key file"),
    })?;
    ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        der.secret_der(),
        rng,
    )
    .map_err(|_| anyhow::anyhow!("invalid P256 identity key"))
}

pub async fn refresh_token(
    enrollment_endpoint: &str,
    api_key: &str,
    agent_id: &str,
    certs_dir: &str,
    token: &crate::SharedToken,
) -> std::result::Result<Duration, RefreshError> {
    let client = http_client(configured_ca_file().as_deref())?;

    #[derive(serde::Serialize)]
    struct RefreshRequest<'a> {
        agent_id: &'a str,
        csr_pem: String,
        proof_timestamp: u64,
        proof_signature: String,
    }
    let (csr_pem, proof_timestamp, proof_signature) = refresh_proof(agent_id, certs_dir)?;

    let resp = client
        .post(refresh_endpoint(enrollment_endpoint))
        .bearer_auth(api_key)
        .json(&RefreshRequest {
            agent_id,
            csr_pem,
            proof_timestamp,
            proof_signature,
        })
        .send()
        .await
        .context("sending token refresh request")?;

    // The status decides, never the body (HU285 D1).
    if resp.status() == reqwest::StatusCode::FORBIDDEN {
        // The ingestor rejects a proof timestamp outside its window with
        // this same 403. With the server's clock that far from ours, the
        // clock is the cause; without a usable Date, it stays a refusal.
        if let Some(offset) = clock_offset(resp.headers(), SystemTime::now()) {
            if offset.unsigned_abs() > MAX_CLOCK_SKEW_SECS {
                return Err(RefreshError::ClockSkew(offset));
            }
        }
        return Err(RefreshError::Refused(refusal_body(resp).await));
    }
    if !resp.status().is_success() {
        let status = resp.status();
        return Err(RefreshError::Failed(anyhow::anyhow!(
            "token refresh endpoint returned {status}"
        )));
    }

    let refreshed: RefreshResponse = resp.json().await.context("decoding refresh response")?;

    *token.write().unwrap_or_else(|e| e.into_inner()) = Some(refreshed.agent_jwt);

    info!("agent JWT refreshed");

    Ok(REFRESH_INTERVAL)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_renewal_checks_missing_corrupt_expired_and_valid_state() {
        let directory = crate::test_network::Directory::new();
        let path = directory.0.join("agent.pem");
        assert!(cert_needs_renewal(path.to_str().unwrap()));
        for invalid in [
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(cert_needs_renewal(path.to_str().unwrap()));
        }
        let mut params = CertificateParams::default();
        params.not_after = rcgen::date_time_ymd(2000, 1, 1);
        let expired = Certificate::from_params(params).unwrap();
        std::fs::write(&path, expired.serialize_pem().unwrap()).unwrap();
        assert!(cert_needs_renewal(path.to_str().unwrap()));
        let valid = Certificate::from_params(CertificateParams::default()).unwrap();
        std::fs::write(&path, valid.serialize_pem().unwrap()).unwrap();
        assert!(!cert_needs_renewal(path.to_str().unwrap()));
        assert_eq!(
            refresh_endpoint("https://example.test/"),
            "https://example.test/v1/token/refresh"
        );
    }

    #[test]
    fn private_ca_file_is_loaded_or_rejected() {
        let directory = crate::test_network::Directory::new();
        let path = directory.0.join("ca.pem");
        assert!(http_client(None).is_ok());
        assert!(http_client(Some(&path)).is_err(), "missing file");
        for invalid in [
            "",
            "not a certificate",
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert!(http_client(Some(&path)).is_err(), "{invalid:?}");
        }
        let ca = Certificate::from_params(CertificateParams::default()).unwrap();
        std::fs::write(&path, ca.serialize_pem().unwrap()).unwrap();
        assert!(http_client(Some(&path)).is_ok());
    }

    #[test]
    fn concurrent_first_starts_share_one_private_key() {
        // HU306: each start used to write its own key over the other's, and
        // the certificate on disk could belong to the key that was lost.
        for round in 0..20 {
            let directory = crate::test_network::Directory::new();
            let path = directory.0.join("certs/agent-key.pem");
            let path = path.to_str().unwrap();
            let barrier = std::sync::Barrier::new(8);
            let keys: std::collections::HashSet<String> = std::thread::scope(|scope| {
                let starts: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            load_or_create_key(path, "agent").unwrap()
                        })
                    })
                    .collect();
                starts.into_iter().map(|s| s.join().unwrap()).collect()
            });
            assert_eq!(keys.len(), 1, "round {round}");
            assert!(keys.contains(&std::fs::read_to_string(path).unwrap()));
        }
    }

    #[tokio::test]
    async fn a_refused_enrollment_is_told_apart_by_its_status() {
        // HU307: only an answer about this agent or its key is a refusal.
        for (status, refused) in [
            (401u16, true),
            (402, true),
            (403, true),
            (409, true),
            (400, false),
            (429, false),
            (500, false),
            (503, false),
        ] {
            let directory = crate::test_network::Directory::new();
            let server = crate::test_network::http(move |_| (status, Vec::new())).await;
            let certs = directory.0.join("certs");
            let error = enroll_if_needed(
                &format!("http://{}/v1/enroll", server.address),
                "synthetic-key",
                "agent",
                "host",
                certs.join("agent.pem").to_str().unwrap(),
                certs.to_str().unwrap(),
                &Default::default(),
            )
            .await
            .unwrap_err();
            assert_eq!(is_refusal(&error), refused, "{status}: {error}");
        }
    }

    #[tokio::test]
    async fn refused_refresh_enrolls_again_with_the_same_key() {
        let directory = crate::test_network::Directory::new();
        let cert = Certificate::from_params(CertificateParams::default())
            .unwrap()
            .serialize_pem()
            .unwrap();
        let paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = paths.clone();
        let response_cert = cert.clone();
        let server = crate::test_network::http(move |request| {
            let path = request.uri().path().to_string();
            captured.lock().unwrap().push(path.clone());
            if path == "/v1/enroll" {
                let body = serde_json::json!({"ca_cert_pem":response_cert,
                    "agent_cert_pem":response_cert, "expires_at":"future",
                    "agent_jwt":"enrolled-token"});
                (200, serde_json::to_vec(&body).unwrap())
            } else {
                (403, b"{}".to_vec()) // replaced by another agent on the host
            }
        })
        .await;
        let endpoint = format!("http://{}/v1/enroll", server.address);
        let path = directory.0.join("certs/agent.pem");
        let certs = directory.0.join("certs");
        let token = crate::SharedToken::default();
        for _ in 0..2 {
            enroll_if_needed(
                &endpoint,
                "synthetic-key",
                "agent",
                "host",
                path.to_str().unwrap(),
                certs.to_str().unwrap(),
                &token,
            )
            .await
            .unwrap();
        }
        // enroll, then refresh (403) → enroll again instead of failing.
        assert_eq!(
            *paths.lock().unwrap(),
            ["/v1/enroll", "/v1/token/refresh", "/v1/enroll"]
        );
        assert_eq!(token.read().unwrap().as_deref(), Some("enrolled-token"));
    }

    #[tokio::test]
    async fn refresh_refusal_is_typed_by_the_status_and_its_body_is_bounded() {
        // HU285 D6 and SAC3: a 403 is a refusal whatever its body says, and
        // the body reaches the log as one bounded line. Other statuses fail.
        let hostile = format!(
            "agent is not active\n level=ERROR forged\r\x1b[2J{}",
            "x".repeat(10 * 1024)
        );
        let directory = crate::test_network::Directory::new();
        let certs = directory.0.to_str().unwrap();
        let (key, _) = generate_csr("agent", None).unwrap();
        write_private_file(
            directory.0.join("agent-key.pem").to_str().unwrap(),
            key.as_bytes(),
        )
        .unwrap();
        for status in [403u16, 401, 429, 500, 503] {
            let body = hostile.clone();
            let server =
                crate::test_network::http(move |_| (status, body.as_bytes().to_vec())).await;
            let endpoint = format!("http://{}/v1/enroll", server.address);
            let token = crate::SharedToken::default();
            match (
                status,
                refresh_token(&endpoint, "synthetic-key", "agent", certs, &token).await,
            ) {
                (403, Err(RefreshError::Refused(reason))) => {
                    assert!(!reason.chars().any(char::is_control), "{reason:?}");
                    assert!(reason.chars().count() <= crate::MAX_SERVER_TEXT_CHARS);
                    assert!(reason.starts_with("agent is not active"), "{reason:?}");
                }
                (403, other) => panic!("a 403 is a refusal, got {other:?}"),
                (_, Err(RefreshError::Failed(_))) => {}
                (status, other) => panic!("{status} is not a refusal, got {other:?}"),
            }
            assert!(token.read().unwrap().is_none());
        }
    }

    /// Reads one HTTP request: headers, then Content-Length bytes.
    async fn read_request(socket: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;
        let mut data = Vec::new();
        loop {
            let mut bytes = [0; 4096];
            let count = socket.read(&mut bytes).await.unwrap();
            assert!(count > 0, "request cut short");
            data.extend_from_slice(&bytes[..count]);
            let text = String::from_utf8_lossy(&data).to_ascii_lowercase();
            if let Some(end) = text.find("\r\n\r\n") {
                let length: usize = text
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length:"))
                    .map_or(0, |value| value.trim().parse().unwrap());
                if data.len() >= end + 4 + length {
                    return;
                }
            }
        }
    }

    #[tokio::test]
    async fn a_forbidden_refresh_far_from_the_ingestor_clock_is_not_a_refusal() {
        // HU285 review N1: the ingestor answers a proof timestamp outside
        // ±60 s with the same 403 as a refusal. With the response's Date more
        // than 50 s from the host clock, it is the clock: no refusal, so
        // telemetry is buffered, not discarded, until NTP fixes it. Without a
        // Date, or with one that does not parse, it stays a refusal.
        use tokio::io::AsyncWriteExt;
        let directory = crate::test_network::Directory::new();
        let certs = directory.0.to_str().unwrap();
        let (key, _) = generate_csr("agent", None).unwrap();
        write_private_file(
            directory.0.join("agent-key.pem").to_str().unwrap(),
            key.as_bytes(),
        )
        .unwrap();
        let at = |offset: i64| {
            let now = SystemTime::now();
            let date = if offset >= 0 {
                now + Duration::from_secs(offset as u64)
            } else {
                now - Duration::from_secs(offset.unsigned_abs())
            };
            Some(httpdate::fmt_http_date(date))
        };
        for (date, clock) in [
            (at(120), Some(-120)),
            (at(-90), Some(90)),
            (at(30), None),
            (None, None),
            (Some("yesterday".to_string()), None),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let header = date.clone();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                read_request(&mut socket).await;
                let body = "agent identity not authorized";
                let date = header.map_or(String::new(), |date| format!("Date: {date}\r\n"));
                let response = format!(
                    "HTTP/1.1 403 Forbidden\r\n{date}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            });
            let endpoint = format!("http://{address}/v1/enroll");
            let token = crate::SharedToken::default();
            let outcome = refresh_token(&endpoint, "synthetic-key", "agent", certs, &token).await;
            server.abort();
            match (clock, &outcome) {
                (Some(expected), Err(RefreshError::ClockSkew(offset))) => {
                    assert!((offset - expected).abs() <= 3, "{date:?}: {offset}");
                    let text = outcome.as_ref().unwrap_err().to_string();
                    assert!(
                        text.contains(&format!("~{}s", offset.unsigned_abs())),
                        "{text}"
                    );
                    assert!(text.contains("NTP"), "{text}");
                }
                (None, Err(RefreshError::Refused(reason))) => {
                    assert!(reason.starts_with("agent identity"), "{reason:?}");
                }
                _ => panic!("{date:?}: expected clock {clock:?}, got {outcome:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_refusal_reads_at_most_its_first_bytes_of_a_slow_endless_body() {
        // HU285 D8 and review M6(b): a refusal body announced as 10 MB that
        // stalls after 600 bytes. Reading it whole would hold the refresh
        // until the client timeout (30 s); the refusal needs 512 bytes.
        use tokio::io::AsyncWriteExt;
        let directory = crate::test_network::Directory::new();
        let certs = directory.0.to_str().unwrap();
        let (key, _) = generate_csr("agent", None).unwrap();
        write_private_file(
            directory.0.join("agent-key.pem").to_str().unwrap(),
            key.as_bytes(),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            read_request(&mut socket).await;
            socket
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 10000000\r\n\r\n")
                .await
                .unwrap();
            socket.write_all(&[b'a'; 600]).await.unwrap();
            socket.flush().await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let endpoint = format!("http://{address}/v1/enroll");
        let token = crate::SharedToken::default();
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            refresh_token(&endpoint, "synthetic-key", "agent", certs, &token),
        )
        .await
        .expect("a refusal must not wait for the rest of the body");
        server.abort();
        let Err(RefreshError::Refused(reason)) = outcome else {
            panic!("a 403 is a refusal, got {outcome:?}");
        };
        assert!(reason.starts_with("aaaa"), "{reason:?}");
        assert!(reason.chars().count() <= crate::MAX_SERVER_TEXT_CHARS);
    }

    #[test]
    fn only_a_refusal_enrolls_again_whatever_the_text_says() {
        // HU285 AC11 and D6: the type decides. A failure whose text has
        // "403" (a proxy page, a URL with that port) is not a refusal.
        assert!(enrolls_again(&RefreshError::Refused(String::new())));
        // The host clock is off (review N1): a boot enrolls again, which
        // needs no proof, so the agent still starts and buffers until NTP.
        assert!(enrolls_again(&RefreshError::ClockSkew(-120)));
        for text in [
            "token refresh endpoint returned 403 Forbidden",
            "sending token refresh request: error sending request for url (http://127.0.0.1:403/v1/token/refresh)",
        ] {
            assert!(
                !enrolls_again(&RefreshError::Failed(anyhow::anyhow!(text.to_string()))),
                "{text}"
            );
        }
    }

    #[tokio::test]
    async fn only_a_refused_boot_refresh_enrolls_again() {
        // HU285 AC11: 401, 500 and a network error on the boot refresh
        // return the error without enrolling again (the 403 case is
        // refused_refresh_enrolls_again_with_the_same_key).
        for status in [Some(401u16), Some(500), None] {
            let directory = crate::test_network::Directory::new();
            let cert = Certificate::from_params(CertificateParams::default())
                .unwrap()
                .serialize_pem()
                .unwrap();
            let paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let captured = paths.clone();
            let server = crate::test_network::http(move |request| {
                let path = request.uri().path().to_string();
                captured.lock().unwrap().push(path.clone());
                if path == "/v1/enroll" {
                    let body = serde_json::json!({"ca_cert_pem":cert,
                        "agent_cert_pem":cert, "expires_at":"future",
                        "agent_jwt":"enrolled-token"});
                    (200, serde_json::to_vec(&body).unwrap())
                } else {
                    (status.unwrap_or(200), b"{}".to_vec())
                }
            })
            .await;
            let endpoint = format!("http://{}/v1/enroll", server.address);
            let path = directory.0.join("certs/agent.pem");
            let certs = directory.0.join("certs");
            let token = crate::SharedToken::default();
            let boot = |endpoint: String| {
                let (path, certs, token) = (path.clone(), certs.clone(), token.clone());
                async move {
                    enroll_if_needed(
                        &endpoint,
                        "synthetic-key",
                        "agent",
                        "host",
                        path.to_str().unwrap(),
                        certs.to_str().unwrap(),
                        &token,
                    )
                    .await
                }
            };
            boot(endpoint.clone()).await.unwrap();
            let second = match status {
                Some(_) => endpoint,
                // Nothing listens there any more: connection refused.
                None => {
                    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let address = closed.local_addr().unwrap();
                    drop(closed);
                    format!("http://{address}/v1/enroll")
                }
            };
            let error = boot(second).await.expect_err("the boot refresh failed");
            assert!(
                format!("{error:#}").contains("token refresh"),
                "{status:?}: {error:#}"
            );
            let expected: &[&str] = match status {
                Some(_) => &["/v1/enroll", "/v1/token/refresh"],
                None => &["/v1/enroll"],
            };
            assert_eq!(*paths.lock().unwrap(), expected, "{status:?}");
        }
    }

    #[tokio::test]
    async fn real_http_enrollment_then_warm_restart_refresh_preserves_identity() {
        let directory = crate::test_network::Directory::new();
        let cert = Certificate::from_params(CertificateParams::default())
            .unwrap()
            .serialize_pem()
            .unwrap();
        let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = requests.clone();
        let response_cert = cert.clone();
        let server = crate::test_network::http(move |request| {
            assert_eq!(request.headers()["authorization"], "Bearer synthetic-key");
            let body: serde_json::Value = serde_json::from_slice(request.body()).unwrap();
            captured
                .lock()
                .unwrap()
                .push((request.uri().path().to_string(), body));
            let response = if request.uri().path() == "/v1/enroll" {
                serde_json::json!({"ca_cert_pem":response_cert,"agent_cert_pem":response_cert,
                    "expires_at":"future", "agent_jwt":"enrolled-token"})
            } else {
                serde_json::json!({"agent_jwt":"refreshed-token", "agent_jwt_expires_at":"future"})
            };
            (200, serde_json::to_vec(&response).unwrap())
        })
        .await;
        let endpoint = format!("http://{}/v1/enroll", server.address);
        let path = directory.0.join("certs/agent.pem");
        let certs = directory.0.join("certs");
        let token = crate::SharedToken::default();
        enroll_if_needed(
            &endpoint,
            "synthetic-key",
            "agent",
            "host",
            path.to_str().unwrap(),
            certs.to_str().unwrap(),
            &token,
        )
        .await
        .unwrap();
        assert_eq!(token.read().unwrap().as_deref(), Some("enrolled-token"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), cert);
        let original_key = std::fs::read_to_string(certs.join("agent-key.pem")).unwrap();
        *token.write().unwrap() = None;
        enroll_if_needed(
            &endpoint,
            "synthetic-key",
            "agent",
            "host",
            path.to_str().unwrap(),
            certs.to_str().unwrap(),
            &token,
        )
        .await
        .unwrap();
        assert_eq!(token.read().unwrap().as_deref(), Some("refreshed-token"));
        assert_eq!(
            std::fs::read_to_string(certs.join("agent-key.pem")).unwrap(),
            original_key
        );
        // Host identity changed (e.g. DODO_HOST_ID set later): re-enroll so
        // the server records the new host_id.
        enroll_if_needed(
            &endpoint,
            "synthetic-key",
            "agent",
            "pinned-host",
            path.to_str().unwrap(),
            certs.to_str().unwrap(),
            &token,
        )
        .await
        .unwrap();
        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2].0, "/v1/enroll");
        assert_eq!(requests[2].1["host_id"], "pinned-host");
        assert_eq!(requests[0].0, "/v1/enroll");
        assert_eq!(requests[0].1["host_id"], "host");
        assert_eq!(requests[1].0, "/v1/token/refresh");
        assert_eq!(requests[1].1["agent_id"], "agent");
        assert!(requests[1].1["proof_timestamp"].as_u64().unwrap() > 0);
        assert!(!requests[1].1["proof_signature"]
            .as_str()
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn rejected_or_malformed_responses_never_replace_certificates_or_tokens() {
        for (status, body) in [
            (401, "unauthorized"),
            (302, "redirect"),
            (200, "invalid json"),
        ] {
            let directory = crate::test_network::Directory::new();
            let server =
                crate::test_network::http(move |_| (status, body.as_bytes().to_vec())).await;
            let endpoint = format!("http://{}/v1/enroll", server.address);
            let certs = directory.0.to_str().unwrap();
            let path = directory.0.join("agent.pem");
            let token = crate::SharedToken::default();
            *token.write().unwrap() = Some("original-token".into());
            assert!(enroll_if_needed(
                &endpoint,
                "synthetic-key",
                "agent",
                "host",
                path.to_str().unwrap(),
                certs,
                &token
            )
            .await
            .is_err());
            assert!(!path.exists());
            let key = std::fs::read_to_string(directory.0.join("agent-key.pem")).unwrap();
            assert!(enroll_if_needed(
                &endpoint,
                "synthetic-key",
                "agent",
                "host",
                path.to_str().unwrap(),
                certs,
                &token
            )
            .await
            .is_err());
            assert_eq!(
                std::fs::read_to_string(directory.0.join("agent-key.pem")).unwrap(),
                key
            );
            assert!(
                refresh_token(&endpoint, "synthetic-key", "agent", certs, &token)
                    .await
                    .is_err()
            );
            assert_eq!(token.read().unwrap().as_deref(), Some("original-token"));
        }
        let token = crate::SharedToken::default();
        enroll_if_needed("", "", "agent", "host", "/not-read", "/not-created", &token)
            .await
            .unwrap();
    }

    #[test]
    fn renewal_keeps_private_key_and_refresh_proves_possession() {
        use base64::Engine as _;
        let dir = std::env::temp_dir().join(format!("dodo-proof-{}", uuid::Uuid::new_v4()));
        let (key, _) = generate_csr("test-agent", None).expect("key");
        write_private_file(
            dir.join("agent-key.pem").to_str().expect("path"),
            key.as_bytes(),
        )
        .expect("persist key");
        let (renewed_key, _) = generate_csr("test-agent", Some(&key)).expect("renewal CSR");
        assert_eq!(key, renewed_key);
        let (_, timestamp, signature) =
            refresh_proof("test-agent", dir.to_str().expect("dir")).expect("proof");
        let pair = KeyPair::from_pem(&key).expect("parse key");
        let verifier = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            pair.public_key_raw(),
        );
        let signature = base64::engine::general_purpose::STANDARD
            .decode(signature)
            .expect("base64");
        let message = format!("dodo-token-refresh\ntest-agent\n{timestamp}");
        verifier
            .verify(message.as_bytes(), &signature)
            .expect("valid proof");
        assert!(verifier
            .verify(b"dodo-token-refresh\nother-agent\n0", &signature)
            .is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.join("agent-key.pem"))
                    .expect("key metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&dir)
                    .expect("dir metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
        std::fs::remove_dir_all(dir).expect("cleanup");
    }

    #[test]
    fn unreadable_certificate_files_ask_for_renewal() {
        // SAC2 (HU279): a certificate file that does not parse is never trusted.
        let directory = crate::test_network::Directory::new();
        let path = directory.0.join("agent.pem");
        let path = path.to_str().expect("path");
        let (key_pem, _) = generate_csr("test-agent", None).expect("key");
        let valid = Certificate::from_params(CertificateParams::default())
            .expect("cert")
            .serialize_pem()
            .expect("pem");
        let unterminated = valid.lines().take(3).collect::<Vec<_>>().join("\n");
        for (label, contents) in [
            ("empty", Vec::new()),
            (
                "binary garbage, not UTF-8",
                vec![0x00, 0xff, 0xfe, 0x80, 0x0a],
            ),
            ("private key instead of certificate", key_pem.into_bytes()),
            ("unterminated section", unterminated.into_bytes()),
        ] {
            std::fs::write(path, contents).expect("write");
            assert!(cert_needs_renewal(path), "{label}");
        }
        // A section whose base64 does not decode is skipped.
        let corrupt_then_valid =
            format!("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n{valid}");
        std::fs::write(path, corrupt_then_valid).expect("write");
        assert!(!cert_needs_renewal(path));
    }

    #[test]
    fn the_first_certificate_in_the_file_decides_renewal() {
        // T1 (HU279): the leaf comes first and decides; a later certificate in
        // the file (a chain, a stale copy) must not hide or fake its expiry.
        let directory = crate::test_network::Directory::new();
        let path = directory.0.join("agent.pem");
        let path = path.to_str().expect("path");
        let mut params = CertificateParams::default();
        params.not_after = rcgen::date_time_ymd(2000, 1, 1);
        let expired = Certificate::from_params(params)
            .expect("expired")
            .serialize_pem()
            .expect("pem");
        let valid = Certificate::from_params(CertificateParams::default())
            .expect("valid")
            .serialize_pem()
            .expect("pem");
        std::fs::write(path, format!("{expired}{valid}")).expect("write");
        assert!(cert_needs_renewal(path), "expired leaf, valid one after it");
        std::fs::write(path, format!("{valid}{expired}")).expect("write");
        assert!(
            !cert_needs_renewal(path),
            "valid leaf, expired one after it"
        );
    }

    #[test]
    fn refresh_csr_and_proof_come_from_the_key_on_disk() {
        // T1 (HU279): the renewal CSR and the refresh proof use the one key in
        // agent-key.pem, so the renewed certificate matches the proven key.
        use base64::Engine as _;
        let directory = crate::test_network::Directory::new();
        let dir = directory.0.join("certs");
        let (key, _) = generate_csr("test-agent", None).expect("key");
        write_private_file(
            dir.join("agent-key.pem").to_str().expect("path"),
            key.as_bytes(),
        )
        .expect("persist key");
        let (csr_pem, timestamp, signature) =
            refresh_proof("test-agent", dir.to_str().expect("dir")).expect("proof");
        let csr_der =
            rustls_pki_types::CertificateSigningRequestDer::from_pem_slice(csr_pem.as_bytes())
                .expect("CSR PEM");
        let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(
            csr_der.as_ref(),
        )
        .expect("CSR DER");
        let csr_public = csr
            .certification_request_info
            .subject_pki
            .subject_public_key
            .data
            .to_vec();
        let key_public = KeyPair::from_pem(&key)
            .expect("key")
            .public_key_raw()
            .to_vec();
        assert_eq!(csr_public, key_public, "CSR carries another key");
        let signature = base64::engine::general_purpose::STANDARD
            .decode(signature)
            .expect("base64");
        let message = format!("dodo-token-refresh\ntest-agent\n{timestamp}");
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            csr_public,
        )
        .verify(message.as_bytes(), &signature)
        .expect("proof verifies with the CSR key");
    }

    #[test]
    fn unreadable_identity_keys_are_errors() {
        // SAC2 (HU279): the refresh proof is never signed with a key that does
        // not parse as a P-256 PKCS#8 private key.
        let rng = ring::rand::SystemRandom::new();
        let (key_pem, _) = generate_csr("test-agent", None).expect("key");
        assert!(signing_key(&key_pem, &rng).is_ok());
        let cert_pem = Certificate::from_params(CertificateParams::default())
            .expect("cert")
            .serialize_pem()
            .expect("pem");
        let mut ed25519 = CertificateParams::default();
        ed25519.alg = &rcgen::PKCS_ED25519;
        let ed25519 = Certificate::from_params(ed25519)
            .expect("ed25519")
            .serialize_private_key_pem();
        let truncated = key_pem.lines().take(2).collect::<Vec<_>>().join("\n");
        for (label, contents) in [
            ("empty", String::new()),
            ("binary garbage", "\u{0}\u{1}\u{2}\u{ff}".to_string()),
            ("certificate instead of key", cert_pem),
            ("truncated key", truncated),
            (
                "corrupt base64",
                "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n".to_string(),
            ),
            ("Ed25519 key instead of P-256", ed25519),
            (
                "corrupt section before the key",
                format!("-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n{key_pem}"),
            ),
            (
                "PKCS#1 section before the PKCS#8 key",
                format!(
                    "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n{key_pem}"
                ),
            ),
        ] {
            assert!(signing_key(&contents, &rng).is_err(), "{label}");
        }
    }

    #[test]
    fn identity_key_errors_never_carry_key_material() {
        // The PEM parser's error can quote the offending line. That line is
        // the private key, and the error is logged on every retry and printed
        // with {:?} when the agent exits.
        let rng = ring::rand::SystemRandom::new();
        let (key_pem, _) = generate_csr("test-agent", None).expect("key");
        let body = key_pem.lines().nth(1).expect("base64 line").to_string();
        let glued = key_pem.replacen("-----\n", "-----", 1);
        let error = signing_key(&glued, &rng).expect_err("illegal section start");
        let debug = format!("{error:?}");
        assert!(!debug.contains(&body[..16]), "{debug}");
        assert!(!debug.contains("45, 45, 45"), "{debug}");
    }

    #[test]
    fn refresh_proof_is_signed_with_the_first_key_in_the_file() {
        // SAC3 (HU279): the proof verifies with the agent's public key and not
        // with any other P-256 key, even one stored after it in the same file.
        let rng = ring::rand::SystemRandom::new();
        let (agent_key, _) = generate_csr("test-agent", None).expect("agent key");
        let (other_key, _) = generate_csr("test-agent", None).expect("other key");
        let message = b"dodo-token-refresh\ntest-agent\n0";
        let signature = signing_key(&format!("{agent_key}{other_key}"), &rng)
            .expect("signer")
            .sign(&rng, message)
            .expect("sign");
        let verifies_with = |pem: &str| {
            let public = KeyPair::from_pem(pem)
                .expect("key")
                .public_key_raw()
                .to_vec();
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_ASN1,
                public,
            )
            .verify(message, signature.as_ref())
            .is_ok()
        };
        assert!(verifies_with(&agent_key));
        assert!(!verifies_with(&other_key));
    }

    /// The ingestor's enrollment handler reads `host_id` from the request
    /// body to populate agents.host_id (the stable cross-reinstall identity
    /// used for host dedup) — this pins the wire field name so a rename
    /// here doesn't silently stop working server-side.
    #[test]
    fn enroll_request_serializes_host_id() {
        let req = EnrollRequest {
            agent_id: "11111111-1111-4111-8111-111111111111",
            host_id: "22222222-2222-4222-8222-222222222222",
            role: "node",
            csr_pem: "-----BEGIN CERTIFICATE REQUEST-----\n...".to_string(),
        };

        let value = serde_json::to_value(&req).expect("EnrollRequest must serialize");
        assert_eq!(value["agent_id"], "11111111-1111-4111-8111-111111111111");
        assert_eq!(value["host_id"], "22222222-2222-4222-8222-222222222222");
        assert_eq!(value["role"], "node");
        assert!(value["csr_pem"].as_str().unwrap().starts_with("-----BEGIN"));
    }
}
