//! Minimal HTTP health endpoint for liveness/readiness probes.
//!
//! `GET /healthz` answers 200 while the process is up. `GET /readyz` answers
//! 200 once startup finished (enrollment attempted, transport spawned) and 503
//! before that, or while the server refuses the enrollment. Plain HTTP/1.1 over a tokio `TcpListener`, so it adds no
//! dependency (axum is only compiled with the `otel` feature).

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// What `/readyz` answers about the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    Starting = 0,
    Ready = 1,
    /// The server refused the enrollment; the agent is asking again (HU307).
    Refused = 2,
}

impl Readiness {
    fn load(state: &AtomicU8) -> Self {
        match state.load(Ordering::Relaxed) {
            1 => Self::Ready,
            2 => Self::Refused,
            _ => Self::Starting,
        }
    }
}

/// Status line and body for a request line such as `GET /healthz HTTP/1.1`.
pub fn route(request_line: &str, readiness: Readiness) -> (&'static str, &'static str) {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    match (method, path) {
        ("GET", "/healthz") => ("200 OK", "ok\n"),
        ("GET", "/readyz") => match readiness {
            Readiness::Ready => ("200 OK", "ready\n"),
            Readiness::Starting => ("503 Service Unavailable", "starting\n"),
            Readiness::Refused => ("503 Service Unavailable", "refused\n"),
        },
        _ => ("404 Not Found", "not found\n"),
    }
}

/// Serve probes on `listen` until `token` is cancelled. A bind failure is
/// logged and the agent keeps running: health is an aid, not a dependency.
pub async fn serve(listen: String, readiness: Arc<AtomicU8>, token: CancellationToken) {
    let listener = match TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            warn!(listen = %listen, error = %e, "health server disabled: bind failed");
            return;
        }
    };
    info!(listen = %listen, "health server listening");

    loop {
        tokio::select! {
            _ = token.cancelled() => return,
            accepted = listener.accept() => {
                let Ok((mut stream, _)) = accepted else { continue };
                let readiness = Readiness::load(&readiness);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = match tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        stream.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) => n,
                        _ => return,
                    };
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let first_line = head.lines().next().unwrap_or("");
                    let (status, body) = route(first_line, readiness);
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn healthz_is_always_ok() {
        assert_eq!(
            route("GET /healthz HTTP/1.1", Readiness::Starting).0,
            "200 OK"
        );
        assert_eq!(route("GET /healthz HTTP/1.1", Readiness::Ready).0, "200 OK");
    }

    #[test]
    fn readyz_follows_the_readiness() {
        assert_eq!(
            route("GET /readyz HTTP/1.1", Readiness::Starting),
            ("503 Service Unavailable", "starting\n")
        );
        assert_eq!(route("GET /readyz HTTP/1.1", Readiness::Ready).0, "200 OK");
        // HU307: alive, not ready, and it says why.
        assert_eq!(
            route("GET /readyz HTTP/1.1", Readiness::Refused),
            ("503 Service Unavailable", "refused\n")
        );
        assert_eq!(
            route("GET /healthz HTTP/1.1", Readiness::Refused).0,
            "200 OK"
        );
    }

    #[test]
    fn unknown_path_or_method_is_404() {
        assert_eq!(route("GET / HTTP/1.1", Readiness::Ready).0, "404 Not Found");
        assert_eq!(
            route("POST /healthz HTTP/1.1", Readiness::Ready).0,
            "404 Not Found"
        );
        assert_eq!(route("", Readiness::Ready).0, "404 Not Found");
    }

    #[tokio::test]
    async fn serves_probes_over_tcp() {
        let ready = Arc::new(AtomicU8::new(Readiness::Starting as u8));
        let token = CancellationToken::new();
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap().to_string();
        drop(probe);
        tokio::spawn(serve(addr.clone(), ready.clone(), token.clone()));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        async fn get(addr: &str, path: &str) -> String {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            out
        }

        assert!(get(&addr, "/healthz").await.starts_with("HTTP/1.1 200"));
        assert!(get(&addr, "/readyz").await.starts_with("HTTP/1.1 503"));
        ready.store(Readiness::Ready as u8, Ordering::Relaxed);
        assert!(get(&addr, "/readyz").await.starts_with("HTTP/1.1 200"));
        token.cancel();
    }
}
