//! Nginx collector — `stub_status` over HTTP.
//!
//! Activated only when `DODO_AGENT_NGINX_URL` is set, e.g.
//! `http://127.0.0.1:8080/nginx_status`.
//!
//! Metric names follow the OTel nginx receiver (what the dashboard template
//! queries). `nginx.requests` and `nginx.connections_{accepted,handled}` are
//! cumulative counters. `nginx.connections_current` is split into the
//! `reading`/`writing`/`waiting` states only, which add up to nginx's "Active
//! connections" — so `sum()` over the metric is the active count.
//!
//! # SECURITY
//! - URL is never logged (it may carry basic-auth credentials)
//! - Read-only GET of the status page

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use agent_core::{Collector, CollectorError, Envelope, SignalType};

use crate::client_config::optional_target_from_env;
use crate::helpers;

const COLLECT_INTERVAL_SECS: u64 = 15;
const URL_ENV_VAR: &str = "DODO_AGENT_NGINX_URL";

#[derive(Debug, PartialEq)]
struct StubStatus {
    active: u64,
    accepted: u64,
    handled: u64,
    requests: u64,
    reading: u64,
    writing: u64,
    waiting: u64,
}

fn parse_stub_status(body: &str) -> Option<StubStatus> {
    let mut lines = body.lines().map(str::trim).filter(|l| !l.is_empty());
    let active = lines
        .next()?
        .strip_prefix("Active connections:")?
        .trim()
        .parse()
        .ok()?;
    lines.next()?.strip_prefix("server accepts handled")?;
    let mut totals = lines.next()?.split_whitespace().map(str::parse::<u64>);
    let accepted = totals.next()?.ok()?;
    let handled = totals.next()?.ok()?;
    let requests = totals.next()?.ok()?;
    // "Reading: 0 Writing: 1 Waiting: 0"
    let mut states = lines
        .next()?
        .split_whitespace()
        .skip(1)
        .step_by(2)
        .map(str::parse::<u64>);
    Some(StubStatus {
        active,
        accepted,
        handled,
        requests,
        reading: states.next()?.ok()?,
        writing: states.next()?.ok()?,
        waiting: states.next()?.ok()?,
    })
}

pub struct NginxCollector {
    host_id: String,
    hostname: String,
    url: Option<String>,
    client: reqwest::Client,
}

impl NginxCollector {
    pub fn new(host_id: String, hostname: String) -> Self {
        Self {
            host_id,
            hostname,
            url: optional_target_from_env(URL_ENV_VAR, "Nginx", "URL"),
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap_or_default(),
        }
    }

    async fn collect_impl(&self) -> Result<Vec<Envelope>, CollectorError> {
        let Some(url) = &self.url else {
            return Ok(Vec::new());
        };
        // without_url(): reqwest errors otherwise echo the URL.
        let body = self
            .client
            .get(url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| CollectorError::Failed(format!("nginx status: {}", e.without_url())))?
            .text()
            .await
            .map_err(|e| CollectorError::Failed(format!("nginx status: {}", e.without_url())))?;
        let status = parse_stub_status(&body).ok_or_else(|| {
            CollectorError::Failed("response is not an nginx stub_status page".into())
        })?;
        Ok(self.envelopes(&status))
    }

    fn envelopes(&self, s: &StubStatus) -> Vec<Envelope> {
        let labels = [
            ("host", self.hostname.as_str()),
            ("host_id", self.host_id.as_str()),
            ("service", "nginx"),
        ];
        let mut out: Vec<Envelope> = [
            ("nginx.requests", s.requests),
            ("nginx.connections_accepted", s.accepted),
            ("nginx.connections_handled", s.handled),
        ]
        .iter()
        .map(|(name, v)| helpers::metric_envelope(name, *v as f64, &labels, "counter"))
        .collect();
        for (state, v) in [
            ("reading", s.reading),
            ("writing", s.writing),
            ("waiting", s.waiting),
        ] {
            let mut l = labels.to_vec();
            l.push(("state", state));
            out.push(helpers::metric_envelope(
                "nginx.connections_current",
                v as f64,
                &l,
                "gauge",
            ));
        }
        out
    }
}

impl Collector for NginxCollector {
    fn name(&self) -> &str {
        "nginx"
    }

    fn signal_type(&self) -> SignalType {
        SignalType::Metric
    }

    fn interval(&self) -> Duration {
        Duration::from_secs(COLLECT_INTERVAL_SECS)
    }

    fn collect(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>> {
        Box::pin(self.collect_impl())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: &str = "Active connections: 291 \nserver accepts handled requests\n 16630948 16630946 31070465 \nReading: 6 Writing: 179 Waiting: 106 \n";

    #[test]
    fn parses_stub_status() {
        let s = parse_stub_status(PAGE).unwrap();
        assert_eq!(
            s,
            StubStatus {
                active: 291,
                accepted: 16630948,
                handled: 16630946,
                requests: 31070465,
                reading: 6,
                writing: 179,
                waiting: 106,
            }
        );
        assert_eq!(s.reading + s.writing + s.waiting, s.active);
    }

    #[test]
    fn rejects_other_pages() {
        assert!(parse_stub_status("<html>404</html>").is_none());
        assert!(parse_stub_status("").is_none());
    }

    #[tokio::test]
    async fn inactive_without_url() {
        std::env::remove_var(URL_ENV_VAR);
        let c = NginxCollector::new("h".into(), "name".into());
        assert!(c.collect().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[ignore = "needs a running nginx: DODO_AGENT_NGINX_URL"]
    async fn live_nginx() {
        let c = NginxCollector::new("h".into(), "live".into());
        for env in c.collect().await.unwrap() {
            crate::helpers::print_metric(&env);
        }
    }
}
