//! MySQL collector — `performance_schema`.
//!
//! Activated only when `DODO_AGENT_MYSQL_DSN` is set, e.g.
//! `mysql://dodo_monitor:password@localhost:3306/`. Add `?require_ssl=true`
//! for TLS.
//!
//! The user needs only `SELECT ON performance_schema.*`. Rates are computed
//! between two samples, so the first tick reports connections only.
//!
//! # SECURITY
//! - DSN is NEVER logged (contains credentials)
//! - Only SELECTs on performance_schema (no application data)

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use agent_core::{Collector, CollectorError, Envelope, SignalType};
use mysql_async::prelude::Queryable;
use mysql_async::{Conn, Opts};
use tokio::sync::Mutex;

use crate::client_config::optional_target_from_env;
use crate::helpers;

const COLLECT_INTERVAL_SECS: u64 = 15;
const DSN_ENV_VAR: &str = "DODO_AGENT_MYSQL_DSN";
const TIMEOUT: Duration = Duration::from_secs(10);

const STATUS_SQL: &str =
    "SELECT VARIABLE_NAME, VARIABLE_VALUE FROM performance_schema.global_status \
     WHERE VARIABLE_NAME IN ('Threads_connected','Threads_running','Questions','Slow_queries',\
     'Aborted_connects','Innodb_row_lock_waits','Innodb_buffer_pool_read_requests',\
     'Innodb_buffer_pool_reads','Innodb_buffer_pool_pages_total',\
     'Innodb_buffer_pool_pages_free')";
const MAX_CONNECTIONS_SQL: &str = "SELECT VARIABLE_NAME, VARIABLE_VALUE \
     FROM performance_schema.global_variables WHERE VARIABLE_NAME = 'max_connections'";
/// Totals over every SQL statement type. SUM_TIMER_WAIT is in picoseconds.
/// Top digests (already normalized by MySQL; sql_stats normalizes again).
/// SUM_TIMER_WAIT is in picoseconds.
const DIGESTS_SQL: &str = "SELECT DIGEST_TEXT, CAST(COUNT_STAR AS CHAR), \
     CAST(SUM_TIMER_WAIT AS CHAR), CAST(SUM_ROWS_SENT + SUM_ROWS_AFFECTED AS CHAR) \
     FROM performance_schema.events_statements_summary_by_digest \
     WHERE DIGEST_TEXT IS NOT NULL ORDER BY SUM_TIMER_WAIT DESC LIMIT 300";
const STATEMENTS_SQL: &str = "SELECT CAST(SUM(COUNT_STAR) AS CHAR), \
     CAST(SUM(SUM_TIMER_WAIT) AS CHAR), CAST(SUM(SUM_ERRORS) AS CHAR) \
     FROM performance_schema.events_statements_summary_global_by_event_name \
     WHERE EVENT_NAME LIKE 'statement/sql/%'";

#[derive(Debug, Clone, Default)]
struct Sample {
    /// Lower-cased status/variable name → value.
    status: HashMap<String, f64>,
    /// (count, timer in picoseconds, errors); None without the grant.
    statements: Option<(f64, f64, f64)>,
}

impl Sample {
    fn get(&self, name: &str) -> Option<f64> {
        self.status.get(name).copied()
    }
}

/// (metric name, value, metric type) for one sample and its predecessor.
fn derive(cur: &Sample, prev: Option<(&Sample, f64)>) -> Vec<(&'static str, f64)> {
    let mut out = Vec::new();
    let connected = cur.get("threads_connected");
    let max = cur.get("max_connections");
    for (name, v) in [
        ("mysql.connections.connected", connected),
        ("mysql.connections.running", cur.get("threads_running")),
        ("mysql.connections.max", max),
        (
            "mysql.connections.percent",
            connected
                .zip(max.filter(|m| *m > 0.0))
                .map(|(c, m)| c / m * 100.0),
        ),
        (
            "mysql.innodb.buffer_pool.used_percent",
            cur.get("innodb_buffer_pool_pages_total")
                .filter(|t| *t > 0.0)
                .zip(cur.get("innodb_buffer_pool_pages_free"))
                .map(|(t, f)| (t - f) / t * 100.0),
        ),
    ] {
        if let Some(v) = v {
            out.push((name, v));
        }
    }

    let Some((prev, secs)) = prev.filter(|(_, s)| *s > 0.0) else {
        return out;
    };
    // None when missing or the counter went backwards (server restart).
    let delta = |name: &str| {
        cur.get(name)
            .zip(prev.get(name))
            .map(|(c, p)| c - p)
            .filter(|d| *d >= 0.0)
    };
    for (name, key) in [
        ("mysql.queries.per_sec", "questions"),
        ("mysql.slow_queries.per_sec", "slow_queries"),
        ("mysql.connections.aborted_per_sec", "aborted_connects"),
        (
            "mysql.innodb.row_lock_waits.per_sec",
            "innodb_row_lock_waits",
        ),
    ] {
        if let Some(d) = delta(key) {
            out.push((name, d / secs));
        }
    }
    if let (Some(requests), Some(disk)) = (
        delta("innodb_buffer_pool_read_requests"),
        delta("innodb_buffer_pool_reads"),
    ) {
        if requests > 0.0 {
            out.push((
                "mysql.innodb.buffer_pool.hit_ratio",
                ((requests - disk) / requests * 100.0).max(0.0),
            ));
        }
    }
    if let (Some(c), Some(p)) = (cur.statements, prev.statements) {
        let (count, timer, errors) = (c.0 - p.0, c.1 - p.1, c.2 - p.2);
        if count >= 0.0 && timer >= 0.0 && errors >= 0.0 {
            out.push(("mysql.statements.per_sec", count / secs));
            out.push(("mysql.statements.errors_per_sec", errors / secs));
            if count > 0.0 {
                out.push(("mysql.statements.latency_avg_ms", timer / count / 1e9));
            }
        }
    }
    out
}

#[derive(Default)]
struct State {
    conn: Option<Conn>,
    previous: Option<(Sample, Instant)>,
    digests: crate::sql_stats::Tracker,
}

pub struct MysqlCollector {
    host_id: String,
    hostname: String,
    dsn: Option<String>,
    state: Mutex<State>,
}

impl MysqlCollector {
    pub fn new(host_id: String, hostname: String) -> Self {
        Self {
            host_id,
            hostname,
            dsn: optional_target_from_env(DSN_ENV_VAR, "MySQL", "DSN"),
            state: Mutex::new(State::default()),
        }
    }

    async fn sample(conn: &mut Conn) -> Result<Sample, CollectorError> {
        let fail = |e: mysql_async::Error| CollectorError::Failed(format!("MySQL query: {e}"));
        let mut sample = Sample::default();
        for sql in [STATUS_SQL, MAX_CONNECTIONS_SQL] {
            let rows: Vec<(String, String)> = conn.query(sql).await.map_err(fail)?;
            for (name, value) in rows {
                if let Ok(v) = value.parse() {
                    sample.status.insert(name.to_ascii_lowercase(), v);
                }
            }
        }
        // Missing SELECT on performance_schema.* must not hide the rest.
        match conn
            .query_first::<(Option<String>, Option<String>, Option<String>), _>(STATEMENTS_SQL)
            .await
        {
            Ok(Some((count, timer, errors))) => {
                let num = |v: Option<String>| v.and_then(|v| v.parse::<f64>().ok());
                sample.statements = num(count)
                    .zip(num(timer))
                    .zip(num(errors))
                    .map(|((c, t), e)| (c, t, e));
            }
            Ok(None) => {}
            Err(e) => tracing::debug!(error = %e, "MySQL statement summary unavailable"),
        }
        Ok(sample)
    }

    async fn collect_impl(&self) -> Result<Vec<Envelope>, CollectorError> {
        let Some(dsn) = &self.dsn else {
            return Ok(Vec::new());
        };
        let mut state = self.state.lock().await;
        // Taken out so that any failure below drops it and reconnects next tick.
        let (conn, sample) = tokio::time::timeout(TIMEOUT, async {
            let mut conn = match state.conn.take() {
                Some(c) => c,
                None => {
                    // The parse error may quote the DSN: never include it.
                    let opts = Opts::from_url(dsn)
                        .map_err(|_| CollectorError::Failed("invalid MySQL DSN".into()))?;
                    Conn::new(opts)
                        .await
                        .map_err(|e| CollectorError::Failed(format!("MySQL connection: {e}")))?
                }
            };
            let sample = Self::sample(&mut conn).await?;
            Ok::<_, CollectorError>((conn, sample))
        })
        .await
        .map_err(|_| CollectorError::Timeout)??;
        state.conn = Some(conn);

        let now = Instant::now();
        let metrics = derive(
            &sample,
            state
                .previous
                .as_ref()
                .map(|(s, at)| (s, now.duration_since(*at).as_secs_f64())),
        );
        state.previous = Some((sample, now));

        let labels = [
            ("host", self.hostname.as_str()),
            ("host_id", self.host_id.as_str()),
            ("service", "mysql"),
        ];
        let mut envelopes: Vec<Envelope> = metrics
            .into_iter()
            .map(|(name, v)| helpers::metric_envelope(name, v, &labels, "gauge"))
            .collect();

        // Per-statement stats; without the grant the query fails and is skipped.
        if let Some(conn) = state.conn.as_mut() {
            let rows = tokio::time::timeout(
                TIMEOUT,
                conn.query::<(Option<String>, String, String, String), _>(DIGESTS_SQL),
            )
            .await;
            if let Ok(Ok(rows)) = rows {
                let num = |s: &str| s.parse::<f64>().ok();
                let stats =
                    crate::sql_stats::merge(rows.into_iter().filter_map(|(t, c, ps, r)| {
                        Some((t?, num(&c)?, num(&ps)? / 1e9, num(&r)?))
                    }));
                envelopes.extend(state.digests.observe("mysql", &self.host_id, stats));
            }
        }
        Ok(envelopes)
    }
}

impl Collector for MysqlCollector {
    fn name(&self) -> &str {
        "mysql"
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

    fn sample(pairs: &[(&str, f64)], statements: (f64, f64, f64)) -> Sample {
        Sample {
            status: pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect(),
            statements: Some(statements),
        }
    }

    fn value(out: &[(&str, f64)], name: &str) -> Option<f64> {
        out.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
    }

    #[test]
    fn rates_and_ratios_between_samples() {
        let prev = sample(
            &[
                ("questions", 100.0),
                ("innodb_buffer_pool_read_requests", 1000.0),
                ("innodb_buffer_pool_reads", 10.0),
            ],
            (10.0, 0.0, 0.0),
        );
        let cur = sample(
            &[
                ("threads_connected", 30.0),
                ("max_connections", 150.0),
                ("questions", 250.0),
                ("innodb_buffer_pool_read_requests", 2000.0),
                ("innodb_buffer_pool_reads", 60.0),
            ],
            (20.0, 50e9, 1.0),
        );
        let out = derive(&cur, Some((&prev, 15.0)));
        assert_eq!(value(&out, "mysql.connections.percent"), Some(20.0));
        assert_eq!(value(&out, "mysql.queries.per_sec"), Some(10.0));
        assert_eq!(
            value(&out, "mysql.innodb.buffer_pool.hit_ratio"),
            Some(95.0)
        );
        // 50e9 ps over 10 statements = 5 ms each.
        assert_eq!(value(&out, "mysql.statements.latency_avg_ms"), Some(5.0));
    }

    #[test]
    fn first_sample_and_restart_emit_no_rates() {
        let cur = sample(
            &[("threads_connected", 1.0), ("questions", 5.0)],
            (0.0, 0.0, 0.0),
        );
        assert!(value(&derive(&cur, None), "mysql.queries.per_sec").is_none());
        let prev = sample(&[("questions", 500.0)], (100.0, 0.0, 0.0));
        let out = derive(&cur, Some((&prev, 15.0)));
        assert!(value(&out, "mysql.queries.per_sec").is_none());
        assert!(value(&out, "mysql.statements.per_sec").is_none());
    }

    #[tokio::test]
    async fn inactive_without_dsn() {
        std::env::remove_var(DSN_ENV_VAR);
        let c = MysqlCollector::new("h".into(), "name".into());
        assert!(c.collect().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[ignore = "needs a running MySQL: DODO_AGENT_MYSQL_DSN"]
    async fn live_mysql() {
        let c = MysqlCollector::new("h".into(), "live".into());
        c.collect().await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        for env in c.collect().await.unwrap() {
            crate::helpers::print_metric(&env);
        }
    }
}
