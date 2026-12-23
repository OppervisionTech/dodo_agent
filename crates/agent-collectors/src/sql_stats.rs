//! Per-statement database statistics (pg_stat_statements, MySQL digests).
//!
//! # SECURITY / PRIVACY
//! Only *normalized* statements leave the host: literals are replaced by `?`,
//! only DML is reported (utility statements such as `CREATE ROLE ... PASSWORD`
//! are dropped), and the text is truncated. Values never reach the platform.

use std::collections::HashMap;
use std::time::Instant;

use agent_core::Envelope;

use crate::helpers;

pub const MAX_TEXT_LEN: usize = 300;
pub const TOP_N: usize = 20;

/// Cumulative counters for one statement, as the database reports them.
#[derive(Debug, Clone, PartialEq)]
pub struct Stat {
    pub id: String,
    pub text: String,
    pub calls: f64,
    pub time_ms: f64,
    pub rows: f64,
}

/// Change of a statement over one collection interval.
#[derive(Debug, Clone, PartialEq)]
pub struct StatDelta {
    pub id: String,
    pub text: String,
    pub calls: f64,
    pub time_ms: f64,
    pub rows: f64,
}

/// Normalizes a statement for reporting; `None` means "do not report it".
pub fn normalize_sql(sql: &str) -> Option<String> {
    let trimmed = sql.trim_start();
    let first = trimmed
        .split(|c: char| c.is_whitespace() || c == '(')
        .next()?
        .to_ascii_lowercase();
    if !matches!(
        first.as_str(),
        "select" | "insert" | "update" | "delete" | "with" | "merge" | "replace"
    ) {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len().min(MAX_TEXT_LEN + 8));
    let mut chars = trimmed.chars().peekable();
    let mut last_space = false;
    while let Some(c) = chars.next() {
        match c {
            // quoted literal ('..' with '' escape) -> ?
            '\'' => {
                while let Some(n) = chars.next() {
                    if n == '\'' {
                        if chars.peek() == Some(&'\'') {
                            chars.next();
                        } else {
                            break;
                        }
                    } else if n == '\\' {
                        chars.next();
                    }
                }
                out.push('?');
                last_space = false;
            }
            // dollar-quoted or numeric parameters ($1) are already placeholders
            c if c.is_ascii_digit()
                && !out
                    .chars()
                    .last()
                    .is_some_and(|p| p.is_alphanumeric() || p == '_' || p == '$' || p == '.') =>
            {
                while chars
                    .peek()
                    .is_some_and(|n| n.is_ascii_digit() || *n == '.')
                {
                    chars.next();
                }
                out.push('?');
                last_space = false;
            }
            c if c.is_whitespace() => {
                if !last_space {
                    out.push(' ');
                }
                last_space = true;
            }
            c => {
                out.push(c);
                last_space = false;
            }
        }
        if out.len() >= MAX_TEXT_LEN {
            break;
        }
    }
    let mut s = out.trim().to_string();
    if s.len() > MAX_TEXT_LEN {
        let mut cut = MAX_TEXT_LEN;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    (!s.is_empty()).then_some(s)
}

/// Stable short id for a normalized statement (FNV-1a, hex).
pub fn statement_id(normalized: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in normalized.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Top statements by time spent since the previous sample. A counter that went
/// backwards (stats reset, restart) is treated as a new baseline.
pub fn top_deltas(prev: &HashMap<String, Stat>, cur: &[Stat], n: usize) -> Vec<StatDelta> {
    let mut out: Vec<StatDelta> = cur
        .iter()
        .filter_map(|c| {
            let p = prev.get(&c.id)?;
            let (calls, time_ms, rows) =
                (c.calls - p.calls, c.time_ms - p.time_ms, c.rows - p.rows);
            (calls > 0.0 && time_ms >= 0.0 && rows >= 0.0).then(|| StatDelta {
                id: c.id.clone(),
                text: c.text.clone(),
                calls,
                time_ms,
                rows,
            })
        })
        .collect();
    out.sort_by(|a, b| b.time_ms.total_cmp(&a.time_ms));
    out.truncate(n);
    out
}

/// Previous sample of one database, to turn cumulative counters into rates.
#[derive(Default)]
pub struct Tracker {
    prev: Option<(Instant, HashMap<String, Stat>)>,
}

impl Tracker {
    /// Metrics for the top statements since the last call (none on the first).
    pub fn observe(&mut self, service: &str, host_id: &str, cur: Vec<Stat>) -> Vec<Envelope> {
        let now = Instant::now();
        let mut out = Vec::new();
        if let Some((at, prev)) = &self.prev {
            let secs = now.duration_since(*at).as_secs_f64().max(1.0);
            for d in top_deltas(prev, &cur, TOP_N) {
                let labels = [
                    ("host_id", host_id),
                    ("service", service),
                    ("statement_id", d.id.as_str()),
                    ("statement", d.text.as_str()),
                ];
                for (name, v) in [
                    ("db.statement.calls_per_sec", d.calls / secs),
                    ("db.statement.time_ms_per_sec", d.time_ms / secs),
                    ("db.statement.mean_ms", d.time_ms / d.calls),
                    ("db.statement.rows_per_call", d.rows / d.calls),
                ] {
                    out.push(helpers::metric_envelope(name, v, &labels, "gauge"));
                }
            }
        }
        self.prev = Some((now, cur.into_iter().map(|s| (s.id.clone(), s)).collect()));
        out
    }
}

/// Merges rows that normalize to the same statement (different database or
/// query id, same shape) so ids are unique per sample.
pub fn merge(rows: impl IntoIterator<Item = (String, f64, f64, f64)>) -> Vec<Stat> {
    let mut map: HashMap<String, Stat> = HashMap::new();
    for (text, calls, time_ms, r) in rows {
        let Some(norm) = normalize_sql(&text) else {
            continue;
        };
        let id = statement_id(&norm);
        let e = map.entry(id.clone()).or_insert(Stat {
            id,
            text: norm,
            calls: 0.0,
            time_ms: 0.0,
            rows: 0.0,
        });
        e.calls += calls;
        e.time_ms += time_ms;
        e.rows += r;
    }
    map.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_literals_and_numbers() {
        assert_eq!(
            normalize_sql("SELECT * FROM users WHERE email = 'a@b.com' AND id = 42 AND x = $1")
                .unwrap(),
            "SELECT * FROM users WHERE email = ? AND id = ? AND x = $1"
        );
        assert_eq!(
            normalize_sql("select 'it''s a secret', t1.col2 from t1 where n > 3.14").unwrap(),
            "select ?, t1.col2 from t1 where n > ?"
        );
    }

    #[test]
    fn drops_utility_statements_that_can_hold_secrets() {
        for s in [
            "CREATE ROLE bob PASSWORD 'hunter2'",
            "ALTER USER x WITH PASSWORD 'y'",
            "SET search_path = 'a'",
            "COPY t FROM '/x'",
            "",
        ] {
            assert!(normalize_sql(s).is_none(), "{s}");
        }
    }

    #[test]
    fn collapses_whitespace_and_truncates_on_char_boundary() {
        assert_eq!(
            normalize_sql("SELECT   1\n\tFROM  t").unwrap(),
            "SELECT ? FROM t"
        );
        let long = format!("SELECT {}", "é,".repeat(500));
        let n = normalize_sql(&long).unwrap();
        assert!(n.len() <= MAX_TEXT_LEN);
    }

    #[test]
    fn id_is_stable() {
        assert_eq!(statement_id("SELECT ?"), statement_id("SELECT ?"));
        assert_ne!(statement_id("SELECT ?"), statement_id("SELECT ? FROM t"));
    }

    fn st(id: &str, calls: f64, time: f64) -> Stat {
        Stat {
            id: id.into(),
            text: id.into(),
            calls,
            time_ms: time,
            rows: calls,
        }
    }

    #[test]
    fn deltas_rank_by_time_and_ignore_resets_and_new() {
        let prev: HashMap<_, _> = [
            st("a", 10.0, 100.0),
            st("b", 10.0, 100.0),
            st("c", 10.0, 100.0),
        ]
        .into_iter()
        .map(|s| (s.id.clone(), s))
        .collect();
        let cur = [
            st("a", 20.0, 150.0),
            st("b", 15.0, 400.0),
            st("c", 2.0, 5.0),
            st("new", 5.0, 50.0),
        ];
        let d = top_deltas(&prev, &cur, 10);
        assert_eq!(
            d.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert_eq!(d[0].calls, 5.0);
        assert_eq!(top_deltas(&prev, &cur, 1).len(), 1);
    }

    #[test]
    fn merge_unifies_same_shape_and_skips_utility() {
        let m = merge([
            ("SELECT * FROM t WHERE id = 1".to_string(), 1.0, 2.0, 1.0),
            ("SELECT * FROM t WHERE id = 2".to_string(), 3.0, 4.0, 3.0),
            ("CREATE ROLE x PASSWORD 'p'".to_string(), 1.0, 1.0, 0.0),
        ]);
        assert_eq!(m.len(), 1);
        assert_eq!((m[0].calls, m[0].time_ms), (4.0, 6.0));
    }
}
