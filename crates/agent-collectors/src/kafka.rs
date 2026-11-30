//! Kafka collector — consumer group lag and partition health through the
//! broker protocol (no JMX/Jolokia).
//!
//! Activated only when `DODO_AGENT_KAFKA_BROKERS` is set
//! (`broker1:9092,broker2:9092`). PLAINTEXT listeners only: TLS and SASL are
//! not supported. The advertised listeners must be reachable from the agent.
//! Run it on one agent per cluster, or every metric is reported twice.
//!
//! Read-only: it joins no group, commits nothing and reads no records.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use agent_core::{Collector, CollectorError, Envelope, SignalType};
use tokio::sync::Mutex;

use crate::client_config::optional_target_from_env;
use crate::helpers;
use crate::kafka_protocol::{Broker, Metadata, Offsets};

const COLLECT_INTERVAL_SECS: u64 = 30;
const BROKERS_ENV_VAR: &str = "DODO_AGENT_KAFKA_BROKERS";
const TIMEOUT: Duration = Duration::from_secs(20);
/// Cardinality bounds.
const MAX_GROUPS: usize = 200;
const MAX_TOPICS: usize = 500;

type EndOffsets = HashMap<(String, i32), i64>;

/// (group, topic) → (total lag, worst partition lag).
fn group_lag(
    committed: &[(String, Offsets)],
    end: &EndOffsets,
) -> BTreeMap<(String, String), (i64, i64)> {
    let mut out = BTreeMap::new();
    for (group, offsets) in committed {
        for (topic, partition, offset) in offsets {
            let Some(end_offset) = end.get(&(topic.clone(), *partition)) else {
                continue;
            };
            let lag = (end_offset - offset).max(0);
            let entry = out
                .entry((group.clone(), topic.clone()))
                .or_insert((0i64, 0i64));
            entry.0 += lag;
            entry.1 = entry.1.max(lag);
        }
    }
    out
}

/// (partitions, under replicated, offline)
fn partition_health(meta: &Metadata) -> (usize, usize, usize) {
    let all = || meta.topics.iter().flat_map(|t| &t.partitions);
    (
        all().count(),
        all().filter(|p| p.in_sync < p.replicas).count(),
        all().filter(|p| p.leader < 0).count(),
    )
}

pub struct KafkaCollector {
    host_id: String,
    bootstrap: Option<String>,
    /// topic → (sum of end offsets, partitions, when).
    previous: Mutex<HashMap<String, (i64, usize, Instant)>>,
}

impl KafkaCollector {
    pub fn new(host_id: String) -> Self {
        Self {
            host_id,
            bootstrap: optional_target_from_env(BROKERS_ENV_VAR, "Kafka", "broker list"),
            previous: Mutex::new(HashMap::new()),
        }
    }

    fn metric(&self, name: &str, value: f64, extra: &[(&str, &str)]) -> Envelope {
        let mut labels = vec![("host_id", self.host_id.as_str()), ("service", "kafka")];
        labels.extend_from_slice(extra);
        helpers::metric_envelope(name, value, &labels, "gauge")
    }

    async fn scrape(&self, bootstrap: &str) -> Result<Vec<Envelope>, CollectorError> {
        let mut last_error = CollectorError::Failed("no Kafka brokers configured".into());
        let mut meta = None;
        for addr in bootstrap
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
        {
            match async { Broker::connect(addr).await?.metadata().await }.await {
                Ok(m) => {
                    meta = Some(m);
                    break;
                }
                Err(e) => last_error = e,
            }
        }
        let Some(meta) = meta else {
            return Err(last_error);
        };

        let mut brokers = HashMap::new();
        for (id, addr) in &meta.brokers {
            match Broker::connect(addr).await {
                Ok(b) => {
                    brokers.insert(*id, b);
                }
                Err(e) => tracing::warn!(error = %e, "Kafka broker unreachable"),
            }
        }

        // Each broker lists only the groups it coordinates.
        let mut committed: Vec<(String, Offsets)> = Vec::new();
        let mut members = Vec::new();
        for broker in brokers.values_mut() {
            let groups: Vec<String> = broker
                .list_groups()
                .await?
                .into_iter()
                // "" = offsets only; anything else is Connect and friends.
                .filter(|(_, protocol)| protocol.is_empty() || protocol == "consumer")
                .map(|(id, _)| id)
                .take(MAX_GROUPS.saturating_sub(committed.len()))
                .collect();
            if groups.is_empty() {
                continue;
            }
            members.extend(broker.group_members(&groups).await?);
            for group in groups {
                match broker.committed_offsets(&group).await {
                    Ok(offsets) => committed.push((group, offsets)),
                    Err(e) => tracing::debug!(error = %e, "Kafka group offsets unavailable"),
                }
            }
        }

        let wanted: HashSet<&str> = committed
            .iter()
            .flat_map(|(_, o)| o.iter().map(|(t, _, _)| t.as_str()))
            .collect();
        let topics: Vec<_> = meta
            .topics
            .iter()
            .filter(|t| !t.internal || wanted.contains(t.name.as_str()))
            .take(MAX_TOPICS)
            .collect();
        let mut end: EndOffsets = HashMap::new();
        for (id, broker) in &mut brokers {
            let led: Vec<(&str, Vec<i32>)> = topics
                .iter()
                .filter_map(|t| {
                    let ps: Vec<i32> = t
                        .partitions
                        .iter()
                        .filter(|p| p.leader == *id)
                        .map(|p| p.index)
                        .collect();
                    (!ps.is_empty()).then_some((t.name.as_str(), ps))
                })
                .collect();
            if led.is_empty() {
                continue;
            }
            for (topic, partition, offset) in broker.end_offsets(&led).await? {
                end.insert((topic, partition), offset);
            }
        }

        let (partitions, under_replicated, offline) = partition_health(&meta);
        let mut out = vec![
            self.metric("kafka.brokers", meta.brokers.len() as f64, &[]),
            self.metric(
                "kafka.topics",
                meta.topics.iter().filter(|t| !t.internal).count() as f64,
                &[],
            ),
            self.metric("kafka.partitions.total", partitions as f64, &[]),
            self.metric(
                "kafka.partitions.under_replicated",
                under_replicated as f64,
                &[],
            ),
            self.metric("kafka.partitions.offline", offline as f64, &[]),
        ];
        for ((group, topic), (lag, max)) in group_lag(&committed, &end) {
            let l = [("group", group.as_str()), ("topic", topic.as_str())];
            out.push(self.metric("kafka.consumer_group.lag", lag as f64, &l));
            out.push(self.metric("kafka.consumer_group.lag_max", max as f64, &l));
        }
        for (group, count) in members {
            out.push(self.metric(
                "kafka.consumer_group.members",
                count as f64,
                &[("group", &group)],
            ));
        }

        let now = Instant::now();
        let mut previous = self.previous.lock().await;
        let mut next = HashMap::new();
        for t in topics.iter().filter(|t| !t.internal) {
            let offsets: Vec<i64> = t
                .partitions
                .iter()
                .filter_map(|p| end.get(&(t.name.clone(), p.index)).copied())
                .collect();
            let (total, count) = (offsets.iter().sum::<i64>(), offsets.len());
            // Only comparable when the same number of partitions answered.
            if let Some((was, was_count, at)) = previous.get(&t.name) {
                let secs = now.duration_since(*at).as_secs_f64();
                if *was_count == count && total >= *was && secs > 0.0 {
                    out.push(self.metric(
                        "kafka.topic.messages_per_sec",
                        (total - was) as f64 / secs,
                        &[("topic", &t.name)],
                    ));
                }
            }
            next.insert(t.name.clone(), (total, count, now));
        }
        *previous = next;
        Ok(out)
    }

    async fn collect_impl(&self) -> Result<Vec<Envelope>, CollectorError> {
        let Some(bootstrap) = &self.bootstrap else {
            return Ok(Vec::new());
        };
        tokio::time::timeout(TIMEOUT, self.scrape(bootstrap))
            .await
            .map_err(|_| CollectorError::Timeout)?
    }
}

impl Collector for KafkaCollector {
    fn name(&self) -> &str {
        "kafka"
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
    use crate::kafka_protocol::{Partition, Topic};

    #[test]
    fn lag_sums_partitions_and_keeps_the_worst() {
        let committed = vec![(
            "billing".to_string(),
            vec![
                ("orders".to_string(), 0, 10),
                ("orders".to_string(), 1, 50),
                ("orders".to_string(), 2, 5), // no end offset: ignored
            ],
        )];
        let end = EndOffsets::from([
            (("orders".to_string(), 0), 25),
            (("orders".to_string(), 1), 40), // committed past end → 0
        ]);
        assert_eq!(
            group_lag(&committed, &end)[&("billing".to_string(), "orders".to_string())],
            (15, 15)
        );
    }

    #[test]
    fn counts_unhealthy_partitions() {
        let p = |leader, in_sync| Partition {
            index: 0,
            leader,
            replicas: 3,
            in_sync,
        };
        let meta = Metadata {
            brokers: vec![],
            topics: vec![Topic {
                name: "t".into(),
                internal: false,
                partitions: vec![p(1, 3), p(1, 2), p(-1, 0)],
            }],
        };
        assert_eq!(partition_health(&meta), (3, 2, 1));
    }

    #[tokio::test]
    async fn inactive_without_brokers() {
        std::env::remove_var(BROKERS_ENV_VAR);
        let c = KafkaCollector::new("h".into());
        assert!(c.collect().await.unwrap().is_empty());
    }

    #[tokio::test]
    #[ignore = "needs a running Kafka: DODO_AGENT_KAFKA_BROKERS"]
    async fn live_kafka() {
        let c = KafkaCollector::new("h".into());
        c.collect().await.unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        for env in c.collect().await.unwrap() {
            crate::helpers::print_metric(&env);
        }
    }
}
