//! Scheduler — runs each collector in its own tokio task at its configured interval.
//!
//! Part of HU013 (core loop, scheduler, collector trait).

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, Interval, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::registry::CollectorRegistry;
use crate::{AgentState, Collector, Envelope, SchedulerError};

/// Run all registered collectors on their individual intervals.
///
/// Each collector gets its own spawned task with a `tokio::time::interval`.
/// Envelopes produced by each collection pass are forwarded to `envelope_tx`.
///
/// The function returns when the `cancel_token` is cancelled (graceful
/// shutdown). All spawned tasks are automatically aborted via the `JoinSet`.
///
/// # Arguments
///
/// * `registry` — the collector registry (consumed; ownership moves here)
/// * `envelope_tx` — bounded mpsc sender for individual envelopes
/// * `cancel_token` — cancellation token for graceful shutdown
/// * `agent_state` — shared agent state for counters and identity
pub async fn run(
    registry: CollectorRegistry,
    envelope_tx: mpsc::Sender<Envelope>,
    cancel_token: CancellationToken,
    agent_state: AgentState,
) -> Result<(), SchedulerError> {
    let collectors = registry.into_collectors();

    if collectors.is_empty() {
        tracing::warn!("scheduler started with zero collectors — nothing to do");
        cancel_token.cancelled().await;
        return Ok(());
    }

    // Record active collector names.
    {
        let names: Vec<String> = collectors.iter().map(|c| c.name().to_owned()).collect();
        if let Ok(mut active) = agent_state.active_collectors.write() {
            *active = names;
        }
    }

    tracing::info!(
        collector_count = collectors.len(),
        "scheduler starting collectors"
    );

    let mut join_set: JoinSet<()> = JoinSet::new();
    // Each task runs at its collector's own interval; nothing retimes them.
    let mut periods = Vec::with_capacity(collectors.len());

    for collector in collectors {
        let tx = envelope_tx.clone();
        let token = cancel_token.clone();
        let state = agent_state.clone();

        // Arc the collector so we can share it across tick iterations
        // within the same task.
        let collector: Arc<dyn Collector> = Arc::from(collector);
        let (period_tx, period_rx) = watch::channel(collector.interval());
        periods.push(period_tx);

        join_set.spawn(run_collector(collector, period_rx, tx, token, state));
    }

    // Drop our copy so that when all tasks finish the channel closes.
    drop(envelope_tx);

    // Wait for cancellation.
    cancel_token.cancelled().await;

    tracing::info!("scheduler received shutdown signal, aborting collector tasks");

    // Abort all running collector tasks.
    join_set.abort_all();

    // Drain join results (ignore errors — they are aborts).
    while join_set.join_next().await.is_some() {}

    tracing::info!("scheduler shutdown complete");
    Ok(())
}

/// A collector the agent should be running. `key` is unique per config
/// entry; `fingerprint` identifies its settings. Same key and fingerprint as
/// a running collector means the running task is kept untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredCollector {
    pub key: String,
    pub fingerprint: String,
    /// Time between passes from the config; `None` means the collector's
    /// own `interval()` (HU286 D1). Not part of the fingerprint: a new
    /// interval retimes the running task instead of rebuilding it (D3).
    pub interval: Option<std::time::Duration>,
}

/// What one reconcile pass did, by collector key (sorted).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reconciled {
    pub started: Vec<String>,
    pub stopped: Vec<String>,
    pub kept: Vec<String>,
    /// Kept with the same instance, at a new interval (HU286 D3).
    pub retimed: Vec<String>,
}

struct RunningCollector {
    fingerprint: String,
    name: String,
    /// The instance, kept to resolve its default interval on a reload.
    collector: Arc<dyn Collector>,
    /// The interval asked for (config or default), before the floor.
    period: Duration,
    /// Retimes the running task without rebuilding the collector (HU286 D3).
    period_tx: watch::Sender<Duration>,
    token: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

/// Runs each collector in its own task and reconciles them with a new
/// desired set without touching the unchanged ones (HU280 D1): recreating
/// the logs collector would re-read every file.
pub struct Supervisor {
    envelope_tx: mpsc::Sender<Envelope>,
    cancel_token: CancellationToken,
    agent_state: AgentState,
    running: std::collections::BTreeMap<String, RunningCollector>,
}

impl Supervisor {
    pub fn new(
        envelope_tx: mpsc::Sender<Envelope>,
        cancel_token: CancellationToken,
        agent_state: AgentState,
    ) -> Self {
        Self {
            envelope_tx,
            cancel_token,
            agent_state,
            running: Default::default(),
        }
    }

    /// Bring the running collectors in line with `desired`. `build` is called
    /// only for new or changed keys, and all of them are built before anything
    /// stops: a build error returns and leaves every collector as it was
    /// (HU280 SAC3). `Ok(None)` from `build` means "nothing to run" for that key.
    pub async fn reconcile<E>(
        &mut self,
        desired: Vec<DesiredCollector>,
        mut build: impl FnMut(&str) -> Result<Option<Box<dyn Collector>>, E>,
    ) -> Result<Reconciled, E> {
        let mut report = Reconciled::default();

        // A key names one task: a repeated key would orphan the first one.
        let mut seen = std::collections::HashSet::new();
        let desired: Vec<DesiredCollector> = desired
            .into_iter()
            .filter(|want| seen.insert(want.key.clone()))
            .collect();

        // 1. Build every new, changed or dead collector before stopping
        // anything. A new interval alone keeps the instance; it is applied
        // only once every build succeeded (HU286 SAC3).
        let mut built = Vec::new();
        let mut retimes = Vec::new();
        // Kept by this pass, alive when it decided. The later steps go by
        // these decisions only: a task dying meanwhile is not stopped here
        // (it is still wanted) and is rebuilt by the next reconcile.
        let mut keep = std::collections::HashSet::new();
        for want in &desired {
            match self.running.get(&want.key) {
                Some(running)
                    if running.fingerprint == want.fingerprint && !running.handle.is_finished() =>
                {
                    keep.insert(want.key.clone());
                    let period = want
                        .interval
                        .unwrap_or_else(|| running.collector.interval());
                    if period == running.period {
                        report.kept.push(want.key.clone());
                    } else {
                        retimes.push((want.key.clone(), period, want.interval.is_some()));
                    }
                }
                _ => built.push((want.clone(), build(&want.key)?)),
            }
        }

        // 2. Stop the removed, the changed and the dead ones (all that step 1
        // did not keep).
        let stale: Vec<String> = self
            .running
            .keys()
            .filter(|key| !keep.contains(*key))
            .cloned()
            .collect();
        for key in stale {
            if let Some(running) = self.running.remove(&key) {
                stop(running, STOP_GRACE).await;
                report.stopped.push(key);
            }
        }

        // 3. Start what was built.
        for (want, collector) in built {
            if let Some(collector) = collector {
                report.started.push(want.key.clone());
                self.start(want, collector);
            }
        }

        // 4. Retime the kept collectors whose interval changed. A task that
        // died since step 1 has nothing to retime: the next reconcile
        // rebuilds it with the new interval.
        for (key, period, from_config) in retimes {
            if let Some(running) = self
                .running
                .get_mut(&key)
                .filter(|running| !running.handle.is_finished())
            {
                running.period = period;
                // Never fails: send_replace works without receivers too.
                running.period_tx.send_replace(period);
                log_interval(&key, period, from_config);
                report.retimed.push(key);
            }
        }

        report.started.sort();
        report.stopped.sort();
        report.kept.sort();
        report.retimed.sort();
        self.publish_active();
        Ok(report)
    }

    fn start(&mut self, want: DesiredCollector, collector: Box<dyn Collector>) {
        let token = self.cancel_token.child_token();
        let name = collector.name().to_owned();
        let collector: Arc<dyn Collector> = Arc::from(collector);
        let period = want.interval.unwrap_or_else(|| collector.interval());
        let (period_tx, period_rx) = watch::channel(period);
        log_interval(&want.key, period, want.interval.is_some());
        let handle = tokio::spawn(run_collector(
            collector.clone(),
            period_rx,
            self.envelope_tx.clone(),
            token.clone(),
            self.agent_state.clone(),
        ));
        self.running.insert(
            want.key,
            RunningCollector {
                fingerprint: want.fingerprint,
                name,
                collector,
                period,
                period_tx,
                token,
                handle,
            },
        );
    }

    fn publish_active(&self) {
        let names: Vec<String> = self.running.values().map(|r| r.name.clone()).collect();
        if let Ok(mut active) = self.agent_state.active_collectors.write() {
            *active = names;
        }
    }

    /// Keys of the running collectors.
    pub fn running(&self) -> Vec<String> {
        self.running.keys().cloned().collect()
    }

    /// Stop every collector.
    pub async fn shutdown(mut self) {
        for (_, running) in std::mem::take(&mut self.running) {
            stop(running, std::time::Duration::ZERO).await;
        }
        self.publish_active();
    }
}

/// How long a collector replaced or removed by a reload may take to finish
/// the pass it is in (for example, envelopes waiting on a full channel).
const STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// What a zero interval becomes: `tokio::time::interval` panics on zero, and
/// a zero must never reach it, whatever its source (HU286 D6). Intervals
/// from the config are whole seconds, so 1 s is their floor.
const ZERO_INTERVAL_FLOOR: Duration = Duration::from_secs(1);

fn floor(period: Duration) -> Duration {
    if period.is_zero() {
        ZERO_INTERVAL_FLOOR
    } else {
        period
    }
}

/// About 30 years: where a deadline goes when `at + period` overflows.
const FAR_FUTURE: Duration = Duration::from_secs(86_400 * 365 * 30);

/// `at + period`, or a far-future instant when the sum overflows: no
/// interval, however large, turns into a panic (HU286 review M4).
fn after(at: Instant, period: Duration) -> Instant {
    at.checked_add(period)
        .or_else(|| at.checked_add(FAR_FUTURE))
        .unwrap_or(at)
}

/// The first `scheduled + n × period` (n ≥ 1) not before `now`: where the
/// next pass goes after a pass longer than the interval (HU286 D3, review
/// round 2). An overflow goes to the far future, never to a panic.
fn next_multiple(scheduled: Instant, period: Duration, now: Instant) -> Instant {
    let late = now.saturating_duration_since(scheduled).as_nanos();
    let step = floor(period).as_nanos();
    let offset = late
        .div_ceil(step)
        .max(1)
        .checked_mul(step)
        .and_then(|nanos| u64::try_from(nanos).ok())
        .map_or(FAR_FUTURE, Duration::from_nanos);
    after(scheduled, offset)
}

/// A ticker whose first tick is at `start`, skipping missed ticks.
fn ticker(start: Instant, period: Duration) -> Interval {
    let mut ticker = tokio::time::interval_at(start, floor(period));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    ticker
}

/// The cadence each collector task runs at (HU286 D7). The key is built from
/// a known collector name, and the interval is a validated number: neither
/// is a secret.
fn log_interval(key: &str, period: Duration, from_config: bool) {
    tracing::info!(
        collector = %key,
        interval_s = floor(period).as_secs(),
        source = if from_config { "config" } else { "default" },
        "collector interval set"
    );
}

/// Cancel a collector task, give it `grace` to finish its current pass, then
/// abort it: a pass can take up to twice the interval (hours for inventory)
/// before it would see the cancellation. Shutdown uses no grace.
async fn stop(running: RunningCollector, grace: std::time::Duration) {
    let RunningCollector {
        token, mut handle, ..
    } = running;
    token.cancel();
    if tokio::time::timeout(grace, &mut handle).await.is_err() {
        handle.abort();
        let _ = handle.await;
    }
}

/// Run a single collector in a loop until the cancellation token fires.
/// `period_rx` carries the interval; a new value retimes the loop without a
/// pass at the change: the next pass is one new interval away, but never
/// later than the pass already due (HU286 D3, review I1). After a pass longer
/// than the interval, the pass due is the next multiple still ahead.
async fn run_collector(
    collector: Arc<dyn Collector>,
    mut period_rx: watch::Receiver<Duration>,
    envelope_tx: mpsc::Sender<Envelope>,
    cancel_token: CancellationToken,
    agent_state: AgentState,
) {
    let name = collector.name().to_owned();
    let mut period = floor(*period_rx.borrow_and_update());
    // When the next pass is due. The first one runs at once.
    let mut next_due = Instant::now();
    let mut interval = ticker(next_due, period);
    let mut listening = true;

    tracing::debug!(
        collector = %name,
        interval_ms = period.as_millis() as u64,
        "collector task started"
    );

    loop {
        tokio::select! {
            biased;

            () = cancel_token.cancelled() => {
                tracing::debug!(collector = %name, "collector task shutting down");
                return;
            }

            changed = period_rx.changed(), if listening => {
                if changed.is_err() {
                    // The sender is gone: nothing retimes this task any more.
                    listening = false;
                    continue;
                }
                let next = floor(*period_rx.borrow_and_update());
                if next != period {
                    period = next;
                    // A shorter interval brings the next pass closer; a
                    // longer one never pushes back the pass already due, so
                    // changes in a row cannot starve the collector.
                    let now = Instant::now();
                    next_due = next_due.min(after(now, period)).max(now);
                    interval = ticker(next_due, period);
                }
            }

            scheduled = interval.tick() => {
                next_due = after(scheduled, period);
                // Timeout per collection is 2x the interval.
                let timeout_dur = period.saturating_mul(2);
                let result = tokio::time::timeout(timeout_dur, collector.collect()).await;

                match result {
                    Ok(Ok(envelopes)) => {
                        let count = envelopes.len();
                        for envelope in envelopes {
                            if envelope_tx.send(envelope).await.is_err() {
                                // Channel closed — scheduler is shutting down.
                                tracing::debug!(
                                    collector = %name,
                                    "envelope channel closed, stopping collector"
                                );
                                return;
                            }
                        }
                        if count > 0 {
                            tracing::trace!(
                                collector = %name,
                                envelope_count = count,
                                "collection pass complete"
                            );
                        }
                    }
                    Ok(Err(e)) => {
                        agent_state.collector_errors.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            collector = %name,
                            error = %e,
                            "collection error, will retry next interval"
                        );
                    }
                    Err(_elapsed) => {
                        agent_state.collector_errors.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            collector = %name,
                            timeout_ms = timeout_dur.as_millis() as u64,
                            "collection timed out, will retry next interval"
                        );
                    }
                }

                // A pass longer than the interval leaves the due time behind:
                // it moves to the first multiple still ahead, so a retime now
                // does not fire a pass at once (HU286 D3, review round 2).
                let now = Instant::now();
                if next_due < now {
                    next_due = next_multiple(scheduled, period, now);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CollectorError, SignalType};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;

    struct TickCounter {
        count: Arc<AtomicU64>,
    }

    impl Collector for TickCounter {
        fn name(&self) -> &str {
            "tick_counter"
        }

        fn signal_type(&self) -> SignalType {
            SignalType::Metric
        }

        fn interval(&self) -> Duration {
            Duration::from_millis(50)
        }

        fn collect(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>>
        {
            let count = self.count.clone();
            Box::pin(async move {
                count.fetch_add(1, Ordering::Relaxed);
                let env = Envelope {
                    signal_type: SignalType::Metric,
                    payload: vec![1, 2, 3],
                    timestamp_unix_ns: 12345,
                    buffered: false,
                    retry_count: 0,
                };
                Ok(vec![env])
            })
        }
    }

    fn test_state() -> AgentState {
        AgentState::new(
            "test".into(),
            "0.1.0".into(),
            "linux".into(),
            "host".into(),
            "hid".into(),
            "linux".into(),
        )
    }

    /// A collector that counts its passes, named after its key.
    struct Ticker {
        name: String,
        passes: Arc<AtomicU64>,
    }

    impl Collector for Ticker {
        fn name(&self) -> &str {
            &self.name
        }
        fn signal_type(&self) -> SignalType {
            SignalType::Metric
        }
        fn interval(&self) -> Duration {
            Duration::from_millis(10)
        }
        fn collect(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>>
        {
            let passes = self.passes.clone();
            Box::pin(async move {
                passes.fetch_add(1, Ordering::Relaxed);
                Ok(Vec::new())
            })
        }
    }

    /// Builds Tickers and records how often each key was built and how many
    /// passes each instance made.
    #[derive(Default)]
    struct Factory {
        builds: std::collections::HashMap<String, u32>,
        passes: std::collections::HashMap<String, Arc<AtomicU64>>,
    }

    impl Factory {
        fn build(&mut self, key: &str) -> Result<Option<Box<dyn Collector>>, String> {
            if key.starts_with("broken") {
                return Err(format!("cannot build {key}"));
            }
            *self.builds.entry(key.to_string()).or_default() += 1;
            let passes = Arc::new(AtomicU64::new(0));
            self.passes.insert(key.to_string(), passes.clone());
            Ok(Some(Box::new(Ticker {
                name: key.split('#').next().unwrap_or(key).to_string(),
                passes,
            })))
        }
        fn passes(&self, key: &str) -> u64 {
            self.passes[key].load(Ordering::Relaxed)
        }
    }

    fn desired(entries: &[(&str, &str)]) -> Vec<DesiredCollector> {
        entries
            .iter()
            .map(|(key, fingerprint)| DesiredCollector {
                key: key.to_string(),
                fingerprint: fingerprint.to_string(),
                interval: None,
            })
            .collect()
    }

    /// One desired collector with an optional interval in seconds.
    fn want(key: &str, fingerprint: &str, seconds: Option<u64>) -> DesiredCollector {
        DesiredCollector {
            key: key.to_string(),
            fingerprint: fingerprint.to_string(),
            interval: seconds.map(Duration::from_secs),
        }
    }

    /// Counts its passes; `interval()` is its code default.
    struct Paced {
        every: Duration,
        passes: Arc<AtomicU64>,
    }
    impl Collector for Paced {
        fn name(&self) -> &str {
            "paced"
        }
        fn signal_type(&self) -> SignalType {
            SignalType::Metric
        }
        fn interval(&self) -> Duration {
            self.every
        }
        fn collect(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>>
        {
            let passes = self.passes.clone();
            Box::pin(async move {
                passes.fetch_add(1, Ordering::Relaxed);
                Ok(Vec::new())
            })
        }
    }

    /// Builds `Paced` collectors with a default of `every`, one pass counter
    /// and one build counter per key.
    #[derive(Default)]
    struct Pacer {
        every: Duration,
        builds: std::collections::HashMap<String, u32>,
        passes: std::collections::HashMap<String, Arc<AtomicU64>>,
    }
    impl Pacer {
        fn every(seconds: u64) -> Self {
            Self {
                every: Duration::from_secs(seconds),
                ..Default::default()
            }
        }
        fn build(&mut self, key: &str) -> Result<Option<Box<dyn Collector>>, String> {
            if key.starts_with("broken") {
                return Err(format!("cannot build {key}"));
            }
            *self.builds.entry(key.to_string()).or_default() += 1;
            let passes = Arc::new(AtomicU64::new(0));
            self.passes.insert(key.to_string(), passes.clone());
            Ok(Some(Box::new(Paced {
                every: self.every,
                passes,
            })))
        }
        fn passes(&self, key: &str) -> u64 {
            self.passes[key].load(Ordering::Relaxed)
        }
    }

    // The cadence tests run on a paused clock: a sleep jumps straight to the
    // next timer, so pass counts are exact. Sleeps end between ticks.

    #[tokio::test(start_paused = true)]
    async fn the_config_interval_sets_the_cadence_and_absent_uses_the_default() {
        // HU286 AC1, AC2.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let mut pacer = Pacer::every(5);
        supervisor
            .reconcile(
                vec![want("cpu#0", "a", Some(15)), want("memory#0", "a", None)],
                |k| pacer.build(k),
            )
            .await
            .expect("start");
        tokio::time::sleep(Duration::from_secs(59)).await;
        assert_eq!(pacer.passes("cpu#0"), 4, "0, 15, 30 and 45 s");
        assert_eq!(pacer.passes("memory#0"), 12, "every 5 s, the default");
        supervisor.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn changing_only_the_interval_retimes_the_same_instance() {
        // HU286 AC4, D3: no rebuild (the logs collector would re-read its
        // files), the other collectors are kept, and removing the interval
        // goes back to the default.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let mut pacer = Pacer::every(5);
        supervisor
            .reconcile(
                vec![want("cpu#0", "a", Some(5)), want("logs#0", "a", None)],
                |k| pacer.build(k),
            )
            .await
            .expect("start");
        tokio::time::sleep(Duration::from_secs(17)).await; // passes at 0, 5, 10, 15
        assert_eq!(pacer.passes("cpu#0"), 4);

        let report = supervisor
            .reconcile(
                vec![want("cpu#0", "a", Some(15)), want("logs#0", "a", None)],
                |k| pacer.build(k),
            )
            .await
            .expect("retime");
        assert_eq!(report.retimed, keys(&["cpu#0"]), "{report:?}");
        assert_eq!(report.kept, keys(&["logs#0"]), "{report:?}");
        assert!(
            report.started.is_empty() && report.stopped.is_empty(),
            "{report:?}"
        );
        assert_eq!(pacer.builds["cpu#0"], 1, "the instance is kept");
        // No extra pass at the change, and the one already due at 20 s is
        // not pushed back (review I1): passes at 20, 35 and 50 s.
        tokio::time::sleep(Duration::from_secs(44)).await; // now 61 s
        assert_eq!(pacer.passes("cpu#0"), 7);
        assert_eq!(
            pacer.passes("logs#0"),
            13,
            "logs untouched: 0..=60 every 5 s"
        );

        let report = supervisor
            .reconcile(
                vec![want("cpu#0", "a", None), want("logs#0", "a", None)],
                |k| pacer.build(k),
            )
            .await
            .expect("back to the default");
        assert_eq!(report.retimed, keys(&["cpu#0"]), "{report:?}");
        // Due at 65 s on the 15 s cadence, sooner than 61 + 5: 65 and 70 s.
        tokio::time::sleep(Duration::from_secs(11)).await; // now 72 s
        assert_eq!(pacer.passes("cpu#0"), 9);

        let report = supervisor
            .reconcile(
                vec![want("cpu#0", "a", None), want("logs#0", "a", None)],
                |k| pacer.build(k),
            )
            .await
            .expect("unchanged");
        assert!(report.retimed.is_empty(), "{report:?}");
        assert_eq!(report.kept, keys(&["cpu#0", "logs#0"]));
        supervisor.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_zero_interval_runs_every_second_without_panicking() {
        // HU286 SAC1, D6: tokio::time::interval panics on zero; whatever
        // reaches the scheduler, the task runs at the 1 s floor.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let mut pacer = Pacer::every(5);
        supervisor
            .reconcile(
                vec![DesiredCollector {
                    key: "cpu#0".into(),
                    fingerprint: "a".into(),
                    interval: Some(Duration::ZERO),
                }],
                |k| pacer.build(k),
            )
            .await
            .expect("start");
        tokio::time::sleep(Duration::from_millis(10_500)).await;
        assert_eq!(pacer.passes("cpu#0"), 11, "0..=10 s");
        let report = supervisor
            .reconcile(vec![want("cpu#0", "a", Some(5))], |k| pacer.build(k))
            .await
            .expect("alive");
        assert_eq!(
            report.retimed,
            keys(&["cpu#0"]),
            "the task is alive: {report:?}"
        );
        supervisor.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_reconcile_does_not_retime() {
        // HU286 SAC3: nothing changes unless every new collector was built.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let mut pacer = Pacer::every(3);
        supervisor
            .reconcile(vec![want("cpu#0", "a", Some(5))], |k| pacer.build(k))
            .await
            .expect("start");
        let result = supervisor
            .reconcile(
                vec![want("cpu#0", "a", Some(15)), want("broken#0", "a", None)],
                |k| pacer.build(k),
            )
            .await;
        assert!(result.is_err());
        tokio::time::sleep(Duration::from_secs(17)).await;
        assert_eq!(pacer.passes("cpu#0"), 4, "still every 5 s: 0, 5, 10, 15");
        supervisor.shutdown().await;
    }

    fn keys(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    #[tokio::test]
    async fn reconcile_keeps_unchanged_collectors_and_restarts_changed_ones() {
        let (tx, _rx) = mpsc::channel(1000);
        let state = test_state();
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), state.clone());
        let mut factory = Factory::default();

        let first = supervisor
            .reconcile(desired(&[("cpu#0", "a"), ("logs#0", "a")]), |k| {
                factory.build(k)
            })
            .await
            .expect("first");
        assert_eq!(first.started, keys(&["cpu#0", "logs#0"]));
        settle().await;
        let logs_before = factory.passes("logs#0");
        assert!(logs_before > 0);

        // Only the cpu settings change: logs keeps its task and its state.
        let second = supervisor
            .reconcile(desired(&[("cpu#0", "b"), ("logs#0", "a")]), |k| {
                factory.build(k)
            })
            .await
            .expect("second");
        assert_eq!(second.started, keys(&["cpu#0"]));
        assert_eq!(second.stopped, keys(&["cpu#0"]));
        assert_eq!(second.kept, keys(&["logs#0"]));
        assert_eq!(factory.builds["logs#0"], 1, "logs must not be rebuilt");
        assert_eq!(factory.builds["cpu#0"], 2);
        settle().await;
        assert!(factory.passes("logs#0") > logs_before, "logs keeps running");
        assert!(factory.passes("cpu#0") > 0, "the new cpu runs");

        let active = state.active_collectors.read().expect("active").clone();
        assert_eq!(active, keys(&["cpu", "logs"]));
        supervisor.shutdown().await;
    }

    #[tokio::test]
    async fn removed_collectors_stop_and_new_ones_start() {
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let mut factory = Factory::default();
        supervisor
            .reconcile(desired(&[("cpu#0", "a"), ("memory#0", "a")]), |k| {
                factory.build(k)
            })
            .await
            .expect("first");
        settle().await;
        let report = supervisor
            .reconcile(desired(&[("cpu#0", "a"), ("disk#0", "a")]), |k| {
                factory.build(k)
            })
            .await
            .expect("second");
        assert_eq!(report.stopped, keys(&["memory#0"]));
        assert_eq!(report.started, keys(&["disk#0"]));
        assert_eq!(supervisor.running(), keys(&["cpu#0", "disk#0"]));
        let memory_after_stop = factory.passes("memory#0");
        settle().await;
        assert_eq!(
            factory.passes("memory#0"),
            memory_after_stop,
            "memory stopped"
        );
        assert!(factory.passes("disk#0") > 0, "disk started");
        supervisor.shutdown().await;
    }

    #[tokio::test]
    async fn a_failed_build_leaves_every_collector_running() {
        // HU280 SAC3: nothing stops unless everything new was built.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let mut factory = Factory::default();
        supervisor
            .reconcile(desired(&[("cpu#0", "a"), ("logs#0", "a")]), |k| {
                factory.build(k)
            })
            .await
            .expect("first");
        // The running instances' counters: a failed pass may build (and drop)
        // a new cpu instance, which replaces the factory's entry.
        let running_cpu = factory.passes["cpu#0"].clone();
        let running_logs = factory.passes["logs#0"].clone();
        let result = supervisor
            .reconcile(desired(&[("cpu#0", "b"), ("broken#0", "a")]), |k| {
                factory.build(k)
            })
            .await;
        assert!(result.is_err());
        assert_eq!(supervisor.running(), keys(&["cpu#0", "logs#0"]));
        settle().await;
        let (cpu, logs) = (
            running_cpu.load(Ordering::Relaxed),
            running_logs.load(Ordering::Relaxed),
        );
        settle().await;
        assert!(
            running_cpu.load(Ordering::Relaxed) > cpu,
            "cpu keeps running"
        );
        assert!(
            running_logs.load(Ordering::Relaxed) > logs,
            "logs keeps running"
        );
        supervisor.shutdown().await;
    }

    /// Panics on its first pass.
    struct Panicker;
    impl Collector for Panicker {
        fn name(&self) -> &str {
            "boom"
        }
        fn signal_type(&self) -> SignalType {
            SignalType::Metric
        }
        fn interval(&self) -> Duration {
            Duration::from_millis(10)
        }
        fn collect(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>>
        {
            Box::pin(async { panic!("collector bug") })
        }
    }

    /// Produces `count` envelopes on its first pass and nothing after.
    struct Burst {
        count: usize,
        done: Arc<AtomicU64>,
    }
    impl Collector for Burst {
        fn name(&self) -> &str {
            "burst"
        }
        fn signal_type(&self) -> SignalType {
            SignalType::Metric
        }
        fn interval(&self) -> Duration {
            Duration::from_secs(60)
        }
        fn collect(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>>
        {
            let first = self.done.fetch_add(1, Ordering::Relaxed) == 0;
            let count = if first { self.count } else { 0 };
            Box::pin(async move {
                Ok((0..count)
                    .map(|_| Envelope {
                        signal_type: SignalType::Metric,
                        payload: vec![1],
                        timestamp_unix_ns: 1,
                        buffered: false,
                        retry_count: 0,
                    })
                    .collect())
            })
        }
    }

    #[tokio::test]
    async fn a_dead_collector_task_is_rebuilt_on_the_next_reconcile() {
        // HU280 review: a task that died (panic) stayed "active" forever.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let builds = Arc::new(AtomicU64::new(0));
        let counter = builds.clone();
        let mut build = move |_: &str| -> Result<Option<Box<dyn Collector>>, String> {
            let n = counter.fetch_add(1, Ordering::Relaxed);
            Ok(Some(if n == 0 {
                Box::new(Panicker) as Box<dyn Collector>
            } else {
                Box::new(Ticker {
                    name: "boom".into(),
                    passes: Arc::new(AtomicU64::new(0)),
                })
            }))
        };
        supervisor
            .reconcile(desired(&[("boom#0", "a")]), &mut build)
            .await
            .expect("first");
        settle().await;
        let report = supervisor
            .reconcile(desired(&[("boom#0", "a")]), &mut build)
            .await
            .expect("second");
        assert_eq!(report.started, keys(&["boom#0"]), "{report:?}");
        assert_eq!(builds.load(Ordering::Relaxed), 2);
        supervisor.shutdown().await;
    }

    #[tokio::test]
    async fn a_repeated_key_never_leaves_an_orphan_task() {
        // HU280 review: inserting the same key twice dropped the first task's
        // handle, and it kept collecting after shutdown.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let instances: Arc<std::sync::Mutex<Vec<Arc<AtomicU64>>>> = Default::default();
        let all = instances.clone();
        let build = move |_: &str| -> Result<Option<Box<dyn Collector>>, String> {
            let passes = Arc::new(AtomicU64::new(0));
            all.lock().expect("instances").push(passes.clone());
            Ok(Some(Box::new(Ticker {
                name: "cpu".into(),
                passes,
            })))
        };
        supervisor
            .reconcile(desired(&[("cpu#0", "a"), ("cpu#0", "b")]), build)
            .await
            .expect("reconcile");
        assert_eq!(supervisor.running(), keys(&["cpu#0"]));
        settle().await;
        supervisor.shutdown().await;
        let total = || -> u64 {
            instances
                .lock()
                .expect("instances")
                .iter()
                .map(|p| p.load(Ordering::Relaxed))
                .sum()
        };
        let after = total();
        settle().await;
        assert_eq!(total(), after, "a task kept running after shutdown");
    }

    #[tokio::test]
    async fn stopping_a_collector_lets_its_last_pass_reach_the_channel() {
        // HU280 review: stop() aborted at once, dropping envelopes of a pass
        // that was blocked on a full channel.
        let (tx, mut rx) = mpsc::channel(2);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let done = Arc::new(AtomicU64::new(0));
        let counter = done.clone();
        supervisor
            .reconcile(desired(&[("burst#0", "a")]), move |_| {
                Ok::<_, String>(Some(Box::new(Burst {
                    count: 5,
                    done: counter.clone(),
                }) as Box<dyn Collector>))
            })
            .await
            .expect("start");
        // The pass has run and is blocked on the full channel.
        settle().await;
        let consumer = tokio::spawn(async move {
            let mut received = 0;
            while tokio::time::timeout(Duration::from_secs(2), rx.recv())
                .await
                .ok()
                .flatten()
                .is_some()
            {
                received += 1;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            received
        });
        supervisor
            .reconcile(desired(&[]), |_| Ok::<_, String>(None))
            .await
            .expect("stop");
        supervisor.shutdown().await;
        assert_eq!(consumer.await.expect("consumer"), 5);
    }

    #[tokio::test]
    async fn shutdown_stops_every_collector() {
        let (tx, _rx) = mpsc::channel(1000);
        let cancel = CancellationToken::new();
        let mut supervisor = Supervisor::new(tx, cancel.clone(), test_state());
        let mut factory = Factory::default();
        supervisor
            .reconcile(desired(&[("cpu#0", "a")]), |k| factory.build(k))
            .await
            .expect("first");
        settle().await;
        supervisor.shutdown().await;
        let after = factory.passes("cpu#0");
        settle().await;
        assert_eq!(factory.passes("cpu#0"), after);
        assert!(
            !cancel.is_cancelled(),
            "only the collectors stop, not the agent"
        );
    }

    #[tokio::test]
    async fn scheduler_runs_collector_and_shuts_down() {
        let counter = Arc::new(AtomicU64::new(0));
        let mut reg = CollectorRegistry::new();
        reg.register(Box::new(TickCounter {
            count: counter.clone(),
        }));

        let (tx, mut rx) = mpsc::channel(1000);
        let token = CancellationToken::new();
        let token2 = token.clone();

        let handle = tokio::spawn(run(reg, tx, token.clone(), test_state()));

        // Let the collector tick a few times.
        tokio::time::sleep(Duration::from_millis(180)).await;
        token2.cancel();

        handle
            .await
            .expect("scheduler panicked")
            .expect("scheduler error");

        // Should have received some envelopes.
        let mut received = 0;
        while rx.try_recv().is_ok() {
            received += 1;
        }
        assert!(received >= 2, "expected >=2 envelopes, got {received}");
        assert!(counter.load(Ordering::Relaxed) >= 2);
    }

    /// Panics on every pass once `armed` is set (HU286 review I4).
    struct Fragile {
        armed: Arc<std::sync::atomic::AtomicBool>,
    }
    impl Collector for Fragile {
        fn name(&self) -> &str {
            "fragile"
        }
        fn signal_type(&self) -> SignalType {
            SignalType::Metric
        }
        fn interval(&self) -> Duration {
            Duration::from_millis(10)
        }
        fn collect(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>>
        {
            let armed = self.armed.load(Ordering::SeqCst);
            Box::pin(async move {
                assert!(!armed, "collector bug");
                Ok(Vec::new())
            })
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_task_dying_mid_reconcile_is_neither_stopped_nor_retimed() {
        // HU286 review I4: fragile#0 is alive when the reconcile decides to
        // retime it, and dies while another key builds. It is still wanted:
        // not reported stopped, not reported retimed (its task is gone), and
        // the next reconcile rebuilds it.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let arm = armed.clone();
        let mut build = move |key: &str| -> Result<Option<Box<dyn Collector>>, String> {
            if key == "slow#0" {
                // A slow build of another key; the fragile task dies meanwhile.
                arm.store(true, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(300));
                return Ok(Some(Box::new(Ticker {
                    name: "slow".into(),
                    passes: Arc::new(AtomicU64::new(0)),
                })));
            }
            Ok(Some(Box::new(Fragile { armed: arm.clone() })))
        };
        let fragile = |ms: Option<u64>| DesiredCollector {
            key: "fragile#0".into(),
            fingerprint: "a".into(),
            interval: ms.map(Duration::from_millis),
        };
        let slow = || DesiredCollector {
            key: "slow#0".into(),
            fingerprint: "a".into(),
            interval: None,
        };
        supervisor
            .reconcile(vec![fragile(None)], &mut build)
            .await
            .expect("start");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let report = supervisor
            .reconcile(vec![fragile(Some(20)), slow()], &mut build)
            .await
            .expect("reconcile");
        assert!(report.stopped.is_empty(), "{report:?}");
        assert!(report.retimed.is_empty(), "{report:?}");
        assert_eq!(report.started, keys(&["slow#0"]), "{report:?}");
        let next = supervisor
            .reconcile(vec![fragile(Some(20)), slow()], &mut build)
            .await
            .expect("next reconcile");
        assert_eq!(next.started, keys(&["fragile#0"]), "{next:?}");
        supervisor.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_huge_interval_retimes_without_a_panic() {
        // HU286 review M4: "now + interval" must not overflow into a panic
        // that kills the task, whatever interval reaches the scheduler.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let mut pacer = Pacer::every(5);
        supervisor
            .reconcile(vec![want("cpu#0", "a", Some(5))], |k| pacer.build(k))
            .await
            .expect("start");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let huge = supervisor
            .reconcile(vec![want("cpu#0", "a", Some(u64::MAX))], |k| pacer.build(k))
            .await
            .expect("huge");
        assert_eq!(huge.retimed, keys(&["cpu#0"]), "{huge:?}");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let back = supervisor
            .reconcile(vec![want("cpu#0", "a", Some(5))], |k| pacer.build(k))
            .await
            .expect("back");
        assert_eq!(
            back.retimed,
            keys(&["cpu#0"]),
            "the task is alive: {back:?}"
        );
        assert!(back.started.is_empty(), "{back:?}");
        assert_eq!(pacer.builds["cpu#0"], 1);
        supervisor.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_flapping_interval_never_postpones_the_pass_already_due() {
        // HU286 review I1: two writers alternate the heartbeat between 29 and
        // 30 s every 20 s. Each retime used to move the next pass to "now +
        // new interval", so after the boot pass none ever ran, well past the
        // health monitor's 90 s TTL. The next pass is now never later than
        // the one already due: one at most every 30 s.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let mut pacer = Pacer::every(30);
        supervisor
            .reconcile(vec![want("heartbeat#0", "a", Some(30))], |k| pacer.build(k))
            .await
            .expect("start");
        for i in 0..15 {
            tokio::time::sleep(Duration::from_secs(20)).await;
            let seconds = if i % 2 == 0 { 29 } else { 30 };
            supervisor
                .reconcile(vec![want("heartbeat#0", "a", Some(seconds))], |k| {
                    pacer.build(k)
                })
                .await
                .expect("retime");
        }
        tokio::time::sleep(Duration::from_secs(1)).await; // t = 301 s
        assert!(
            pacer.passes("heartbeat#0") >= 10,
            "{} passes in 301 s",
            pacer.passes("heartbeat#0")
        );
        supervisor.shutdown().await;
    }

    /// Each pass takes `takes`; its default interval is 1 s.
    struct Slow {
        takes: Duration,
        passes: Arc<AtomicU64>,
    }
    impl Collector for Slow {
        fn name(&self) -> &str {
            "slow"
        }
        fn signal_type(&self) -> SignalType {
            SignalType::Metric
        }
        fn interval(&self) -> Duration {
            Duration::from_secs(1)
        }
        fn collect(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>>
        {
            let (takes, passes) = (self.takes, self.passes.clone());
            Box::pin(async move {
                tokio::time::sleep(takes).await;
                passes.fetch_add(1, Ordering::Relaxed);
                Ok(Vec::new())
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_timeout_follows_the_retime() {
        // HU286 review M1: the pass timeout is twice the current interval. A
        // 3 s pass times out at 1 s (2 s timeout) and completes at 10 s (20 s).
        let (tx, _rx) = mpsc::channel(1000);
        let state = test_state();
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), state.clone());
        let passes = Arc::new(AtomicU64::new(0));
        let counted = passes.clone();
        let mut build = move |_: &str| -> Result<Option<Box<dyn Collector>>, String> {
            Ok(Some(Box::new(Slow {
                takes: Duration::from_secs(3),
                passes: counted.clone(),
            })))
        };
        supervisor
            .reconcile(vec![want("slow#0", "a", None)], &mut build)
            .await
            .expect("start");
        tokio::time::sleep(Duration::from_millis(5_500)).await;
        assert!(
            state.collector_errors.load(Ordering::Relaxed) > 0,
            "times out at 1 s"
        );
        assert_eq!(passes.load(Ordering::Relaxed), 0);
        supervisor
            .reconcile(vec![want("slow#0", "a", Some(10))], &mut build)
            .await
            .expect("retime");
        // Let the pass in flight at the retime end, then count.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let errors = state.collector_errors.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(
            state.collector_errors.load(Ordering::Relaxed),
            errors,
            "no timeout at 10 s"
        );
        assert!(
            passes.load(Ordering::Relaxed) >= 2,
            "passes complete at 10 s"
        );
        supervisor.shutdown().await;
    }

    #[test]
    fn the_next_multiple_is_the_first_one_still_ahead() {
        let t = Instant::now();
        let p = Duration::from_secs(15);
        let at = |ms: u64| t + Duration::from_millis(ms);
        assert_eq!(next_multiple(t, p, at(20_000)), at(30_000));
        assert_eq!(next_multiple(t, p, at(30_000)), at(30_000));
        assert_eq!(next_multiple(t, p, at(30_001)), at(45_000));
        assert_eq!(next_multiple(t, p, t), at(15_000), "at least one period");
        assert!(next_multiple(t, Duration::MAX, at(1)) > t, "no panic");
    }

    /// Each pass takes `takes` and records when it started, in ms from `t0`.
    struct Stalling {
        takes: Duration,
        t0: Instant,
        starts: Arc<std::sync::Mutex<Vec<u128>>>,
    }
    impl Collector for Stalling {
        fn name(&self) -> &str {
            "stalling"
        }
        fn signal_type(&self) -> SignalType {
            SignalType::Metric
        }
        fn interval(&self) -> Duration {
            Duration::from_secs(1)
        }
        fn collect(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<Envelope>, CollectorError>> + Send + '_>>
        {
            let (takes, t0, starts) = (self.takes, self.t0, self.starts.clone());
            Box::pin(async move {
                starts
                    .lock()
                    .expect("starts")
                    .push(t0.elapsed().as_millis());
                tokio::time::sleep(takes).await;
                Ok(Vec::new())
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_retime_after_a_late_pass_waits_for_the_next_multiple() {
        // HU286 review round 2: a 20 s pass at a 15 s interval leaves the
        // pass due at 15 s behind. Raising the interval to 300 s during that
        // pass used to fire a pass the moment it ended (20 s). The next pass
        // is now the first multiple still ahead (30 s), then every 300 s.
        let (tx, _rx) = mpsc::channel(1000);
        let mut supervisor = Supervisor::new(tx, CancellationToken::new(), test_state());
        let t0 = Instant::now();
        let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = starts.clone();
        let mut build = move |_: &str| -> Result<Option<Box<dyn Collector>>, String> {
            Ok(Some(Box::new(Stalling {
                takes: Duration::from_secs(20),
                t0,
                starts: recorded.clone(),
            })))
        };
        supervisor
            .reconcile(vec![want("kubernetes#0", "a", Some(15))], &mut build)
            .await
            .expect("start");
        tokio::time::sleep_until(t0 + Duration::from_secs(10)).await;
        let retime = supervisor
            .reconcile(vec![want("kubernetes#0", "a", Some(300))], &mut build)
            .await
            .expect("retime");
        assert_eq!(retime.retimed, keys(&["kubernetes#0"]), "{retime:?}");
        let seen = |at_ms: u64| {
            let starts = starts.clone();
            async move {
                tokio::time::sleep_until(t0 + Duration::from_millis(at_ms)).await;
                starts.lock().expect("starts").clone()
            }
        };
        assert_eq!(seen(29_500).await, vec![0], "no pass before 30 s");
        assert_eq!(seen(30_500).await, vec![0, 30_000]);
        assert_eq!(seen(329_500).await, vec![0, 30_000], "then every 300 s");
        assert_eq!(seen(330_500).await, vec![0, 30_000, 330_000]);
        supervisor.shutdown().await;
    }
}
