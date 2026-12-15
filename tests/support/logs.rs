//! Log capture for unit tests (HU300). Each test binary that includes this
//! file installs one subscriber, its global default, and every capture reads
//! from it.
//!
//! Why one global subscriber: tracing-core caches, for the whole process,
//! whether each callsite is enabled. It computes that when the callsite
//! first logs, and again for every callsite whenever a `Dispatch` is created
//! or a level is reloaded (every `reload` rebuilds the cache). While at most
//! one `Dispatch` is registered, it asks only the default subscriber of the
//! thread doing the computing, and a thread without one answers "never" for
//! every thread. So a capture per thread (`set_default`, `with_default`)
//! loses the events of a callsite that another thread reached first, or that
//! a reload on another thread recomputed.
//!
//! The subscriber is installed with the level OFF, so the macros register no
//! callsite while it is being installed, and a reload then raises it to
//! TRACE with the global default in place. Its filter answers "sometimes"
//! for every callsite and decides at each event: only a thread with a
//! capture, or any thread while a capture of all threads is armed, gets the
//! event formatted.
use std::cell::RefCell;
use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// What was logged while a capture was on: one line per event, without
/// colors or time, so each line starts with the level.
#[allow(dead_code)]
#[derive(Clone, Default)]
pub struct Logs(Arc<Mutex<Vec<u8>>>);

#[allow(dead_code)]
impl Logs {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&lock(&self.0)).into_owned()
    }

    /// The lines at `level` ("ERROR", "WARN", "INFO", "DEBUG", "TRACE"): the
    /// level and the space after it start the line, so a continuation line
    /// that starts with "ERRORS" is not an event.
    pub fn at(&self, level: &str) -> Vec<String> {
        let start = format!("{level} ");
        self.text()
            .lines()
            .filter(|line| line.trim_start().starts_with(&start))
            .map(String::from)
            .collect()
    }

    /// The lines at `level` that the agent logged itself, from a target of
    /// one of its crates (`agent_*`, `aegis_agent`): a dependency (hyper, h2,
    /// tonic) that logs at the same level never changes a count.
    pub fn agent_at(&self, level: &str) -> Vec<String> {
        self.at(level)
            .into_iter()
            .filter(|line| line.split_whitespace().any(is_agent_target))
            .collect()
    }

    /// The lines that contain `marker`: a short failure message, never the
    /// whole capture of every thread (HU300 SAC5).
    pub fn lines_with(&self, marker: &str) -> Vec<String> {
        self.text()
            .lines()
            .filter(|line| line.contains(marker))
            .map(String::from)
            .collect()
    }

    fn append(&self, bytes: &[u8]) {
        lock(&self.0).extend_from_slice(bytes);
    }
}

/// Whether a word of a line is the target of an event of the agent: one of
/// its crates or modules, followed by a colon. A field (`agent_id=...`) has
/// an equals sign and never is one.
fn is_agent_target(word: &str) -> bool {
    let Some(target) = word.strip_suffix(':') else {
        return false;
    };
    let named = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == ':';
    (target.starts_with("agent_") || target.starts_with("aegis_agent")) && target.chars().all(named)
}

/// A lock that a test which panicked while holding it does not poison.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

thread_local! {
    /// The captures of this thread, the last one on: each guard takes out
    /// its own, in whatever order they are dropped.
    static THREAD: RefCell<Vec<(u64, Logs)>> = const { RefCell::new(Vec::new()) };
}

/// Captures of all threads, armed by [`capture_all_threads`]. `ARMED` counts
/// them, so a thread without a capture checks an atomic, not the lock.
static ALL: Mutex<Vec<(u64, Logs)>> = Mutex::new(Vec::new());
static ARMED: AtomicUsize = AtomicUsize::new(0);
static NEXT: AtomicU64 = AtomicU64::new(0);

/// Whether the event being logged now goes to some capture.
fn wanted() -> bool {
    ARMED.load(Ordering::Acquire) > 0
        || THREAD
            .try_with(|captures| !captures.borrow().is_empty())
            .unwrap_or(false)
}

/// The capture of this thread that is on, if any.
fn on(captures: &[(u64, Logs)]) -> Option<Logs> {
    captures.last().map(|(_, logs)| logs.clone())
}

/// Writes each formatted event to the capture of its thread and to the
/// armed captures of all threads.
struct Captures;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captures {
    type Writer = Captures;
    fn make_writer(&'a self) -> Self::Writer {
        Captures
    }
}

impl Write for Captures {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Ok(Some(logs)) = THREAD.try_with(|captures| on(&captures.borrow())) {
            logs.append(bytes);
        }
        if ARMED.load(Ordering::Acquire) > 0 {
            for (_, logs) in lock(&ALL).iter() {
                logs.append(bytes);
            }
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Installs the subscriber of this test binary, once. A test that builds a
/// subscriber of its own must call it first (HU300 D5): the OFF level only
/// keeps callsites from being computed without it if it is the first
/// `Dispatch` of the binary.
#[allow(dead_code)]
pub fn install() {
    static INSTALL: std::sync::Once = std::sync::Once::new();
    INSTALL.call_once(|| {
        use tracing_subscriber::filter::{dynamic_filter_fn, LevelFilter};
        use tracing_subscriber::prelude::*;
        let (level, handle) = tracing_subscriber::reload::Layer::new(LevelFilter::OFF);
        let subscriber = tracing_subscriber::registry().with(level).with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .without_time()
                .with_writer(Captures)
                .with_filter(dynamic_filter_fn(|_, _| wanted())),
        );
        tracing::subscriber::set_global_default(subscriber)
            .expect("the global subscriber of the test binary");
        handle
            .reload(LevelFilter::TRACE)
            .expect("the level of the global subscriber");
    });
}

/// Sets `subscriber` as the default of this thread, after the subscriber of
/// the test binary (HU300 D5): a test that builds and reloads a subscriber
/// of its own uses this, never `set_default`, so the OFF level of the
/// global one keeps doing its job.
#[allow(dead_code)]
pub fn with_default<S>(subscriber: S) -> tracing::subscriber::DefaultGuard
where
    S: tracing::Subscriber + Send + Sync + 'static,
{
    install();
    tracing::subscriber::set_default(subscriber)
}

/// Ends its capture when dropped. If it was the one on, the capture made
/// before it on this thread, still not dropped, gets the events again. It
/// stays on the thread that created it.
#[allow(dead_code)]
pub struct Capturing(u64, std::marker::PhantomData<*const ()>);

impl Drop for Capturing {
    fn drop(&mut self) {
        let _ = THREAD.try_with(|captures| {
            captures.borrow_mut().retain(|(id, _)| *id != self.0);
        });
    }
}

/// Captures what this thread logs, at every level, until the guard is
/// dropped. Only this thread: the body of a `block_on`, a `block_in_place`,
/// and a task spawned on a `current_thread` runtime run here and get in; a
/// task spawned on a `multi_thread` runtime, a `spawn_blocking` and a
/// `std::thread` run elsewhere and do not (use [`capture_all_threads`] to
/// check that a value appears nowhere).
#[allow(dead_code)]
pub fn capture() -> (Logs, Capturing) {
    install();
    let logs = Logs::default();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    THREAD.with(|captures| captures.borrow_mut().push((id, logs.clone())));
    (logs, Capturing(id, std::marker::PhantomData))
}

/// Ends a capture of all threads when dropped: nothing else gets into it.
#[allow(dead_code)]
pub struct AllThreads(u64);

impl Drop for AllThreads {
    fn drop(&mut self) {
        let mut all = lock(&ALL);
        all.retain(|(id, _)| *id != self.0);
        ARMED.store(all.len(), Ordering::Release);
    }
}

/// Captures what every thread logs, at every level, until the guard is
/// dropped. It also gets the events of the tests running in parallel, so
/// it only serves checks of absence (a value never appears anywhere).
#[allow(dead_code)]
pub fn capture_all_threads() -> (Logs, AllThreads) {
    install();
    let logs = Logs::default();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut all = lock(&ALL);
    all.push((id, logs.clone()));
    ARMED.store(all.len(), Ordering::Release);
    (logs, AllThreads(id))
}

/// HU300 D12: what the captures see, in every test binary that has them.
#[cfg(test)]
mod tests {
    use super::*;

    fn on_another_thread(f: impl FnOnce() + Send + 'static) {
        std::thread::spawn(f).join().expect("other thread");
    }

    #[test]
    fn a_callsite_another_thread_reached_first_still_reaches_the_capture() {
        // AC2: the other thread, without a capture, computes the interest of
        // the callsite; the capture of this thread still gets its event, and
        // only its own.
        fn log(who: &str) {
            tracing::warn!(who, "hu300 reached first elsewhere");
        }
        let (logs, _guard) = capture();
        on_another_thread(|| log("other"));
        log("this");
        let lines = logs.lines_with("hu300 reached first elsewhere");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("who=\"this\""), "{lines:?}");
    }

    #[test]
    fn a_reload_on_another_thread_keeps_the_capture() {
        // AC3: a reload rebuilds the interest of every callsite, from the
        // thread that reloads, here with a subscriber it never installed.
        fn log() {
            tracing::warn!("hu300 before and after a reload");
        }
        let (logs, _guard) = capture();
        log();
        on_another_thread(|| {
            use tracing_subscriber::filter::LevelFilter;
            use tracing_subscriber::prelude::*;
            let (level, handle) = tracing_subscriber::reload::Layer::new(LevelFilter::INFO);
            let _subscriber = tracing_subscriber::registry().with(level);
            handle.reload(LevelFilter::DEBUG).expect("reload");
        });
        log();
        let lines = logs.lines_with("hu300 before and after a reload");
        assert_eq!(lines.len(), 2, "{lines:?}");
    }

    #[test]
    fn every_level_reaches_the_capture() {
        // AC6, D6: a trace! leaks a value as much as a warn! does.
        let (logs, _guard) = capture();
        tracing::trace!("hu300 at trace");
        tracing::debug!("hu300 at debug");
        let traced = logs.at("TRACE");
        assert_eq!(traced.len(), 1, "{traced:?}");
        assert!(traced[0].contains("hu300 at trace"), "{traced:?}");
        assert_eq!(logs.at("DEBUG").len(), 1, "{:?}", logs.at("DEBUG"));
    }

    #[test]
    fn captures_of_two_threads_see_only_their_own_events() {
        // AC6.
        fn log(who: &str) {
            tracing::info!(who, "hu300 two captures");
        }
        let (logs, _guard) = capture();
        let other = std::thread::spawn(|| {
            let (logs, _guard) = capture();
            log("other");
            logs.lines_with("hu300 two captures")
        });
        log("this");
        let theirs = other.join().expect("other thread");
        let ours = logs.lines_with("hu300 two captures");
        assert_eq!(ours.len(), 1, "{ours:?}");
        assert!(ours[0].contains("who=\"this\""), "{ours:?}");
        assert_eq!(theirs.len(), 1, "{theirs:?}");
        assert!(theirs[0].contains("who=\"other\""), "{theirs:?}");
    }

    #[test]
    fn a_capture_of_all_threads_sees_them_until_it_is_dropped() {
        // AC6, D4: a std::thread and a spawn_blocking get into it, nothing
        // does after the guard is dropped, and the capture of this thread
        // still gets only its own events.
        fn log(at: &str) {
            tracing::warn!(at, "hu300 all threads");
        }
        let (mine, _guard) = capture();
        let (all, armed) = capture_all_threads();
        on_another_thread(|| log("std::thread"));
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(async { tokio::task::spawn_blocking(|| log("spawn_blocking")).await })
            .expect("spawn_blocking");
        drop(armed);
        on_another_thread(|| log("after the drop"));
        let lines = all.lines_with("hu300 all threads");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("at=\"std::thread\""), "{lines:?}");
        assert!(lines[1].contains("at=\"spawn_blocking\""), "{lines:?}");
        let mine = mine.lines_with("hu300 all threads");
        assert!(mine.is_empty(), "{mine:?}");
    }

    #[test]
    fn nested_captures_end_with_their_guards() {
        // D12: dropping the inner guard gives the events back to the outer
        // capture, and dropping the outer one ends both.
        fn log(step: &str) {
            tracing::warn!(step, "hu300 nested captures");
        }
        let (outer, outer_guard) = capture();
        let (inner, inner_guard) = capture();
        log("both on");
        drop(inner_guard);
        log("inner dropped");
        drop(outer_guard);
        log("both dropped");
        let inner = inner.lines_with("hu300 nested captures");
        assert_eq!(inner.len(), 1, "{inner:?}");
        assert!(inner[0].contains("step=\"both on\""), "{inner:?}");
        let outer = outer.lines_with("hu300 nested captures");
        assert_eq!(outer.len(), 1, "{outer:?}");
        assert!(outer[0].contains("step=\"inner dropped\""), "{outer:?}");
    }

    #[test]
    fn a_guard_dropped_out_of_order_never_revives_a_capture() {
        // D12: dropping the outer guard first ends only the outer capture,
        // and the inner one, dropped next, leaves none on.
        fn log(step: &str) {
            tracing::warn!(step, "hu300 out of order");
        }
        let (outer, outer_guard) = capture();
        let (inner, inner_guard) = capture();
        drop(outer_guard);
        log("outer dropped");
        drop(inner_guard);
        log("both dropped");
        let inner = inner.lines_with("hu300 out of order");
        assert_eq!(inner.len(), 1, "{inner:?}");
        assert!(inner[0].contains("step=\"outer dropped\""), "{inner:?}");
        let outer = outer.lines_with("hu300 out of order");
        assert!(outer.is_empty(), "{outer:?}");
    }

    #[test]
    fn a_level_is_read_at_the_start_of_an_event_only() {
        // D12: a continuation line that starts with the name of a level is
        // not an event at that level.
        let (logs, _guard) = capture();
        tracing::warn!("hu300 first line\nERRORS on the second line");
        assert!(logs.at("ERROR").is_empty(), "{:?}", logs.at("ERROR"));
        assert_eq!(logs.at("WARN").len(), 1, "{:?}", logs.at("WARN"));
    }

    #[test]
    fn the_events_of_the_agent_leave_out_its_dependencies() {
        // D12: a dependency that logs at the same level, even with a field
        // named like the agent, does not count.
        let (logs, _guard) = capture();
        tracing::warn!(target: "h2::codec", agent_id = "a", "hu300 a dependency");
        tracing::warn!("hu300 the agent");
        let ours = logs.agent_at("WARN");
        assert_eq!(ours.len(), 1, "{ours:?}");
        assert!(ours[0].contains("hu300 the agent"), "{ours:?}");
    }

    #[test]
    fn a_subscriber_of_a_test_comes_after_the_global_one() {
        // D5: with_default installs the subscriber of the binary first, so
        // the subscriber of a test is never the first Dispatch.
        let _guard = with_default(tracing_subscriber::registry());
        let global = tracing::subscriber::set_global_default(tracing_subscriber::registry());
        assert!(
            global.is_err(),
            "no global subscriber before the test's own"
        );
    }
}
