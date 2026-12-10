#![cfg(target_os = "linux")]

#[path = "support/network.rs"]
mod network;

use agent_transport::proto::{SignalType, SubmitBatchRequest, SubmitBatchResponse};
use prost::Message;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn child(config: &std::path::Path) -> tokio::process::Command {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_aegis-agent"));
    command
        .env("AEGIS_CONFIG", config)
        .env_remove("DODO_ENDPOINT")
        .env_remove("DODO_ENROLLMENT_ENDPOINT")
        .env_remove("DODO_API_KEY")
        .kill_on_drop(true)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    command
}

#[tokio::test]
async fn executable_forwards_heartbeat_shuts_down_and_restarts_with_same_identity() {
    let directory = network::Directory::new();
    let received = Arc::new(Mutex::new(Vec::new()));
    let captured = received.clone();
    let server = network::grpc(move |request| {
        if request.uri().path() != "/dodo.proto.v1.IngestorService/SubmitBatch" {
            return (12, vec![]);
        }
        let batch = SubmitBatchRequest::decode(&request.body()[5..]).unwrap();
        let count = batch.envelopes.len();
        captured.lock().unwrap().extend(batch.envelopes);
        (
            0,
            SubmitBatchResponse {
                accepted: count as u32,
                rejected: 0,
                errors: vec![],
            }
            .encode_to_vec(),
        )
    })
    .await;
    let config = directory.0.join("agent.yaml");
    let agent_id = directory.0.join("agent-id");
    std::fs::write(
        &config,
        format!(
            r#"
endpoint:
  address: '{}'
  timeout_ms: 2000
  retry_max: 0
tls:
  enabled: false
buffer:
  path: '{}'
  max_size_bytes: 1048576
  flush_interval_ms: 50
  max_batch_size: 10
agent_id_path: '{}'
config_pull_interval_seconds: 1
collectors:
  - name: heartbeat
    enabled: true
    interval_seconds: 30
"#,
            server.address,
            directory.0.join("buffer").display(),
            agent_id.display()
        ),
    )
    .unwrap();
    let mut identity = None;
    let mut host_identity = None;
    for _ in 0..2 {
        let baseline = received.lock().unwrap().len();
        let mut process = child(&config).spawn().unwrap();
        let ready = tokio::time::timeout(Duration::from_secs(20), async {
            while received.lock().unwrap().len() <= baseline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        if ready.is_err() {
            let _ = process.kill().await;
            let output = process.wait_with_output().await.unwrap();
            panic!(
                "child failed readiness: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let current = std::fs::read_to_string(&agent_id).unwrap();
        assert!(uuid::Uuid::parse_str(&current).is_ok());
        if let Some(expected) = &identity {
            assert_eq!(&current, expected);
        }
        identity = Some(current.clone());
        let pid = i32::try_from(process.id().unwrap()).unwrap();
        assert!(pid > 0);
        // SAFETY: checked positive PID from the still-owned Child above;
        // never a process group. Child has no graceful SIGTERM API on Unix.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
        let output = tokio::time::timeout(Duration::from_secs(20), process.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let records = received.lock().unwrap();
        assert_eq!(records[baseline].agent_id, current);
        assert_eq!(records[baseline].signal_type, 6);
        assert_eq!(records[baseline].compression, 1);
        assert!(!records[baseline].payload.is_empty());
        assert!(!records[baseline].host_id.is_empty());
        if let Some(expected) = &host_identity {
            assert_eq!(&records[baseline].host_id, expected);
        }
        host_identity = Some(records[baseline].host_id.clone());
    }
}

#[tokio::test]
async fn executable_applies_a_changed_config_without_restarting() {
    // HU280 AC1 end to end: the running binary reads its config file again
    // and starts a collector it did not boot with, without a restart.
    let directory = network::Directory::new();
    let received = Arc::new(Mutex::new(Vec::new()));
    let captured = received.clone();
    let server = network::grpc(move |request| {
        if request.uri().path() != "/dodo.proto.v1.IngestorService/SubmitBatch" {
            return (12, vec![]);
        }
        let batch = SubmitBatchRequest::decode(&request.body()[5..]).unwrap();
        let count = batch.envelopes.len();
        captured.lock().unwrap().extend(batch.envelopes);
        (
            0,
            SubmitBatchResponse {
                accepted: count as u32,
                rejected: 0,
                errors: vec![],
            }
            .encode_to_vec(),
        )
    })
    .await;
    let config = directory.0.join("agent.yaml");
    let yaml = |extra: &str| {
        format!(
            r#"
endpoint:
  address: '{}'
  timeout_ms: 2000
  retry_max: 0
tls:
  enabled: false
buffer:
  path: '{}'
  max_size_bytes: 1048576
  flush_interval_ms: 50
  max_batch_size: 10
agent_id_path: '{}'
config_pull_interval_seconds: 1
collectors:
  - name: heartbeat
    enabled: true
    interval_seconds: 30
{extra}"#,
            server.address,
            directory.0.join("buffer").display(),
            directory.0.join("agent-id").display()
        )
    };
    std::fs::write(&config, yaml("")).unwrap();
    // Same host identity as the other test's agent: without /etc/machine-id
    // both may create the persisted host-id at once, and both must boot (HU287).
    let mut process = child(&config).spawn().unwrap();
    let booted = tokio::time::timeout(Duration::from_secs(20), async {
        while received.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if booted.is_err() {
        let _ = process.kill().await;
        let output = process.wait_with_output().await.unwrap();
        panic!(
            "no heartbeat after boot: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let heartbeat = received.lock().unwrap()[0].signal_type;

    std::fs::write(
        &config,
        yaml("  - name: inventory\n    enabled: true\n    interval_seconds: 3600\n"),
    )
    .unwrap();
    let applied = tokio::time::timeout(Duration::from_secs(20), async {
        while !received
            .lock()
            .unwrap()
            .iter()
            .any(|envelope| envelope.signal_type != heartbeat)
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let still_running = process.try_wait().unwrap().is_none();

    let pid = i32::try_from(process.id().unwrap()).unwrap();
    assert!(pid > 0);
    // SAFETY: checked positive PID from the still-owned Child above;
    // never a process group. Child has no graceful SIGTERM API on Unix.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    let output = tokio::time::timeout(Duration::from_secs(20), process.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let logs = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(applied.is_ok(), "the new collector never reported: {logs}");
    assert!(still_running, "the agent restarted: {logs}");
    assert!(logs.contains("config reload applied"), "{logs}");
}

#[tokio::test]
async fn executable_retimes_a_collector_without_restarting() {
    // HU286 AC4 end to end: only memory's interval_seconds changes in the
    // file. The running instance is retimed, with no restart and no new
    // instance, and reports at the new cadence.
    let directory = network::Directory::new();
    let received = Arc::new(Mutex::new(Vec::new()));
    let captured = received.clone();
    let server = network::grpc(move |request| {
        if request.uri().path() != "/dodo.proto.v1.IngestorService/SubmitBatch" {
            return (12, vec![]);
        }
        let batch = SubmitBatchRequest::decode(&request.body()[5..]).unwrap();
        let count = batch.envelopes.len();
        captured.lock().unwrap().extend(batch.envelopes);
        (
            0,
            SubmitBatchResponse {
                accepted: count as u32,
                rejected: 0,
                errors: vec![],
            }
            .encode_to_vec(),
        )
    })
    .await;
    let config = directory.0.join("agent.yaml");
    let yaml = |memory: u32| {
        format!(
            r#"
endpoint:
  address: '{}'
  timeout_ms: 2000
  retry_max: 0
tls:
  enabled: false
buffer:
  path: '{}'
  max_size_bytes: 1048576
  flush_interval_ms: 50
  max_batch_size: 10
agent_id_path: '{}'
config_pull_interval_seconds: 1
collectors:
  - name: heartbeat
    enabled: true
  - name: memory
    enabled: true
    interval_seconds: {memory}
"#,
            server.address,
            directory.0.join("buffer").display(),
            directory.0.join("agent-id").display()
        )
    };
    let metrics = || {
        received
            .lock()
            .unwrap()
            .iter()
            .filter(|envelope| envelope.signal_type == SignalType::Metric as i32)
            .count()
    };
    std::fs::write(&config, yaml(3600)).unwrap();
    let mut process = child(&config)
        .env("DODO_HOST_ID", "hu286-retime-test-host")
        .spawn()
        .unwrap();
    let booted = tokio::time::timeout(Duration::from_secs(20), async {
        while metrics() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(booted.is_ok(), "no memory pass after boot");
    // The boot pass comes in batches of 10: it is whole once the count holds
    // for 2.5 s (review M7 and round 2: on a slow CI two batches can land
    // more than 300 ms apart). Memory runs every 3600 s, so the quiet is safe.
    let quiet = Duration::from_millis(2_500);
    let mut per_pass = metrics();
    let settled = tokio::time::timeout(Duration::from_secs(15), async {
        let mut since = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = metrics();
            if now != per_pass {
                per_pass = now;
                since = tokio::time::Instant::now();
            } else if since.elapsed() >= quiet {
                return;
            }
        }
    })
    .await;
    assert!(settled.is_ok(), "the boot pass never settled");
    // AC1: past memory's own 5 s default, the 3600 s from the file holds.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let after_default = metrics();

    std::fs::write(&config, yaml(1)).unwrap();
    // At 3600 s nothing more would come within the timeout.
    let retimed = tokio::time::timeout(Duration::from_secs(20), async {
        while metrics() < per_pass * 4 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    let still_running = process.try_wait().unwrap().is_none();
    process.start_kill().unwrap();
    let output = tokio::time::timeout(Duration::from_secs(20), process.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    let logs = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(after_default, per_pass, "memory ran at its default: {logs}");
    assert!(retimed.is_ok(), "memory kept the old cadence: {logs}");
    assert!(still_running, "the agent restarted: {logs}");
    let events: Vec<serde_json::Value> = logs
        .lines()
        .filter_map(|line| serde_json::from_str(line.trim()).ok())
        .collect();
    let reload = events
        .iter()
        .find(|event| event["fields"]["message"] == "config reload applied")
        .unwrap_or_else(|| panic!("no reload applied: {logs}"));
    assert_eq!(reload["fields"]["retimed"], r#"["memory#0"]"#, "{reload}");
    assert_eq!(reload["fields"]["started"], "[]", "{reload}");
    assert_eq!(reload["fields"]["stopped"], "[]", "{reload}");
    // D7: each cadence is logged, with where it came from (review M2).
    let interval_set = |key: &str, seconds: u64, source: &str| {
        events.iter().any(|event| {
            let fields = &event["fields"];
            fields["message"] == "collector interval set"
                && fields["collector"] == key
                && fields["interval_s"] == seconds
                && fields["source"] == source
        })
    };
    assert!(
        interval_set("heartbeat#0", 30, "default"),
        "AC2 at boot: {logs}"
    );
    assert!(
        interval_set("memory#0", 3600, "config"),
        "AC1 at boot: {logs}"
    );
    assert!(interval_set("memory#0", 1, "config"), "AC4 retime: {logs}");
}

#[tokio::test]
async fn executable_rejects_malformed_configuration_before_creating_identity() {
    let directory = network::Directory::new();
    let config = directory.0.join("invalid.yaml");
    std::fs::write(&config, "collectors: {wrong: true}").unwrap();
    let output = tokio::time::timeout(Duration::from_secs(10), child(&config).output())
        .await
        .unwrap()
        .unwrap();
    assert!(!output.status.success());
    assert!(!directory.0.join("agent-id").exists());
    assert!(!output.stderr.is_empty());
}
