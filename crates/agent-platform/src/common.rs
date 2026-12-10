use crate::*;

/// Compression type selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionType {
    None,
    Zstd,
    Lz4,
}

/// Pseudo-filesystems to exclude from disk metrics.
pub const EXCLUDED_FILESYSTEMS: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "proc",
    "sysfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "hugetlbfs",
    "mqueue",
    "fusectl",
    "pstore",
    "binfmt_misc",
    "configfs",
    "autofs",
    "overlay",
    "squashfs",
    "nsfs",
    "tracefs",
];

/// Check if a filesystem type should be excluded.
pub fn is_pseudo_filesystem(fs_type: &str) -> bool {
    EXCLUDED_FILESYSTEMS.contains(&fs_type)
}

/// Default on-disk path for the generated machine-id fallback (see
/// [`resolve_machine_id`]). Deliberately distinct from the agent_id path
/// (config-driven, `main.rs::load_or_create_agent_id`) — one identifies
/// "which agent install", the other "which physical host".
pub const FALLBACK_HOST_ID_PATH: &str = "/var/lib/aegis/host-id";
pub(crate) const LEGACY_HOST_ID_PATH: &str = "/var/lib/aegis-agent/host-id";

/// Resolves a stable machine identity: `/etc/machine-id`, then
/// `/var/lib/dbus/machine-id`, then a UUID generated once and persisted to
/// `fallback_path` so it survives agent restarts even on hosts without
/// systemd/D-Bus. Deliberately never returns a literal `"unknown"` — every
/// host missing both standard files would otherwise collide under the same
/// id, defeating host-level dedup server-side rather than merely degrading it.
pub fn resolve_machine_id(fallback_path: &str) -> PlatformResult<String> {
    resolve_machine_id_from_paths(
        [
            std::path::PathBuf::from("/etc/machine-id"),
            std::path::PathBuf::from("/var/lib/dbus/machine-id"),
        ],
        fallback_path,
        Some(std::path::Path::new(LEGACY_HOST_ID_PATH)),
    )
}

/// Environment variable that pins the host identity. For containers that
/// see neither the host's `/etc/machine-id` nor a persistent state
/// directory: without it every container recreate generates a new identity
/// and the same machine shows up as a new host each time.
pub const HOST_ID_ENV: &str = "DODO_HOST_ID";

/// A usable operator-provided host id: 1–128 characters of `[A-Za-z0-9._-]`.
/// Anything else is ignored (never trusted as an identity) rather than
/// failing startup over a typo.
pub(crate) fn host_id_override(value: Option<&str>) -> Option<String> {
    let id = value?.trim();
    let valid = !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valid {
        if !id.is_empty() {
            tracing::warn!(
                env = HOST_ID_ENV,
                "ignoring invalid host id override (allowed: 1-128 chars of [A-Za-z0-9._-])"
            );
        }
        return None;
    }
    Some(id.to_string())
}

pub(crate) fn resolve_machine_id_from_paths(
    paths: [std::path::PathBuf; 2],
    fallback_path: &str,
    legacy_path: Option<&std::path::Path>,
) -> PlatformResult<String> {
    if let Some(id) = host_id_override(std::env::var(HOST_ID_ENV).ok().as_deref()) {
        return Ok(id);
    }
    for path in paths {
        if let Some(id) = read_identity(&path) {
            return Ok(id);
        }
    }
    if let Some(id) = read_persisted_identity(std::path::Path::new(fallback_path))? {
        return Ok(id);
    }
    let legacy = match legacy_path {
        Some(path) => read_persisted_identity(path)?,
        None => None,
    };
    read_or_generate_persisted(fallback_path, legacy)
}

fn read_identity(path: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|id| id.trim().to_string())
        .filter(|id| !id.is_empty())
}

// A missing state file permits first installation; unreadable/corrupt state must
// never be mistaken for a new physical host.
fn read_persisted_identity(path: &std::path::Path) -> PlatformResult<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(identity) if !identity.trim().is_empty() => Ok(Some(identity.trim().to_string())),
        Ok(_) => Err(PlatformError::Parse(
            "persisted host identity is empty".to_string(),
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Generate or migrate identity only when its state can actually be persisted.
/// create_new prevents concurrent first starts from overwriting the winning id.
fn read_or_generate_persisted(path: &str, legacy: Option<String>) -> PlatformResult<String> {
    use std::io::Write;
    if let Some(id) = read_persisted_identity(std::path::Path::new(path))? {
        return Ok(id);
    }
    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(parent)?;
    }
    let id = legacy.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return read_persisted_identity(std::path::Path::new(path))?.ok_or_else(|| {
                PlatformError::Parse(
                    "persisted host identity disappeared while initializing".to_string(),
                )
            });
        }
        Err(error) => return Err(error.into()),
    };
    file.write_all(id.as_bytes())?;
    file.sync_all()?;
    // A generated identity lives only as long as this file. In a container
    // without a volume here, the next recreate is a "new host".
    tracing::warn!(
        path = path,
        "no machine-id found: generated a host identity; persist this path (volume) or set DODO_HOST_ID so this host keeps one identity across reinstalls"
    );
    Ok(id)
}

/// TCP state codes from /proc/net/tcp.
pub fn tcp_state_name(state: u8) -> &'static str {
    match state {
        0x01 => "ESTABLISHED",
        0x02 => "SYN_SENT",
        0x03 => "SYN_RECV",
        0x04 => "FIN_WAIT1",
        0x05 => "FIN_WAIT2",
        0x06 => "TIME_WAIT",
        0x07 => "CLOSE",
        0x08 => "CLOSE_WAIT",
        0x09 => "LAST_ACK",
        0x0A => "LISTEN",
        0x0B => "CLOSING",
        _ => "UNKNOWN",
    }
}

/// Mock platform for tests.
pub struct MockPlatform {
    info: PlatformInfo,
}

impl MockPlatform {
    pub fn new() -> Self {
        Self {
            info: PlatformInfo {
                hostname: "mock-host".to_string(),
                os_family: "linux".to_string(),
                os_version: "Ubuntu 22.04".to_string(),
                kernel_version: "5.15.0".to_string(),
                architecture: "x86_64".to_string(),
                machine_id: "mock-machine-id-12345".to_string(),
                cpu_count_logical: 8,
                cpu_count_physical: 4,
                total_memory_bytes: 16 * 1024 * 1024 * 1024,
                boot_time_unix: 1709900000,
            },
        }
    }
}

impl Default for MockPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for MockPlatform {
    fn info(&self) -> PlatformResult<PlatformInfo> {
        Ok(self.info.clone())
    }

    fn capabilities(&self) -> PlatformResult<PlatformCapabilities> {
        Ok(PlatformCapabilities {
            ebpf_available: false,
            container_detected: false,
            cloud_detected: false,
            kernel_version_major: 5,
            kernel_version_minor: 15,
        })
    }

    fn cpu_times(&self) -> PlatformResult<Vec<CpuTimes>> {
        let total = CpuTimes {
            user: 50000,
            nice: 100,
            system: 20000,
            idle: 900000,
            iowait: 5000,
            irq: 100,
            softirq: 200,
            steal: 0,
            guest: 0,
            guest_nice: 0,
        };
        Ok(vec![total])
    }

    fn load_average(&self) -> PlatformResult<LoadAverage> {
        Ok(LoadAverage {
            one: 1.5,
            five: 2.0,
            fifteen: 3.0,
        })
    }

    fn memory_info(&self) -> PlatformResult<MemoryInfo> {
        Ok(MemoryInfo {
            total_bytes: 16 * 1024 * 1024 * 1024,
            available_bytes: 8 * 1024 * 1024 * 1024,
            free_bytes: 4 * 1024 * 1024 * 1024,
            used_bytes: 8 * 1024 * 1024 * 1024,
            cached_bytes: 4 * 1024 * 1024 * 1024,
            buffers_bytes: 512 * 1024 * 1024,
            swap_total_bytes: 8 * 1024 * 1024 * 1024,
            swap_used_bytes: 0,
            hugepages_total: 0,
            hugepages_free: 0,
        })
    }

    fn disk_spaces(&self) -> PlatformResult<Vec<DiskSpace>> {
        Ok(vec![DiskSpace {
            mount_point: "/".to_string(),
            device: "/dev/sda1".to_string(),
            filesystem: "ext4".to_string(),
            total_bytes: 100 * 1024 * 1024 * 1024,
            used_bytes: 60 * 1024 * 1024 * 1024,
            free_bytes: 40 * 1024 * 1024 * 1024,
            inodes_total: 6553600,
            inodes_used: 1000000,
        }])
    }

    fn disk_io(&self) -> PlatformResult<Vec<DiskIo>> {
        Ok(vec![DiskIo {
            device: "sda".to_string(),
            read_bytes: 1_000_000_000,
            write_bytes: 500_000_000,
            read_ops: 100_000,
            write_ops: 50_000,
            io_time_ms: 60_000,
            weighted_io_time_ms: 120_000,
        }])
    }

    fn network_counters(&self) -> PlatformResult<Vec<NetworkCounters>> {
        Ok(vec![NetworkCounters {
            interface: "eth0".to_string(),
            bytes_recv: 1_000_000,
            bytes_sent: 500_000,
            packets_recv: 10_000,
            packets_sent: 5_000,
            errors_recv: 0,
            errors_sent: 0,
            drops_recv: 0,
            drops_sent: 0,
        }])
    }

    fn tcp_connections(&self) -> PlatformResult<TcpConnections> {
        Ok(TcpConnections {
            established: 10,
            time_wait: 5,
            close_wait: 0,
            total: 15,
        })
    }

    fn processes(&self) -> PlatformResult<Vec<ProcessInfo>> {
        Ok(vec![ProcessInfo {
            pid: 1,
            name: "systemd".to_string(),
            user: "root".to_string(),
            state: 'S',
            cpu_percent: 0.1,
            memory_bytes: 10 * 1024 * 1024,
            memory_percent: 0.06,
            open_fds: 100,
            threads: 1,
            cmdline: "/sbin/init".to_string(),
        }])
    }

    fn listening_ports(&self) -> PlatformResult<Vec<ListeningPort>> {
        Ok(vec![ListeningPort {
            port: 22,
            protocol: "tcp".to_string(),
            pid: 1234,
            process_name: "sshd".to_string(),
            bind_address: "0.0.0.0".to_string(),
        }])
    }

    fn network_interfaces(&self) -> PlatformResult<Vec<NetworkInterface>> {
        Ok(vec![NetworkInterface {
            name: "eth0".to_string(),
            mac: "00:11:22:33:44:55".to_string(),
            ipv4: vec!["192.168.1.100".to_string()],
            ipv6: vec![],
            mtu: 1500,
        }])
    }

    fn cloud_info(&self) -> PlatformResult<Option<CloudInfo>> {
        Ok(None)
    }

    fn packages(&self) -> PlatformResult<Vec<PackageInfo>> {
        Ok(vec![])
    }

    fn services(&self) -> PlatformResult<Vec<ServiceInfo>> {
        Ok(vec![])
    }

    fn users(&self) -> PlatformResult<Vec<UserInfo>> {
        Ok(vec![UserInfo {
            username: "root".to_string(),
            uid: 0,
            groups: vec!["root".to_string()],
            shell: "/bin/bash".to_string(),
        }])
    }

    fn cgroup_cpu(&self) -> PlatformResult<Option<CgroupCpuInfo>> {
        Ok(None)
    }

    fn cgroup_memory(&self) -> PlatformResult<Option<CgroupMemoryInfo>> {
        Ok(None)
    }

    fn file_hash(&self, _path: &str) -> PlatformResult<String> {
        Ok("mock-hash-0000000000".to_string())
    }

    fn read_file_string(&self, _path: &str) -> PlatformResult<String> {
        Ok(String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_id_override_accepts_only_safe_identifiers() {
        assert_eq!(
            host_id_override(Some("node-1.prod_a")),
            Some("node-1.prod_a".to_string())
        );
        assert_eq!(
            host_id_override(Some("  web-01 \n")),
            Some("web-01".to_string())
        );
        assert_eq!(host_id_override(None), None);
        assert_eq!(host_id_override(Some("")), None);
        assert_eq!(host_id_override(Some("   ")), None);
        assert_eq!(host_id_override(Some("has space")), None);
        assert_eq!(host_id_override(Some("a/b")), None);
        assert_eq!(host_id_override(Some(&"x".repeat(129))), None);
        assert_eq!(
            host_id_override(Some(&"x".repeat(128))),
            Some("x".repeat(128))
        );
    }

    /// Two independent calls against a fresh path (simulating a host with
    /// neither /etc/machine-id nor /var/lib/dbus/machine-id, exercised
    /// directly since real dev/CI machines do have /etc/machine-id) must
    /// agree — the whole point of persisting the generated id is that it
    /// survives agent restarts, unlike the old bare `"unknown"` fallback,
    /// which was both non-unique and "stable" only by accident (always the
    /// same literal string across every such host).
    #[test]
    fn read_or_generate_persisted_survives_across_calls() {
        let dir =
            std::env::temp_dir().join(format!("aegis-agent-test-host-id-{}", uuid::Uuid::new_v4()));
        let path = dir.join("host-id");
        let path = path.to_str().unwrap();

        let first = read_or_generate_persisted(path, None).unwrap();
        let second = read_or_generate_persisted(path, None).unwrap();

        assert_eq!(first, second, "generated id must persist across calls");
        assert!(!first.is_empty());
        assert_ne!(
            first, "unknown",
            "must never fall back to the literal \"unknown\""
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fresh_directory(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("dodo-{label}-{}", uuid::Uuid::new_v4()))
    }

    /// Everything left in `directory` besides `host-id` (an orphaned
    /// temporary, for instance).
    fn leftovers(directory: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name != "host-id")
            .collect()
    }

    /// HU287 AC1: first starts released together never see a half-written
    /// identity and all end up with the one that was persisted.
    #[test]
    fn concurrent_first_starts_all_get_the_persisted_identity() {
        for round in 0..50 {
            let directory = fresh_directory("host-id-race");
            let path = directory.join("host-id");
            let barrier = std::sync::Barrier::new(16);
            let outcomes = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..16)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            read_or_generate_persisted(path.to_str().unwrap(), None)
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .collect::<Vec<_>>()
            });
            let persisted = std::fs::read_to_string(&path).unwrap();
            assert!(uuid::Uuid::parse_str(&persisted).is_ok());
            for outcome in outcomes {
                match outcome {
                    Ok(identity) => assert_eq!(identity, persisted, "round {round}"),
                    Err(error) => panic!("round {round}: a concurrent first start failed: {error}"),
                }
            }
            assert_eq!(leftovers(&directory), Vec::<String>::new(), "round {round}");
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    const CHILD_PATH_ENV: &str = "DODO_HU287_CHILD_HOST_ID_PATH";
    const CHILD_READY: &str = "HU287-CHILD-READY";
    const CHILD_OK: &str = "HU287-CHILD-OK ";
    const CHILD_ERR: &str = "HU287-CHILD-ERR ";

    /// Child half of AC2, run only when re-executed by the test below: it
    /// says it is ready, waits for the go byte on stdin and resolves.
    #[test]
    #[ignore = "child process of two_processes_starting_together_agree_on_the_identity"]
    fn identity_child_process() {
        use std::io::{Read, Write};
        let Ok(path) = std::env::var(CHILD_PATH_ENV) else {
            return;
        };
        let mut stdout = std::io::stdout();
        writeln!(stdout, "{CHILD_READY}").unwrap();
        stdout.flush().unwrap();
        let mut go = [0u8; 1];
        std::io::stdin().read_exact(&mut go).unwrap();
        match read_or_generate_persisted(&path, None) {
            Ok(identity) => writeln!(stdout, "{CHILD_OK}{identity}").unwrap(),
            Err(error) => writeln!(stdout, "{CHILD_ERR}{error}").unwrap(),
        }
        stdout.flush().unwrap();
    }

    /// HU287 AC2: the card's scenario with real processes. Both children
    /// report ready before either is released, so they resolve together.
    #[test]
    fn two_processes_starting_together_agree_on_the_identity() {
        use std::io::{BufRead, Read, Write};
        let executable = std::env::current_exe().unwrap();
        for round in 0..100 {
            let directory = fresh_directory("host-id-processes");
            let path = directory.join("host-id");
            let mut children: Vec<_> = (0..2)
                .map(|_| {
                    std::process::Command::new(&executable)
                        .args([
                            "--exact",
                            "common::tests::identity_child_process",
                            "--ignored",
                            "--nocapture",
                            "--test-threads=1",
                        ])
                        .env(CHILD_PATH_ENV, &path)
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::inherit())
                        .spawn()
                        .unwrap()
                })
                .collect();
            let mut readers: Vec<_> = children
                .iter_mut()
                .map(|child| std::io::BufReader::new(child.stdout.take().unwrap()))
                .collect();
            for reader in &mut readers {
                let mut seen = String::new();
                loop {
                    let mut line = String::new();
                    assert_ne!(
                        reader.read_line(&mut line).unwrap(),
                        0,
                        "child exited: {seen}"
                    );
                    seen.push_str(&line);
                    if line.contains(CHILD_READY) {
                        break;
                    }
                }
            }
            for child in &mut children {
                child.stdin.take().unwrap().write_all(b"g").unwrap();
            }
            let reports: Vec<String> = readers
                .iter_mut()
                .map(|reader| {
                    let mut rest = String::new();
                    reader.read_to_string(&mut rest).unwrap();
                    rest
                })
                .collect();
            for child in &mut children {
                assert!(child.wait().unwrap().success());
            }
            let persisted = std::fs::read_to_string(&path).unwrap();
            for report in reports {
                let identity = report
                    .lines()
                    .find_map(|line| line.split_once(CHILD_OK).map(|(_, id)| id.to_string()));
                assert_eq!(
                    identity.as_deref(),
                    Some(persisted.as_str()),
                    "round {round}: {report}"
                );
                assert!(!report.contains(CHILD_ERR), "round {round}: {report}");
            }
            assert_eq!(leftovers(&directory), Vec::<String>::new(), "round {round}");
            std::fs::remove_dir_all(directory).unwrap();
        }
    }
}
