//! A platform for collector tests (HU301 D10): it answers like the
//! `MockPlatform` and counts the calls that reach the host identity, so a
//! test can tell which collector still calls `info()`.

use std::sync::atomic::{AtomicUsize, Ordering};

use agent_platform::common::MockPlatform;
use agent_platform::*;

#[derive(Default)]
pub(crate) struct TestPlatform {
    pub(crate) mock: MockPlatform,
    /// `info()` fails, as when the hostname or `/proc/stat` cannot be read.
    pub(crate) info_fails: bool,
    /// `verify_host_identity()` fails, as when the state directory is
    /// read-only.
    pub(crate) verify_fails: bool,
    pub(crate) info_calls: AtomicUsize,
    pub(crate) cpu_counts_calls: AtomicUsize,
    pub(crate) verify_calls: AtomicUsize,
}

impl TestPlatform {
    pub(crate) fn calls(counter: &AtomicUsize) -> usize {
        counter.load(Ordering::SeqCst)
    }
}

impl Platform for TestPlatform {
    fn info(&self) -> PlatformResult<PlatformInfo> {
        self.info_calls.fetch_add(1, Ordering::SeqCst);
        if self.info_fails {
            return Err(PlatformError::Parse("info fails here".to_string()));
        }
        self.mock.info()
    }

    fn cpu_counts(&self) -> PlatformResult<CpuCounts> {
        self.cpu_counts_calls.fetch_add(1, Ordering::SeqCst);
        self.mock.cpu_counts()
    }

    fn verify_host_identity(&self) -> PlatformResult<HostIdentityCheck> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        if self.verify_fails {
            return Err(PlatformError::Io(std::io::Error::from(
                std::io::ErrorKind::PermissionDenied,
            )));
        }
        Ok(HostIdentityCheck::Unchanged)
    }

    fn capabilities(&self) -> PlatformResult<PlatformCapabilities> {
        self.mock.capabilities()
    }

    fn cpu_times(&self) -> PlatformResult<Vec<CpuTimes>> {
        self.mock.cpu_times()
    }

    fn load_average(&self) -> PlatformResult<LoadAverage> {
        self.mock.load_average()
    }

    fn memory_info(&self) -> PlatformResult<MemoryInfo> {
        self.mock.memory_info()
    }

    fn disk_spaces(&self) -> PlatformResult<Vec<DiskSpace>> {
        self.mock.disk_spaces()
    }

    fn disk_io(&self) -> PlatformResult<Vec<DiskIo>> {
        self.mock.disk_io()
    }

    fn network_counters(&self) -> PlatformResult<Vec<NetworkCounters>> {
        self.mock.network_counters()
    }

    fn tcp_connections(&self) -> PlatformResult<TcpConnections> {
        self.mock.tcp_connections()
    }

    fn processes(&self) -> PlatformResult<Vec<ProcessInfo>> {
        self.mock.processes()
    }

    fn listening_ports(&self) -> PlatformResult<Vec<ListeningPort>> {
        self.mock.listening_ports()
    }

    fn network_interfaces(&self) -> PlatformResult<Vec<NetworkInterface>> {
        self.mock.network_interfaces()
    }

    fn cloud_info(&self) -> PlatformResult<Option<CloudInfo>> {
        self.mock.cloud_info()
    }

    fn packages(&self) -> PlatformResult<Vec<PackageInfo>> {
        self.mock.packages()
    }

    fn services(&self) -> PlatformResult<Vec<ServiceInfo>> {
        self.mock.services()
    }

    fn users(&self) -> PlatformResult<Vec<UserInfo>> {
        self.mock.users()
    }

    fn cgroup_cpu(&self) -> PlatformResult<Option<CgroupCpuInfo>> {
        self.mock.cgroup_cpu()
    }

    fn cgroup_memory(&self) -> PlatformResult<Option<CgroupMemoryInfo>> {
        self.mock.cgroup_memory()
    }

    fn file_hash(&self, path: &str) -> PlatformResult<String> {
        self.mock.file_hash(path)
    }

    fn read_file_string(&self, path: &str) -> PlatformResult<String> {
        self.mock.read_file_string(path)
    }
}
