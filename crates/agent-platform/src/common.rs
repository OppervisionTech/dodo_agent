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
    resolve_host_identity(fallback_path).map(|identity| identity.id)
}

/// [`resolve_machine_id`], keeping where the identity came from (HU301 D2).
fn resolve_host_identity(fallback_path: &str) -> PlatformResult<HostIdentity> {
    IdentitySources {
        persisted: std::path::PathBuf::from(fallback_path),
        ..IdentitySources::of_this_host()
    }
    .resolve()
}

/// Where a platform looks for the host identity, fixed when the platform is
/// created (HU301). Tests point it at a temporary directory and pin
/// `DODO_HOST_ID` without touching the environment of the process.
#[cfg_attr(not(any(feature = "linux", feature = "lite")), allow(dead_code))]
#[derive(Debug, Clone)]
pub(crate) struct IdentitySources {
    /// The value of `DODO_HOST_ID` when the platform was created.
    pub(crate) host_id_env: Option<String>,
    /// `/etc/machine-id`, then `/var/lib/dbus/machine-id`.
    pub(crate) system: [std::path::PathBuf; 2],
    /// The persisted `host-id`.
    pub(crate) persisted: std::path::PathBuf,
    /// The `host-id` of older versions, migrated into `persisted`.
    pub(crate) legacy: Option<std::path::PathBuf>,
}

#[cfg_attr(not(any(feature = "linux", feature = "lite")), allow(dead_code))]
impl IdentitySources {
    /// The sources under `root` (`/` outside tests).
    pub(crate) fn under(root: &std::path::Path, host_id_env: Option<String>) -> Self {
        let at = |path: &str| root.join(path.trim_start_matches('/'));
        Self {
            host_id_env,
            system: [at("/etc/machine-id"), at("/var/lib/dbus/machine-id")],
            persisted: at(FALLBACK_HOST_ID_PATH),
            legacy: Some(at(LEGACY_HOST_ID_PATH)),
        }
    }

    /// The sources of this host, with `DODO_HOST_ID` read now: the one
    /// place the agent reads it.
    pub(crate) fn of_this_host() -> Self {
        Self::under(std::path::Path::new("/"), std::env::var(HOST_ID_ENV).ok())
    }

    fn resolve(&self) -> PlatformResult<HostIdentity> {
        let persisted = self
            .persisted
            .to_str()
            .ok_or_else(|| PlatformError::Parse("host-id path is not UTF-8".to_string()))?;
        resolve_identity_from_paths(
            self.host_id_env.as_deref(),
            self.system.clone(),
            persisted,
            self.legacy.as_deref(),
        )
    }
}

/// The host identity of one platform instance (HU301 D1): resolved by the
/// first call that gets one, then kept. `main` creates the platform once
/// per process, so it is the identity of the boot for the whole process.
/// Linux and Lite share it.
#[cfg_attr(not(any(feature = "linux", feature = "lite")), allow(dead_code))]
pub(crate) struct IdentityCell {
    sources: IdentitySources,
    boot: std::sync::OnceLock<HostIdentity>,
}

#[cfg_attr(not(any(feature = "linux", feature = "lite")), allow(dead_code))]
impl IdentityCell {
    pub(crate) fn new(sources: IdentitySources) -> Self {
        Self {
            sources,
            boot: std::sync::OnceLock::new(),
        }
    }

    /// The identity of the boot. A failure is not kept: the boot fails, as
    /// before, and a later call resolves again.
    pub(crate) fn get(&self) -> PlatformResult<&HostIdentity> {
        if let Some(identity) = self.boot.get() {
            return Ok(identity);
        }
        let resolved = self.sources.resolve()?;
        // Two threads resolving at once reach the same id (HU287 publishes
        // without replacing); the value that loses is dropped.
        Ok(self.boot.get_or_init(|| resolved))
    }

    /// Re-reads where the identity of the boot came from (HU301 D3).
    pub(crate) fn verify(&self) -> PlatformResult<HostIdentityCheck> {
        match self.boot.get() {
            Some(boot) => verify_host_identity_at(boot),
            // Nothing resolved yet: nothing to compare, and nothing is generated here.
            None => Ok(HostIdentityCheck::NotVerified),
        }
    }
}

/// Where the identity of this process came from (HU301 D2). The check made
/// while the agent runs re-reads only this source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostIdentitySource {
    /// `DODO_HOST_ID`: nothing on disk to check.
    Override,
    /// `/etc/machine-id` or `/var/lib/dbus/machine-id`.
    System(std::path::PathBuf),
    /// The persisted `host-id`, also when the boot generated it or migrated
    /// the legacy file into it.
    Persisted(std::path::PathBuf),
}

/// A host identity as the boot resolved it. Only the resolution builds one,
/// so the check never writes to a path the boot did not choose.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct HostIdentity {
    id: String,
    source: HostIdentitySource,
    /// The machine-id files that come before `source` and had no identity
    /// at boot: one that gets one makes the next start another host.
    preceding: Vec<std::path::PathBuf>,
}

/// Shows where the identity came from, never the identity (HU301 SAC4).
impl std::fmt::Debug for HostIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostIdentity")
            .field("id", &"<redacted>")
            .field("source", &self.source)
            .field("preceding", &self.preceding)
            .finish()
    }
}

impl HostIdentity {
    #[cfg_attr(not(any(feature = "linux", feature = "lite")), allow(dead_code))]
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn source(&self) -> &HostIdentitySource {
        &self.source
    }
}

/// Environment variable that pins the host identity. For containers that
/// see neither the host's `/etc/machine-id` nor a persistent state
/// directory: without it every container recreate generates a new identity
/// and the same machine shows up as a new host each time.
pub const HOST_ID_ENV: &str = "DODO_HOST_ID";

/// The one rule for a host identity that the agent chose or was given
/// (`DODO_HOST_ID` and the persisted files): 1–128 characters of
/// `[A-Za-z0-9._-]`. Generated ids are UUIDs and always pass.
pub(crate) fn is_valid_host_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A usable operator-provided host id (see [`is_valid_host_id`]).
/// Anything else is ignored (never trusted as an identity) rather than
/// failing startup over a typo.
pub(crate) fn host_id_override(value: Option<&str>) -> Option<String> {
    let id = value?.trim();
    if !is_valid_host_id(id) {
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

/// The resolution at boot. `host_id_env` is the value of `DODO_HOST_ID`,
/// passed in so that tests never change the environment of the process.
pub(crate) fn resolve_identity_from_paths(
    host_id_env: Option<&str>,
    paths: [std::path::PathBuf; 2],
    fallback_path: &str,
    legacy_path: Option<&std::path::Path>,
) -> PlatformResult<HostIdentity> {
    if let Some(id) = host_id_override(host_id_env) {
        return Ok(HostIdentity {
            id,
            source: HostIdentitySource::Override,
            preceding: Vec::new(),
        });
    }
    let mut preceding = Vec::new();
    for path in paths {
        if let Some(id) = read_identity(&path) {
            return Ok(HostIdentity {
                id,
                source: HostIdentitySource::System(path),
                preceding,
            });
        }
        preceding.push(path);
    }
    let persisted = std::path::PathBuf::from(fallback_path);
    if let Some(id) = read_persisted_identity(&persisted)? {
        return Ok(HostIdentity {
            id,
            source: HostIdentitySource::Persisted(persisted),
            preceding,
        });
    }
    let legacy = match legacy_path {
        Some(path) => read_persisted_identity(path)?,
        None => None,
    };
    let id = read_or_generate_persisted(fallback_path, legacy)?;
    Ok(HostIdentity {
        id,
        source: HostIdentitySource::Persisted(persisted),
        preceding,
    })
}

/// Re-reads where `boot` came from and logs one WARN if it changed (HU301
/// D3). Nothing is generated or adopted. The one write is the persisted
/// `host-id` found missing: it is published again with the boot identity,
/// never replacing a file that is there (Q1).
#[cfg_attr(not(any(feature = "linux", feature = "lite")), allow(dead_code))]
pub(crate) fn verify_host_identity_at(boot: &HostIdentity) -> PlatformResult<HostIdentityCheck> {
    let (check, path) = inspect_host_identity(boot, SYSTEM_FILE_OPS)?;
    if let (Some(path), Some(warning)) = (path, host_identity_warning(boot, check)) {
        tracing::warn!(path = %path.display(), "{warning}");
    }
    Ok(check)
}

#[cfg(test)]
fn check_host_identity(boot: &HostIdentity, ops: FileOps) -> PlatformResult<HostIdentityCheck> {
    inspect_host_identity(boot, ops).map(|(check, _)| check)
}

/// What the check found, and the file it is about: the source of the boot
/// or, when that one is unchanged, a machine-id that comes before it and
/// now holds another identity, which the next start would use.
fn inspect_host_identity(
    boot: &HostIdentity,
    ops: FileOps,
) -> PlatformResult<(HostIdentityCheck, Option<&std::path::Path>)> {
    let found = inspect_source(boot, ops)?;
    if found.0 != HostIdentityCheck::Unchanged {
        return Ok(found);
    }
    for path in &boot.preceding {
        // A file the next start would skip supersedes nothing, and a failed
        // read here does not fail the check of the source of the boot.
        if let Ok(SystemFile::Identity(id)) = read_system_identity(path) {
            if id != boot.id {
                return Ok((HostIdentityCheck::Superseded, Some(path.as_path())));
            }
        }
    }
    Ok(found)
}

fn inspect_source(
    boot: &HostIdentity,
    ops: FileOps,
) -> PlatformResult<(HostIdentityCheck, Option<&std::path::Path>)> {
    Ok(match &boot.source {
        HostIdentitySource::Override => (HostIdentityCheck::NotVerified, None),
        HostIdentitySource::System(path) => {
            (check_system_identity(path, &boot.id)?, Some(path.as_path()))
        }
        HostIdentitySource::Persisted(path) => {
            let check = check_persisted_identity(path, &boot.id, ops)?;
            (check, Some(path.as_path()))
        }
    })
}

/// Compares a machine-id file with the identity of the boot. A file the
/// boot would skip (gone or blank) counts as missing.
fn check_system_identity(
    path: &std::path::Path,
    boot_id: &str,
) -> PlatformResult<HostIdentityCheck> {
    Ok(match read_system_identity(path)? {
        SystemFile::Missing => HostIdentityCheck::Missing,
        SystemFile::Identity(id) => same_identity(&id, boot_id),
        SystemFile::Invalid => HostIdentityCheck::Invalid,
        SystemFile::Unreadable => HostIdentityCheck::Unreadable,
    })
}

/// What the check finds at a machine-id file.
enum SystemFile {
    /// Gone or blank: the boot skips it.
    Missing,
    Identity(String),
    /// Not a regular file, too large or not UTF-8.
    Invalid,
    /// The user the agent runs as may not read it.
    Unreadable,
}

/// Reads a machine-id file for the check, once per pass: at most
/// [`MAX_IDENTITY_FILE_BYTES`] of a regular file, and never blocking on a
/// FIFO. A symbolic link is followed, as at boot: `/var/lib/dbus/machine-id`
/// is often one to `/etc/machine-id`. Any other failed read is an error of
/// this pass.
fn read_system_identity(path: &std::path::Path) -> PlatformResult<SystemFile> {
    let failed = |error: std::io::Error| {
        PlatformError::Io(std::io::Error::new(
            error.kind(),
            format!("reading machine-id {}: {error}", path.display()),
        ))
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: opening a FIFO without a writer would block the pass.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(SystemFile::Missing);
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return Ok(SystemFile::Unreadable);
        }
        Err(error) => return Err(failed(error)),
    };
    // fstat on the open descriptor: a FIFO or a device (`/dev/zero`) is
    // never read.
    if !file.metadata().map_err(failed)?.is_file() {
        return Ok(SystemFile::Invalid);
    }
    let bytes = read_bounded(file).map_err(failed)?;
    if bytes.len() as u64 > MAX_IDENTITY_FILE_BYTES {
        return Ok(SystemFile::Invalid);
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return Ok(SystemFile::Invalid);
    };
    let id = text.trim();
    Ok(if id.is_empty() {
        SystemFile::Missing
    } else {
        SystemFile::Identity(id.to_string())
    })
}

/// Reads the persisted `host-id` as the boot does (HU287: no symlink, no
/// FIFO, size and format rules). Only a missing file is written, through
/// the same publication as the boot's.
fn check_persisted_identity(
    path: &std::path::Path,
    boot_id: &str,
    ops: FileOps,
) -> PlatformResult<HostIdentityCheck> {
    match read_persisted_identity(path) {
        Ok(Some(id)) => return Ok(same_identity(&id, boot_id)),
        Ok(None) => {}
        Err(error) => return persisted_read_failure(error),
    }
    let published = publish_new_file(path, boot_id.as_bytes(), ops).map_err(|error| {
        PlatformError::Io(std::io::Error::new(
            error.kind(),
            format!("restoring host identity file {}: {error}", path.display()),
        ))
    })?;
    Ok(match published {
        Published::Created => HostIdentityCheck::Restored,
        // Another process created it first: what is there now decides.
        Published::AlreadyExists => match read_persisted_identity(path) {
            Ok(Some(id)) => same_identity(&id, boot_id),
            Ok(None) => HostIdentityCheck::Missing,
            Err(error) => persisted_read_failure(error)?,
        },
    })
}

/// What a failed read of the persisted `host-id` means for the check: the
/// user the agent runs as may not read it, or it is not an identity
/// (corrupt, not UTF-8, a directory, a FIFO, a symbolic link). Any other
/// failure (EMFILE, EIO) is an error of this pass, which the next pass
/// tries again.
fn persisted_read_failure(error: PlatformError) -> PlatformResult<HostIdentityCheck> {
    use std::io::ErrorKind;
    match error {
        PlatformError::Parse(_) => Ok(HostIdentityCheck::Invalid),
        PlatformError::PermissionDenied(_) => Ok(HostIdentityCheck::Unreadable),
        PlatformError::Io(io) if io.kind() == ErrorKind::PermissionDenied => {
            Ok(HostIdentityCheck::Unreadable)
        }
        PlatformError::Io(io)
            if matches!(io.kind(), ErrorKind::InvalidData | ErrorKind::InvalidInput) =>
        {
            Ok(HostIdentityCheck::Invalid)
        }
        other => Err(other),
    }
}

fn same_identity(found: &str, boot_id: &str) -> HostIdentityCheck {
    if found == boot_id {
        HostIdentityCheck::Unchanged
    } else {
        HostIdentityCheck::Different
    }
}

/// The message of the WARN for a check that diverged (HU301 D4): what was
/// found and what the next start does. The path goes in a field of the
/// WARN. Never the identity nor what the file holds: a machine-id is
/// confidential, and the file may hold anything.
fn host_identity_warning(boot: &HostIdentity, check: HostIdentityCheck) -> Option<String> {
    let persisted = match &boot.source {
        HostIdentitySource::Override => return None,
        HostIdentitySource::System(_) => false,
        HostIdentitySource::Persisted(_) => true,
    };
    let found = match check {
        HostIdentityCheck::Restored => {
            return Some(
                "host identity file was missing while the agent was running and was restored with the identity of this process: stop the agent before deleting it".to_string(),
            );
        }
        HostIdentityCheck::Superseded => {
            return Some(
                "host identity file comes before the one of this process and now holds another identity: nothing was written and this process keeps its identity; the next start uses that file, as a new host".to_string(),
            );
        }
        HostIdentityCheck::Missing => "is missing",
        HostIdentityCheck::Different => "holds a different identity",
        HostIdentityCheck::Unreadable => "cannot be read by the user the agent runs as",
        HostIdentityCheck::Invalid => "is not a valid identity",
        HostIdentityCheck::Unchanged | HostIdentityCheck::NotVerified => return None,
    };
    let next_start = match (persisted, check) {
        (false, _) => "the next start resolves it again",
        (true, HostIdentityCheck::Different) => "the next start uses the file's, as a new host",
        (true, HostIdentityCheck::Unreadable | HostIdentityCheck::Invalid) => {
            "the next start refuses to run until it is fixed"
        }
        (true, _) => "the next start generates a new one, as a new host",
    };
    Some(format!(
        "host identity file {found}: nothing was written and this process keeps its identity; {next_start}"
    ))
}

fn read_identity(path: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|id| id.trim().to_string())
        .filter(|id| !id.is_empty())
}

/// More than any valid identity plus surrounding whitespace: reading stops
/// here, so a huge file (or a device) at the path costs nothing.
const MAX_IDENTITY_FILE_BYTES: u64 = 256;

// A missing state file permits first installation; unreadable/corrupt state must
// never be mistaken for a new physical host. The file is not followed if it is
// a symlink, and its content is never echoed: it may not be an identity at all.
fn read_persisted_identity(path: &std::path::Path) -> PlatformResult<Option<String>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK: opening a FIFO without a writer would block forever.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(identity_error(path, "a symbolic link (refused)"));
        }
        Err(error) => return Err(identity_io_error(path, error)),
    };
    // fstat on the open descriptor: no window between this check and the read.
    let metadata = file
        .metadata()
        .map_err(|error| identity_io_error(path, error))?;
    if metadata.is_dir() {
        // Still an IO error, as before HU287.
        return Err(PlatformError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            identity_problem(
                path,
                "a directory, not a file (a container bind mount whose source did not exist creates one)",
            ),
        )));
    }
    if !metadata.is_file() {
        return Err(identity_error(path, "not a regular file"));
    }
    let bytes = read_bounded(file).map_err(|error| identity_io_error(path, error))?;
    if bytes.len() as u64 > MAX_IDENTITY_FILE_BYTES {
        return Err(identity_error(path, "too large"));
    }
    // Not UTF-8 stays an IO error (InvalidData), as before HU287.
    let text = String::from_utf8(bytes).map_err(|_| {
        PlatformError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            identity_problem(path, "not UTF-8"),
        ))
    })?;
    let id = text.trim();
    if id.is_empty() {
        return Err(identity_error(path, "empty"));
    }
    if !is_valid_host_id(id) {
        return Err(identity_error(
            path,
            "not a valid host id (1-128 chars of [A-Za-z0-9._-])",
        ));
    }
    Ok(Some(id.to_string()))
}

/// Reads at most one byte past [`MAX_IDENTITY_FILE_BYTES`]: enough to tell
/// "too large" apart without consuming the rest.
fn read_bounded(reader: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    reader
        .take(MAX_IDENTITY_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn identity_problem(path: &std::path::Path, problem: &str) -> String {
    format!(
        "persisted host identity {} is {problem}: restore it, or set {HOST_ID_ENV} to this host's previous id; delete it only if this host never reported (the next start becomes a new host)",
        path.display()
    )
}

fn identity_error(path: &std::path::Path, problem: &str) -> PlatformError {
    PlatformError::Parse(identity_problem(path, problem))
}

/// Keeps the kind (callers and tests tell IO from corruption) and adds the
/// path, plus what to look at when the agent's user cannot read the file.
fn identity_io_error(path: &std::path::Path, error: std::io::Error) -> PlatformError {
    PlatformError::Io(std::io::Error::new(
        error.kind(),
        format!(
            "reading persisted host identity {}: {error}{}",
            path.display(),
            permission_hint(path, &error)
        ),
    ))
}

/// The usual cause: a manual `sudo aegis-agent` created the file as root
/// with 0600, and the service runs as its own user.
#[cfg(unix)]
fn permission_hint(path: &std::path::Path, error: &std::io::Error) -> String {
    use std::os::unix::fs::MetadataExt;
    if error.kind() != std::io::ErrorKind::PermissionDenied {
        return String::new();
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => format!(
            "; it belongs to uid {} with mode {:04o}: make it readable by the user the agent runs as (a manual run as root creates it root-only)",
            metadata.uid(),
            metadata.mode() & 0o7777
        ),
        Err(_) => "; make it and its directory readable by the user the agent runs as".to_string(),
    }
}

#[cfg(not(unix))]
fn permission_hint(_path: &std::path::Path, _error: &std::io::Error) -> String {
    String::new()
}

/// Generate or migrate identity only when its state can actually be persisted.
/// The id is published without replacing an existing file (see
/// [`publish_new_file`]): concurrent first starts all end up with the one
/// identity that was persisted, and none of them reads it half-written.
fn read_or_generate_persisted(path: &str, legacy: Option<String>) -> PlatformResult<String> {
    read_or_generate_persisted_with(std::path::Path::new(path), legacy, SYSTEM_FILE_OPS)
}

fn read_or_generate_persisted_with(
    path: &std::path::Path,
    legacy: Option<String>,
    ops: FileOps,
) -> PlatformResult<String> {
    if let Some(id) = read_persisted_identity(path)? {
        return Ok(id);
    }
    let id = legacy.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    match publish_new_file(path, id.as_bytes(), ops)? {
        Published::Created => {
            // A generated identity lives only as long as this file. In a
            // container without a volume here, the next recreate is a "new host".
            tracing::warn!(
                path = %path.display(),
                "no machine-id found: generated a host identity; persist this path (volume) or set DODO_HOST_ID so this host keeps one identity across reinstalls"
            );
            Ok(id)
        }
        Published::AlreadyExists => match read_persisted_identity(path) {
            Ok(Some(id)) => Ok(id),
            Ok(None) => Err(PlatformError::Parse(
                "persisted host identity disappeared while initializing".to_string(),
            )),
            // Only the in-place fallback leaves this window: the winner has
            // created the file and not written it yet. Not corruption.
            Err(_) if is_empty_file(path) => Err(PlatformError::Parse(format!(
                "persisted host identity {} is still empty: another process on this host is creating it right now; start again in a moment",
                path.display()
            ))),
            Err(error) => Err(error),
        },
    }
}

fn is_empty_file(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.len() == 0)
}

/// Creates `path` with `contents`, private to its owner, only if nothing is
/// there yet: `false` means another writer got there first and the file was
/// left as it is (HU306).
pub fn publish_private_file(path: &std::path::Path, contents: &[u8]) -> std::io::Result<bool> {
    Ok(publish_new_file(path, contents, SYSTEM_FILE_OPS)? == Published::Created)
}

/// The agent id persisted at `path`, generated on the first start. Concurrent
/// first starts all get the one that was persisted. A file that is there but
/// holds no usable id is an error, never a reason for a new one (HU306).
pub fn read_or_create_agent_id(path: &str) -> PlatformResult<String> {
    let path = std::path::Path::new(path);
    if let Some(id) = read_agent_id(path)? {
        return Ok(id);
    }
    let id = uuid::Uuid::new_v4().to_string();
    if publish_private_file(path, id.as_bytes())? {
        tracing::info!(agent_id = %id, path = %path.display(), "generated new agent_id");
        return Ok(id);
    }
    read_agent_id(path)?.ok_or_else(|| agent_id_error(path, "gone"))
}

fn read_agent_id(path: &std::path::Path) -> PlatformResult<Option<String>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // Symlinks are followed, as before HU306. O_NONBLOCK: opening a FIFO
    // without a writer would block forever.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let io_error = |error: std::io::Error| {
        PlatformError::Io(std::io::Error::new(
            error.kind(),
            format!(
                "reading agent id {}: {error}{}",
                path.display(),
                permission_hint(path, &error)
            ),
        ))
    };
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(error)),
    };
    if !file.metadata().map_err(io_error)?.is_file() {
        return Err(agent_id_error(path, "not a regular file"));
    }
    let bytes = read_bounded(file).map_err(io_error)?;
    if bytes.len() as u64 > MAX_IDENTITY_FILE_BYTES {
        return Err(agent_id_error(path, "too large"));
    }
    let text = String::from_utf8(bytes).map_err(|_| agent_id_error(path, "not UTF-8"))?;
    match text.trim() {
        "" => Err(agent_id_error(path, "empty")),
        id if !is_valid_host_id(id) => Err(agent_id_error(path, "not a valid id")),
        id => Ok(Some(id.to_string())),
    }
}

fn agent_id_error(path: &std::path::Path, problem: &str) -> PlatformError {
    PlatformError::Parse(format!(
        "agent id file {} is {problem}: restore it; delete it only to register this agent again as a new one",
        path.display()
    ))
}

/// Outcome of [`publish_new_file`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Published {
    /// This call created the file with the given contents.
    Created,
    /// The path already existed; it was left untouched.
    AlreadyExists,
}

/// The filesystem calls behind [`publish_new_file`]. Production always uses
/// [`SYSTEM_FILE_OPS`]; tests swap one call to reach failure branches (link
/// refused, fsync failing) that a real filesystem does not produce on demand.
#[derive(Clone, Copy)]
pub(crate) struct FileOps {
    link: fn(&std::path::Path, &std::path::Path) -> std::io::Result<()>,
    /// Receives the path too, so a test can fail only the final file.
    sync_file: fn(&std::path::Path, &std::fs::File) -> std::io::Result<()>,
    sync_dir: fn(&std::path::Path) -> std::io::Result<()>,
}

pub(crate) const SYSTEM_FILE_OPS: FileOps = FileOps {
    link: link_file,
    sync_file,
    sync_dir: sync_directory,
};

fn link_file(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::hard_link(from, to)
}

fn sync_file(_path: &std::path::Path, file: &std::fs::File) -> std::io::Result<()> {
    file.sync_all()
}

/// What [`harden_state_dir`] did to one directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateDirOutcome {
    /// The mode was wider than 0700 and is now 0700; carries the old mode.
    Hardened(u32),
    /// Already closed to everyone but the owner.
    AlreadyPrivate,
    /// The directory does not exist (yet).
    Missing,
    /// The directory belongs to another user, so it is not the agent's.
    NotOwned,
}

/// Closes a state directory of the agent to every user but its owner (0700).
///
/// Hostpath directories are created by the kubelet as root 0755, and the
/// service and Docker modes create theirs with the umask. In a root
/// container, a compromised agent could leave a setuid root binary in a
/// directory that any local user of the node can enter. Without the search
/// permission on the directory nobody else can reach that file, so 0700 closes
/// that path whatever the files inside are.
///
/// The directory is opened without following a symlink and the mode is set on
/// the open descriptor, so a path swapped for a symlink between the check and
/// the change is refused, not followed. Only a directory owned by the user the
/// agent runs as is touched.
#[cfg(unix)]
pub fn harden_state_dir(path: &std::path::Path) -> std::io::Result<StateDirOutcome> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StateDirOutcome::Missing)
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Ok(StateDirOutcome::NotOwned);
    }
    let mode = metadata.mode() & 0o7777;
    if mode == 0o700 {
        return Ok(StateDirOutcome::AlreadyPrivate);
    }
    // SAFETY: the descriptor is open and valid for the call.
    if unsafe { libc::fchmod(std::os::unix::io::AsRawFd::as_raw_fd(&file), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(StateDirOutcome::Hardened(mode))
}

/// The directories to close, from the state directories the agent uses: each
/// one and its parents up to the first named `aegis*` (the state root:
/// /var/lib/aegis, /var/lib/aegis-agent). A directory with no such parent (a
/// custom location such as /tmp/x) yields none, so a configured path can never
/// make the agent close a shared directory like /tmp or /var/lib.
pub fn state_dirs_to_harden(dirs: &[&std::path::Path]) -> Vec<std::path::PathBuf> {
    let mut found: Vec<std::path::PathBuf> = Vec::new();
    for dir in dirs {
        let mut chain: Vec<std::path::PathBuf> = Vec::new();
        for ancestor in dir.ancestors() {
            let Some(name) = ancestor.file_name() else {
                break;
            };
            chain.push(ancestor.to_path_buf());
            if name.to_string_lossy().starts_with("aegis") {
                for each in chain {
                    if !found.contains(&each) {
                        found.push(each);
                    }
                }
                break;
            }
        }
    }
    found
}

/// Publishes `contents` at `path` only if nothing is there yet. The bytes go
/// to a private temporary in the same directory and are synced first; then
/// link(2) makes them appear at `path` in one step, failing with EEXIST
/// instead of replacing. So no reader ever sees a partial file, and no
/// writer replaces another's (unlike rename, which replaces on every OS).
/// The directory is synced afterwards, by the winner and by the loser, so
/// the name survives a crash; a failure there only warns.
pub(crate) fn publish_new_file(
    path: &std::path::Path,
    contents: &[u8],
    ops: FileOps,
) -> std::io::Result<Published> {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "state file path has no file name",
        )
    })?;
    std::fs::create_dir_all(directory)?;
    // Unpredictable, and create_new never follows a planted symlink.
    let temporary = directory.join(format!(
        ".{}.tmp-{}-{}",
        name.to_string_lossy(),
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    write_new_private_file(&temporary, contents, ops.sync_file, Unsynced::Remove)?;
    let linked = (ops.link)(&temporary, path);
    // The published name keeps the data; the temporary name is not needed
    // either way. Left behind only if this process dies right here.
    if let Err(error) = std::fs::remove_file(&temporary) {
        tracing::debug!(path = %temporary.display(), error = %error, "could not remove temporary state file");
    }
    let published = match linked {
        Ok(()) => Published::Created,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Published::AlreadyExists,
        Err(error) if link_unsupported(&error) => {
            // No hard links here: write in place, as before HU287. A
            // concurrent reader can see the file before its bytes.
            tracing::warn!(
                path = %path.display(),
                errno = error.raw_os_error(),
                error = %error,
                "link(2) refused: writing the state file in place, where a concurrent first start may read it before its contents"
            );
            match write_new_private_file(path, contents, ops.sync_file, Unsynced::Keep) {
                Ok(()) => Published::Created,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    Published::AlreadyExists
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    // Makes the name durable before anyone uses the id: the winner after
    // publishing, the loser before trusting the winner's. The file is already
    // in place and the next start reads it, so a failure here only warns.
    if let Err(error) = (ops.sync_dir)(directory) {
        tracing::warn!(
            path = %directory.display(),
            error = %error,
            "could not sync the state directory: a power loss now could lose the new identity file"
        );
    }
    Ok(published)
}

/// link(2) errnos that mean "no hard links on this filesystem" (vfat,
/// exFAT, many FUSE mounts). Anything else (EACCES from AppArmor or
/// SELinux, ENOSPC, EDQUOT, EIO) is a real failure: falling back would
/// hide it and reopen the race.
#[cfg(unix)]
fn link_unsupported(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == libc::EPERM
            || code == libc::EOPNOTSUPP
            || code == libc::ENOTSUP
            || code == libc::ENOSYS
    )
}

// The Windows variant is a stub (HU287 D12): keep the in-place fallback.
#[cfg(not(unix))]
fn link_unsupported(_error: &std::io::Error) -> bool {
    true
}

/// What to do with a file whose bytes were written but whose fsync failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unsynced {
    /// A temporary nobody else has seen.
    Remove,
    /// A published file: another process may already have read and used it.
    Keep,
}

/// Creates `path` (never an existing file or symlink), owner-only from the
/// first moment, writes and syncs it. A file this call created but could
/// not fill is removed so it is never mistaken for a corrupt identity; a
/// filled one whose fsync failed is handled as `unsynced` says.
fn write_new_private_file(
    path: &std::path::Path,
    contents: &[u8],
    sync: fn(&std::path::Path, &std::fs::File) -> std::io::Result<()>,
    unsynced: Unsynced,
) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    if let Err(error) = file.write_all(contents) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    let synced = sync(path, &file);
    drop(file);
    if synced.is_err() && unsynced == Unsynced::Remove {
        let _ = std::fs::remove_file(path);
    }
    synced
}

#[cfg(unix)]
fn sync_directory(directory: &std::path::Path) -> std::io::Result<()> {
    std::fs::File::open(directory)?.sync_all()
}

// std cannot open a directory handle on Windows; NTFS journals the metadata.
#[cfg(not(unix))]
fn sync_directory(_directory: &std::path::Path) -> std::io::Result<()> {
    Ok(())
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

    #[cfg(unix)]
    fn mode_of(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    #[cfg(unix)]
    fn make_dir_with_mode(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// mFDVq41C: a state directory that the kubelet or the umask left open to
    /// other users is closed to 0700, once.
    #[cfg(unix)]
    #[test]
    fn harden_state_dir_closes_an_open_directory() {
        let directory = fresh_directory("harden");
        make_dir_with_mode(&directory, 0o755);
        assert_eq!(
            harden_state_dir(&directory).unwrap(),
            StateDirOutcome::Hardened(0o755)
        );
        assert_eq!(mode_of(&directory), 0o700);
        assert_eq!(
            harden_state_dir(&directory).unwrap(),
            StateDirOutcome::AlreadyPrivate
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// The setgid and sticky bits go too: the result is exactly 0700.
    #[cfg(unix)]
    #[test]
    fn harden_state_dir_drops_special_bits() {
        let directory = fresh_directory("harden-bits");
        make_dir_with_mode(&directory, 0o2775);
        assert_eq!(
            harden_state_dir(&directory).unwrap(),
            StateDirOutcome::Hardened(0o2775)
        );
        assert_eq!(mode_of(&directory), 0o700);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    /// A directory swapped for a symlink is refused, never followed: the
    /// target keeps its mode.
    #[cfg(unix)]
    #[test]
    fn harden_state_dir_never_follows_a_symlink() {
        let base = fresh_directory("harden-link");
        let target = base.join("target");
        make_dir_with_mode(&target, 0o755);
        let link = base.join("aegis");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(harden_state_dir(&link).is_err());
        assert_eq!(mode_of(&target), 0o755);
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// A file where a directory is expected is an error, and left alone.
    #[cfg(unix)]
    #[test]
    fn harden_state_dir_refuses_a_file() {
        let base = fresh_directory("harden-file");
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("aegis");
        std::fs::write(&file, b"x").unwrap();
        assert!(harden_state_dir(&file).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn harden_state_dir_skips_a_missing_directory() {
        let directory = fresh_directory("harden-missing");
        assert_eq!(
            harden_state_dir(&directory).unwrap(),
            StateDirOutcome::Missing
        );
        assert!(!directory.exists());
    }

    /// Only the state tree is closed: a configured path outside it, like /tmp
    /// or /var/lib, selects nothing.
    #[test]
    fn state_dirs_stop_at_the_aegis_root() {
        let p = std::path::Path::new;
        assert_eq!(
            state_dirs_to_harden(&[p("/var/lib/aegis/certs")]),
            vec![p("/var/lib/aegis/certs"), p("/var/lib/aegis")]
        );
        assert_eq!(
            state_dirs_to_harden(&[p("/var/lib/aegis-agent/buffer"), p("/var/lib/aegis-agent")]),
            vec![p("/var/lib/aegis-agent/buffer"), p("/var/lib/aegis-agent")]
        );
        assert!(state_dirs_to_harden(&[p("/tmp/x"), p("/var/lib"), p("/")]).is_empty());
        assert!(state_dirs_to_harden(&[p("relative/dir")]).is_empty());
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
            assert_eq!(
                uuid::Uuid::parse_str(&persisted).unwrap().get_version_num(),
                4
            );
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

    /// SAC1, SAC5: the bytes are complete and owner-only before the name
    /// appears, and an existing file is never replaced.
    #[test]
    fn publication_is_complete_private_and_never_replaces() {
        let directory = fresh_directory("publish");
        let path = directory.join("host-id");
        // The 0600 checks only prove something if a plain create here would
        // get a wider mode: a restrictive umask (077) makes them pass anyway.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(&directory).unwrap();
            let control = directory.join("control");
            std::fs::File::create(&control).unwrap();
            let mode = std::fs::metadata(&control).unwrap().permissions().mode();
            std::fs::remove_file(&control).unwrap();
            if mode & 0o077 == 0 {
                eprintln!(
                    "umask is restrictive ({:o}): the 0600 checks below prove nothing here",
                    mode & 0o777
                );
            }
        }
        let checked_link = FileOps {
            link: |temporary, target| {
                assert_eq!(std::fs::read(temporary).unwrap(), b"first-id");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = std::fs::metadata(temporary).unwrap().permissions().mode();
                    assert_eq!(mode & 0o777, 0o600);
                }
                assert!(!target.exists());
                std::fs::hard_link(temporary, target)
            },
            ..SYSTEM_FILE_OPS
        };
        let published = publish_new_file(&path, b"first-id", checked_link).unwrap();
        assert_eq!(published, Published::Created);
        assert_eq!(
            publish_new_file(&path, b"second-id", SYSTEM_FILE_OPS).unwrap(),
            Published::AlreadyExists
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"first-id");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(leftovers(&directory), Vec::<String>::new());
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// AC5: a filesystem without hard links still gets its identity, written
    /// in place as before, and an existing file still wins.
    #[cfg(unix)]
    #[test]
    fn publication_falls_back_to_writing_in_place_without_hard_links() {
        let unsupported = FileOps {
            link: |_, _| Err(std::io::Error::from_raw_os_error(libc::EPERM)),
            ..SYSTEM_FILE_OPS
        };
        let directory = fresh_directory("publish-fallback");
        let path = directory.join("host-id");
        assert_eq!(
            publish_new_file(&path, b"fallback-id", unsupported).unwrap(),
            Published::Created
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"fallback-id");
        assert_eq!(
            publish_new_file(&path, b"other-id", unsupported).unwrap(),
            Published::AlreadyExists
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"fallback-id");
        assert_eq!(leftovers(&directory), Vec::<String>::new());
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// Only errnos that mean "no hard links on this filesystem" fall back to
    /// writing in place; any other link failure (a security module's EACCES,
    /// a full disk, an IO error) is returned and creates nothing.
    #[cfg(unix)]
    #[test]
    fn only_an_unsupported_link_falls_back_to_writing_in_place() {
        type Link = fn(&std::path::Path, &std::path::Path) -> std::io::Result<()>;
        let cases: [(i32, Link, bool); 6] = [
            (
                libc::EPERM,
                |_, _| Err(std::io::Error::from_raw_os_error(libc::EPERM)),
                true,
            ),
            (
                libc::EOPNOTSUPP,
                |_, _| Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP)),
                true,
            ),
            (
                libc::ENOSYS,
                |_, _| Err(std::io::Error::from_raw_os_error(libc::ENOSYS)),
                true,
            ),
            (
                libc::EACCES,
                |_, _| Err(std::io::Error::from_raw_os_error(libc::EACCES)),
                false,
            ),
            (
                libc::ENOSPC,
                |_, _| Err(std::io::Error::from_raw_os_error(libc::ENOSPC)),
                false,
            ),
            (
                libc::EIO,
                |_, _| Err(std::io::Error::from_raw_os_error(libc::EIO)),
                false,
            ),
        ];
        for (errno, link, falls_back) in cases {
            let directory = fresh_directory("publish-link-errno");
            let path = directory.join("host-id");
            let outcome = publish_new_file(
                &path,
                b"some-id",
                FileOps {
                    link,
                    ..SYSTEM_FILE_OPS
                },
            );
            if falls_back {
                assert_eq!(outcome.unwrap(), Published::Created, "errno {errno}");
                assert_eq!(std::fs::read(&path).unwrap(), b"some-id", "errno {errno}");
            } else {
                let error = outcome.expect_err("must be returned, not hidden by the fallback");
                assert_eq!(error.raw_os_error(), Some(errno));
                assert!(!path.exists(), "errno {errno}");
            }
            assert_eq!(leftovers(&directory), Vec::<String>::new(), "errno {errno}");
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    /// A failed fsync after the bytes were written: the final file (fallback)
    /// stays, since another agent may already have read and used that id; a
    /// temporary nobody has seen is removed. The error is returned either way.
    #[cfg(unix)]
    #[test]
    fn an_unsynced_final_file_is_kept_and_an_unsynced_temporary_removed() {
        let final_sync_fails = FileOps {
            link: |_, _| Err(std::io::Error::from_raw_os_error(libc::EPERM)),
            sync_file: |path, file| {
                if path.file_name() == Some(std::ffi::OsStr::new("host-id")) {
                    Err(std::io::Error::from_raw_os_error(libc::EIO))
                } else {
                    file.sync_all()
                }
            },
            ..SYSTEM_FILE_OPS
        };
        let directory = fresh_directory("publish-unsynced-final");
        let path = directory.join("host-id");
        let error = publish_new_file(&path, b"written-id", final_sync_fails).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert_eq!(std::fs::read(&path).unwrap(), b"written-id");
        assert_eq!(leftovers(&directory), Vec::<String>::new());
        std::fs::remove_dir_all(directory).unwrap();

        let temporary_sync_fails = FileOps {
            sync_file: |_, _| Err(std::io::Error::from_raw_os_error(libc::EIO)),
            ..SYSTEM_FILE_OPS
        };
        let directory = fresh_directory("publish-unsynced-temporary");
        let path = directory.join("host-id");
        let error = publish_new_file(&path, b"some-id", temporary_sync_fails).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert!(!path.exists());
        assert_eq!(leftovers(&directory), Vec::<String>::new());
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// The loser syncs the directory too before using the winner's id, and a
    /// failed directory fsync after publishing is only a warning: the file is
    /// already there and the next start reads the same id.
    #[test]
    fn directory_sync_covers_the_loser_and_never_fails_a_published_file() {
        static DIRECTORY_SYNCS: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let counting = FileOps {
            sync_dir: |directory| {
                DIRECTORY_SYNCS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                sync_directory(directory)
            },
            ..SYSTEM_FILE_OPS
        };
        let directory = fresh_directory("publish-loser-sync");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("host-id");
        std::fs::write(&path, "winner-id").unwrap();
        assert_eq!(
            publish_new_file(&path, b"loser-id", counting).unwrap(),
            Published::AlreadyExists
        );
        assert_eq!(
            DIRECTORY_SYNCS.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the loser must sync the directory before using the winner's id"
        );
        std::fs::remove_dir_all(directory).unwrap();

        let failing = FileOps {
            sync_dir: |_| Err(std::io::Error::from(std::io::ErrorKind::Other)),
            ..SYSTEM_FILE_OPS
        };
        let directory = fresh_directory("publish-dir-sync-fails");
        let path = directory.join("host-id");
        assert_eq!(
            publish_new_file(&path, b"published-id", failing).unwrap(),
            Published::Created
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"published-id");
        std::fs::remove_file(&path).unwrap();
        let id = read_or_generate_persisted_with(&path, None, failing).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), id);
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// AC3, SAC2, SAC4: a persisted identity that is empty, out of the
    /// DODO_HOST_ID rule, oversized or not UTF-8 stops startup, is left as
    /// it was, and its content never reaches the error message.
    #[test]
    fn corrupt_persisted_identity_fails_without_rotating_or_echoing_it() {
        let cases: [(&str, Vec<u8>); 7] = [
            ("empty", Vec::new()),
            ("blank", b" \n".to_vec()),
            ("space", b"secret value".to_vec()),
            ("slash", b"etc/shadow-line".to_vec()),
            ("long", "x".repeat(129).into_bytes()),
            ("oversized", "y".repeat(1 << 20).into_bytes()),
            ("not-utf8", vec![0xff, 0xfe]),
        ];
        for (case, content) in cases {
            let directory = fresh_directory("host-id-corrupt");
            std::fs::create_dir_all(&directory).unwrap();
            let path = directory.join("host-id");
            std::fs::write(&path, &content).unwrap();
            let error = read_or_generate_persisted(path.to_str().unwrap(), None)
                .expect_err(case)
                .to_string();
            assert_eq!(std::fs::read(&path).unwrap(), content, "{case}");
            assert_eq!(leftovers(&directory), Vec::<String>::new(), "{case}");
            assert!(error.contains(path.to_str().unwrap()), "{case}: {error}");
            assert!(error.contains(HOST_ID_ENV), "{case}: {error}");
            assert!(
                error.contains("this host's previous id"),
                "{case}: a new id would re-enroll as a new host: {error}"
            );
            assert!(!error.contains("secret"), "{case}: {error}");
            assert!(!error.contains("shadow"), "{case}: {error}");
            std::fs::remove_dir_all(directory).unwrap();
        }

        // A directory at the new path (a container bind mount whose source
        // did not exist creates one) says so.
        let directory = fresh_directory("host-id-corrupt");
        let path = directory.join("host-id");
        std::fs::create_dir_all(&path).unwrap();
        let error = read_or_generate_persisted(path.to_str().unwrap(), None)
            .expect_err("directory")
            .to_string();
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        assert!(error.contains("a directory"), "{error}");
        assert!(error.contains("bind mount"), "{error}");
        assert!(error.contains(HOST_ID_ENV), "{error}");
        assert!(path.is_dir());
        assert_eq!(leftovers(&directory), Vec::<String>::new());
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// A file the agent cannot read says whose it is and with which mode:
    /// the usual cause is a manual `sudo aegis-agent` that created it as
    /// root 0600 while the service runs as its own user. Called directly:
    /// tests may run as root, which reads it anyway.
    #[cfg(unix)]
    #[test]
    fn unreadable_identity_names_owner_and_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let directory = fresh_directory("host-id-unreadable");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("host-id");
        std::fs::write(&path, "some-id").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let owner = std::fs::metadata(&path).unwrap().uid();
        let error =
            identity_io_error(&path, std::io::Error::from_raw_os_error(libc::EACCES)).to_string();
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        assert!(error.contains(&format!("uid {owner}")), "{error}");
        assert!(error.contains("mode 0600"), "{error}");
        assert!(error.contains("user the agent runs as"), "{error}");
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// In the in-place fallback, the loser can find the winner's file still
    /// empty. That is not corruption: say so, and never suggest deleting it.
    #[test]
    fn a_still_empty_file_after_losing_the_race_is_not_called_corrupt() {
        let winner_still_writing = FileOps {
            link: |_, target| {
                std::fs::write(target, b"")?;
                Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists))
            },
            ..SYSTEM_FILE_OPS
        };
        let directory = fresh_directory("host-id-still-empty");
        let path = directory.join("host-id");
        let error = read_or_generate_persisted_with(&path, None, winner_still_writing)
            .expect_err("an empty file is not an identity")
            .to_string();
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        assert!(error.contains("another process"), "{error}");
        assert!(!error.contains("delete"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), b"");
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// AC3, SAC3, SAC4: a symlink at the identity path is refused, even
    /// when its target holds a valid id, and the target is never written.
    #[cfg(unix)]
    #[test]
    fn symlinked_identity_is_refused_and_its_target_left_alone() {
        let directory = fresh_directory("host-id-symlink");
        std::fs::create_dir_all(&directory).unwrap();
        let target = directory.join("elsewhere");
        std::fs::write(&target, "valid-looking-id").unwrap();
        let path = directory.join("host-id");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let error = read_or_generate_persisted(path.to_str().unwrap(), None)
            .expect_err("symlink must be refused")
            .to_string();
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        assert!(!error.contains("valid-looking-id"), "{error}");
        assert_eq!(std::fs::read(&target).unwrap(), b"valid-looking-id");
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());

        let missing = directory.join("missing");
        std::fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&missing, &path).unwrap();
        assert!(read_or_generate_persisted(path.to_str().unwrap(), None).is_err());
        assert!(!missing.exists(), "a dangling symlink must not be followed");
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// SAC3 on the write side: a symlink already at the destination, dangling
    /// or not, counts as "already there". It is never followed nor replaced,
    /// with hard links or with the in-place fallback.
    #[cfg(unix)]
    #[test]
    fn publication_never_follows_a_symlink_at_the_destination() {
        let link_refused = FileOps {
            link: |_, _| Err(std::io::Error::from_raw_os_error(libc::EPERM)),
            ..SYSTEM_FILE_OPS
        };
        for (ops, label) in [(SYSTEM_FILE_OPS, "link"), (link_refused, "fallback")] {
            for dangling in [true, false] {
                let case = format!("{label}, dangling: {dangling}");
                let directory = fresh_directory("publish-symlink");
                std::fs::create_dir_all(&directory).unwrap();
                let target = directory.join("target");
                if !dangling {
                    std::fs::write(&target, "untouched").unwrap();
                }
                let path = directory.join("host-id");
                std::os::unix::fs::symlink(&target, &path).unwrap();
                assert_eq!(
                    publish_new_file(&path, b"new-id", ops).unwrap(),
                    Published::AlreadyExists,
                    "{case}"
                );
                if dangling {
                    assert!(!target.exists(), "{case}");
                } else {
                    assert_eq!(std::fs::read(&target).unwrap(), b"untouched", "{case}");
                }
                assert!(
                    std::fs::symlink_metadata(&path)
                        .unwrap()
                        .file_type()
                        .is_symlink(),
                    "{case}"
                );
                let mut rest = leftovers(&directory);
                rest.retain(|name| name != "target");
                assert_eq!(rest, Vec::<String>::new(), "{case}");
                std::fs::remove_dir_all(directory).unwrap();
            }
        }
    }

    /// SAC3: the create-only open never writes through a symlink and never
    /// removes what it did not create.
    #[cfg(unix)]
    #[test]
    fn private_file_creation_refuses_an_existing_symlink() {
        for dangling in [true, false] {
            let directory = fresh_directory("private-symlink");
            std::fs::create_dir_all(&directory).unwrap();
            let target = directory.join("target");
            if !dangling {
                std::fs::write(&target, "untouched").unwrap();
            }
            let path = directory.join("host-id");
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let error =
                write_new_private_file(&path, b"new-id", sync_file, Unsynced::Remove).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
            if dangling {
                assert!(!target.exists());
            } else {
                assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
            }
            assert!(std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink());
            std::fs::remove_dir_all(directory).unwrap();
        }
    }

    /// SAC4: whatever sits at the path, no more than one byte past the limit
    /// is consumed.
    #[test]
    fn identity_reads_stop_one_byte_past_the_limit() {
        struct Endless {
            consumed: usize,
        }
        impl std::io::Read for Endless {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let size = buffer.len().min((1 << 20) - self.consumed);
                buffer[..size].fill(b'y');
                self.consumed += size;
                Ok(size)
            }
        }
        let mut reader = Endless { consumed: 0 };
        let bytes = read_bounded(&mut reader).unwrap();
        assert_eq!(bytes.len() as u64, MAX_IDENTITY_FILE_BYTES + 1);
        assert!(reader.consumed as u64 <= MAX_IDENTITY_FILE_BYTES + 1);
    }

    /// A FIFO (or a device) at the identity path is refused at once instead
    /// of blocking the open forever, at boot or in the CPU collector.
    #[cfg(unix)]
    #[test]
    fn identity_path_that_is_not_a_regular_file_is_refused_without_blocking() {
        use std::os::unix::fs::FileTypeExt;
        let directory = fresh_directory("host-id-fifo");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("host-id");
        let made = {
            let _fork = crate::fork_lock();
            std::process::Command::new("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
        };
        assert!(made.success());
        let (sender, receiver) = std::sync::mpsc::channel();
        let reader_path = path.clone();
        std::thread::spawn(move || {
            let outcome = read_or_generate_persisted(reader_path.to_str().unwrap(), None)
                .map_err(|error| error.to_string());
            let _ = sender.send(outcome);
        });
        let Ok(outcome) = receiver.recv_timeout(std::time::Duration::from_secs(5)) else {
            // Release the stuck open (a writer arrives) before failing.
            let _ = std::fs::OpenOptions::new().write(true).open(&path);
            panic!("opening a FIFO at the identity path blocked for 5 s");
        };
        let error = outcome.expect_err("a FIFO is not an identity");
        assert!(error.contains("not a regular file"), "{error}");
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_fifo());
        std::fs::remove_dir_all(directory).unwrap();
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
            // Only the spawns fork; the children run without the lock.
            let fork = crate::fork_lock();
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
            drop(fork);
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

    /// HU301: an identity resolved from the persisted `host-id` in
    /// `directory`, with no machine-id there.
    fn booted_from(directory: &std::path::Path) -> HostIdentity {
        std::fs::create_dir_all(directory).unwrap();
        let path = directory.join("host-id");
        std::fs::write(&path, "boot-host-id\n").unwrap();
        let boot = resolve_identity_from_paths(
            None,
            [directory.join("machine-id"), directory.join("dbus-id")],
            path.to_str().unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(boot.id(), "boot-host-id");
        assert_eq!(boot.source(), &HostIdentitySource::Persisted(path));
        boot
    }

    /// HU301 D1: the cell keeps the identity of the boot, keeps no failure,
    /// and checks nothing before it resolved one.
    #[test]
    fn the_identity_cell_resolves_once_and_keeps_no_failure() {
        let root = fresh_directory("cell");
        let cell = IdentityCell::new(IdentitySources::under(&root, None));
        let state = root.join("var/lib/aegis/host-id");
        assert_eq!(cell.verify().unwrap(), HostIdentityCheck::NotVerified);
        assert!(!root.exists(), "nothing is generated before the boot");
        std::fs::create_dir_all(&state).unwrap();
        assert!(
            cell.get().is_err(),
            "a directory at the host-id fails the boot"
        );
        std::fs::remove_dir(&state).unwrap();
        std::fs::write(&state, "boot-host-id\n").unwrap();
        assert_eq!(cell.get().unwrap().id(), "boot-host-id");
        std::fs::remove_file(&state).unwrap();
        for _ in 0..10 {
            assert_eq!(cell.get().unwrap().id(), "boot-host-id");
        }
        assert!(!state.exists(), "no identity is written after the boot");
        assert_eq!(cell.verify().unwrap(), HostIdentityCheck::Restored);
        assert_eq!(std::fs::read_to_string(&state).unwrap(), "boot-host-id");
        std::fs::remove_dir_all(root).unwrap();
    }

    /// HU301: another process publishes another identity between the read
    /// of the check and its publication. It is reported as different and
    /// left as it is.
    #[test]
    fn a_host_id_published_by_another_process_during_the_check_is_left_alone() {
        let another = FileOps {
            link: |from, to| {
                std::fs::write(to, "other-host-id\n")?;
                std::fs::hard_link(from, to)
            },
            ..SYSTEM_FILE_OPS
        };
        let directory = fresh_directory("check-race");
        let boot = booted_from(&directory);
        let path = directory.join("host-id");
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            check_host_identity(&boot, another).unwrap(),
            HostIdentityCheck::Different
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "other-host-id\n");
        assert_eq!(leftovers(&directory), Vec::<String>::new());
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// HU301 AC5: an identity pinned by `DODO_HOST_ID` has nothing on disk
    /// to check, and the check touches nothing.
    #[test]
    fn a_pinned_identity_is_not_verified() {
        let directory = fresh_directory("check-pinned");
        let path = directory.join("host-id");
        let boot = resolve_identity_from_paths(
            Some("pinned-host"),
            [directory.join("machine-id"), directory.join("dbus-id")],
            path.to_str().unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(boot.id(), "pinned-host");
        assert_eq!(boot.source(), &HostIdentitySource::Override);
        assert_eq!(
            verify_host_identity_at(&boot).unwrap(),
            HostIdentityCheck::NotVerified
        );
        assert!(!directory.exists());
    }

    /// HU301 SAC3: a symlink at the `host-id`, dangling or not, whether it
    /// was there before the check or planted between its read and the
    /// publication, is never followed nor replaced, and nothing is
    /// reported as restored.
    #[cfg(unix)]
    #[test]
    fn the_check_never_follows_a_symlink_at_the_host_id() {
        let planted = FileOps {
            link: |from, to| {
                std::os::unix::fs::symlink(to.with_file_name("target"), to)?;
                std::fs::hard_link(from, to)
            },
            ..SYSTEM_FILE_OPS
        };
        for (ops, when) in [(SYSTEM_FILE_OPS, "before"), (planted, "during")] {
            for dangling in [true, false] {
                let case = format!("planted {when} the check, dangling: {dangling}");
                let directory = fresh_directory("check-symlink");
                let boot = booted_from(&directory);
                let path = directory.join("host-id");
                std::fs::remove_file(&path).unwrap();
                let target = directory.join("target");
                if !dangling {
                    std::fs::write(&target, "untouched").unwrap();
                }
                if when == "before" {
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                }
                assert_eq!(
                    check_host_identity(&boot, ops).unwrap(),
                    HostIdentityCheck::Invalid,
                    "{case}"
                );
                if dangling {
                    assert!(!target.exists(), "{case}");
                } else {
                    assert_eq!(std::fs::read(&target).unwrap(), b"untouched", "{case}");
                }
                assert!(
                    std::fs::symlink_metadata(&path)
                        .unwrap()
                        .file_type()
                        .is_symlink(),
                    "{case}"
                );
                let mut rest = leftovers(&directory);
                rest.retain(|name| name != "target");
                assert_eq!(rest, Vec::<String>::new(), "{case}");
                std::fs::remove_dir_all(directory).unwrap();
            }
        }
    }

    /// HU301 SAC4: the message of every divergence says what was found, and
    /// never the path (a field of the WARN), the boot identity nor what the
    /// file holds.
    #[test]
    fn identity_warnings_carry_neither_the_identity_nor_the_file() {
        let directory = fresh_directory("check-warning");
        let persisted = booted_from(&directory);
        let path = directory.join("host-id");
        let system = directory.join("machine-id");
        std::fs::write(&system, "boot-machine-id\n").unwrap();
        let from_system = resolve_identity_from_paths(
            None,
            [system.clone(), directory.join("dbus-id")],
            path.to_str().unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(from_system.id(), "boot-machine-id");
        fn expect(
            boot: &HostIdentity,
            file: &std::path::Path,
            expected: HostIdentityCheck,
            kind: &str,
        ) {
            let content = std::fs::read_to_string(file).unwrap_or_default();
            let check = check_host_identity(boot, SYSTEM_FILE_OPS).unwrap();
            assert_eq!(check, expected, "{kind}");
            let warning = host_identity_warning(boot, check).unwrap();
            assert!(!warning.contains(file.to_str().unwrap()), "{warning}");
            assert!(warning.contains(kind), "{warning}");
            assert!(!warning.contains(boot.id()), "{warning}");
            if !content.trim().is_empty() {
                assert!(!warning.contains(content.trim()), "{warning}");
            }
        }
        std::fs::remove_file(&path).unwrap();
        expect(&persisted, &path, HostIdentityCheck::Restored, "restored");
        std::fs::write(&path, "other-host-id").unwrap();
        expect(&persisted, &path, HostIdentityCheck::Different, "different");
        std::fs::write(&path, "secret value 42").unwrap();
        expect(
            &persisted,
            &path,
            HostIdentityCheck::Invalid,
            "not a valid identity",
        );
        std::fs::write(&system, "other-machine").unwrap();
        expect(
            &from_system,
            &system,
            HostIdentityCheck::Different,
            "different",
        );
        std::fs::write(&system, " \n").unwrap();
        expect(&from_system, &system, HostIdentityCheck::Missing, "missing");
        std::fs::remove_file(&system).unwrap();
        expect(&from_system, &system, HostIdentityCheck::Missing, "missing");
        for check in [HostIdentityCheck::Unchanged, HostIdentityCheck::NotVerified] {
            assert_eq!(host_identity_warning(&persisted, check), None);
            assert_eq!(host_identity_warning(&from_system, check), None);
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// HU301 D4, SAC4: a divergence logs one WARN, with the path as a field
    /// and neither the identity nor what the file holds.
    #[test]
    fn the_check_logs_one_warn_with_the_path_as_a_field() {
        let directory = fresh_directory("check-log");
        let boot = booted_from(&directory);
        let path = directory.join("host-id");
        let field = format!("path={}", path.display());
        for expected in [HostIdentityCheck::Restored, HostIdentityCheck::Different] {
            if expected == HostIdentityCheck::Restored {
                std::fs::remove_file(&path).unwrap();
            } else {
                std::fs::write(&path, "other-host-id\n").unwrap();
            }
            let (logs, _guard) = crate::test_logs::capture();
            assert_eq!(verify_host_identity_at(&boot).unwrap(), expected);
            let warns = logs.agent_at("WARN");
            assert_eq!(warns.len(), 1, "{expected:?}: {warns:?}");
            assert!(warns[0].contains(&field), "{warns:?}");
            let named = warns[0].matches(path.to_str().unwrap()).count();
            assert_eq!(named, 1, "the path only in its field: {warns:?}");
            assert!(!warns[0].contains(boot.id()), "{warns:?}");
            assert!(!warns[0].contains("other-host-id"), "{warns:?}");
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// HU301 SAC4: the Debug of an identity shows where it came from, never
    /// the identity.
    #[test]
    fn the_debug_of_an_identity_never_shows_it() {
        let directory = fresh_directory("check-debug");
        let boot = booted_from(&directory);
        let shown = format!("{boot:?}");
        assert!(!shown.contains(boot.id()), "{shown}");
        assert!(shown.contains("Persisted"), "{shown}");
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// HU301: a source that comes before the one of the boot appears while
    /// the agent runs (a machine-id written after an agent that started
    /// from its host-id). The process keeps its identity, nothing is
    /// written, and one WARN, with the path of that source, says that the
    /// next start uses another identity.
    #[test]
    fn a_source_that_comes_first_and_appears_is_reported() {
        let directory = fresh_directory("check-superseded");
        let boot = booted_from(&directory);
        let machine_id = directory.join("machine-id");
        let dbus = directory.join("dbus-id");
        std::fs::write(&machine_id, "boot-host-id\n").unwrap();
        assert_eq!(
            check_host_identity(&boot, SYSTEM_FILE_OPS).unwrap(),
            HostIdentityCheck::Unchanged,
            "the same identity: the next start keeps it"
        );
        std::fs::write(&machine_id, "new-machine\n").unwrap();
        let (logs, _guard) = crate::test_logs::capture();
        assert_eq!(
            verify_host_identity_at(&boot).unwrap(),
            HostIdentityCheck::Superseded
        );
        let warns = logs.agent_at("WARN");
        assert_eq!(warns.len(), 1, "{warns:?}");
        let field = format!("path={}", machine_id.display());
        assert!(warns[0].contains(&field), "{warns:?}");
        assert!(!warns[0].contains("new-machine"), "{warns:?}");
        assert!(!warns[0].contains(boot.id()), "{warns:?}");
        assert_eq!(
            std::fs::read_to_string(&machine_id).unwrap(),
            "new-machine\n"
        );
        let state = std::fs::read_to_string(directory.join("host-id")).unwrap();
        assert_eq!(state, "boot-host-id\n");
        // From the second machine-id, when the first one appears.
        std::fs::remove_file(&machine_id).unwrap();
        std::fs::write(&dbus, "dbus-machine\n").unwrap();
        let from_dbus = resolve_identity_from_paths(
            None,
            [machine_id.clone(), dbus.clone()],
            directory.join("host-id").to_str().unwrap(),
            None,
        )
        .unwrap();
        assert_eq!(
            check_host_identity(&from_dbus, SYSTEM_FILE_OPS).unwrap(),
            HostIdentityCheck::Unchanged
        );
        std::fs::write(&machine_id, "first-machine\n").unwrap();
        assert_eq!(
            check_host_identity(&from_dbus, SYSTEM_FILE_OPS).unwrap(),
            HostIdentityCheck::Superseded
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// HU301: content that is not an identity is invalid; a file the agent's
    /// user may not read is unreadable; any other failed read (EMFILE, EIO,
    /// a path under a file) is an error of this pass, which the next pass
    /// tries again.
    #[test]
    fn a_failed_read_is_invalid_unreadable_or_an_error_of_this_pass() {
        let directory = fresh_directory("check-kinds");
        let boot = booted_from(&directory);
        let path = directory.join("host-id");
        for content in [&b"not an id\n"[..], &[0xff, 0xfe], b""] {
            std::fs::write(&path, content).unwrap();
            assert_eq!(
                check_host_identity(&boot, SYSTEM_FILE_OPS).unwrap(),
                HostIdentityCheck::Invalid,
                "{content:?}"
            );
        }
        let denied = PlatformError::Io(std::io::ErrorKind::PermissionDenied.into());
        assert_eq!(
            persisted_read_failure(denied).unwrap(),
            HostIdentityCheck::Unreadable
        );
        let transient = PlatformError::Io(std::io::Error::from_raw_os_error(libc::EMFILE));
        assert!(persisted_read_failure(transient).is_err());
        std::fs::remove_dir_all(&directory).unwrap();
        std::fs::write(&directory, "a file where the directory was").unwrap();
        assert!(check_host_identity(&boot, SYSTEM_FILE_OPS).is_err());
        std::fs::remove_file(&directory).unwrap();
    }

    /// HU301: the check of a machine-id reads at most a few hundred bytes of
    /// a regular file. A FIFO or a device there (`/dev/zero`) neither blocks
    /// the pass nor fills the memory. A symbolic link is followed, as at
    /// boot: `/var/lib/dbus/machine-id` is often one to `/etc/machine-id`.
    #[cfg(unix)]
    #[test]
    fn the_check_of_a_machine_id_reads_only_a_small_regular_file() {
        let directory = fresh_directory("check-machine-id");
        std::fs::create_dir_all(&directory).unwrap();
        let machine_id = directory.join("machine-id");
        let real = directory.join("real-id");
        std::fs::write(&real, "boot-machine\n").unwrap();
        std::os::unix::fs::symlink(&real, &machine_id).unwrap();
        let boot = resolve_identity_from_paths(
            None,
            [machine_id.clone(), directory.join("dbus-id")],
            directory.join("host-id").to_str().unwrap(),
            None,
        )
        .unwrap();
        let check = |boot: &HostIdentity| {
            let (sender, receiver) = std::sync::mpsc::channel();
            let boot = boot.clone();
            std::thread::spawn(move || {
                let _ = sender.send(check_host_identity(&boot, SYSTEM_FILE_OPS).ok());
            });
            receiver.recv_timeout(std::time::Duration::from_secs(5))
        };
        assert_eq!(check(&boot), Ok(Some(HostIdentityCheck::Unchanged)));
        std::fs::remove_file(&machine_id).unwrap();
        std::os::unix::fs::symlink("/dev/null", &machine_id).unwrap();
        assert_eq!(check(&boot), Ok(Some(HostIdentityCheck::Invalid)));
        std::fs::remove_file(&machine_id).unwrap();
        std::fs::write(&machine_id, "x".repeat(4096)).unwrap();
        assert_eq!(check(&boot), Ok(Some(HostIdentityCheck::Invalid)));
        std::fs::remove_file(&machine_id).unwrap();
        let fifo = std::ffi::CString::new(machine_id.to_str().unwrap());
        let fifo = fifo.unwrap();
        // SAFETY: a valid C string, and mkfifo only creates the node.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let outcome = check(&boot);
        if outcome.is_err() {
            // Release the stuck open (a writer arrives) before failing.
            let _ = std::fs::OpenOptions::new().write(true).open(&machine_id);
        }
        assert_eq!(outcome, Ok(Some(HostIdentityCheck::Invalid)), "a FIFO");
        std::fs::remove_dir_all(directory).unwrap();
    }

    /// HU301 SAC5: a check that cannot restore the file (read-only state
    /// directory, disk full) is an error that names the path, and leaves
    /// nothing behind.
    #[test]
    fn a_check_that_cannot_restore_the_host_id_is_an_error() {
        let read_only = FileOps {
            link: |_, _| Err(std::io::Error::from_raw_os_error(libc::EROFS)),
            ..SYSTEM_FILE_OPS
        };
        let directory = fresh_directory("check-read-only");
        let boot = booted_from(&directory);
        let path = directory.join("host-id");
        std::fs::remove_file(&path).unwrap();
        let error = check_host_identity(&boot, read_only)
            .expect_err("nothing was restored")
            .to_string();
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        assert!(!error.contains(boot.id()), "{error}");
        assert!(!path.exists());
        assert_eq!(leftovers(&directory), Vec::<String>::new());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
