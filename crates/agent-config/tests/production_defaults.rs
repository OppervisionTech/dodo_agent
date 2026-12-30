//! HU-agent-producao T15 / SAC2: nothing reaches staging by omission.
//!
//! The production pair is the only default, in the binary and in `get.sh`, and
//! the staging hosts appear only in the `get.sh` pair table and in tests. The
//! staging default (B1) was born from one default forgotten in one of four
//! places; this test reads all of them.

use std::path::{Path, PathBuf};

const PRODUCTION_GRPC: &str = "ingest.dodo.oppervision.com.br:443";
const PRODUCTION_ENROLLMENT: &str = "https://api.dodo.oppervision.com.br/v1/enroll";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn get_sh() -> String {
    std::fs::read_to_string(repo_root().join("get.sh")).expect("read get.sh")
}

/// Value of `readonly NAME="value"` in `get.sh`.
fn readonly_value(script: &str, name: &str) -> String {
    let prefix = format!("readonly {name}=\"");
    let line = script
        .lines()
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("get.sh: no `readonly {name}`"));
    line[prefix.len()..]
        .strip_suffix('"')
        .unwrap_or_else(|| panic!("get.sh: `{name}` is not a quoted value"))
        .to_string()
}

fn is_staging_host(line: &str) -> bool {
    line.contains("stg.dodo") || line.contains("dodo-stg")
}

#[test]
fn binary_defaults_are_the_production_pair() {
    let config = agent_config::LocalAgentConfig::default();
    assert_eq!(config.endpoint.address, PRODUCTION_GRPC);
    assert_eq!(config.enrollment_endpoint, PRODUCTION_ENROLLMENT);
    assert_eq!(agent_config::PRODUCTION_GRPC_ENDPOINT, PRODUCTION_GRPC);
    assert_eq!(
        agent_config::PRODUCTION_ENROLLMENT_ENDPOINT,
        PRODUCTION_ENROLLMENT
    );

    // A config file with settings but without the endpoint keys falls back
    // to the same pair.
    let parsed =
        agent_config::loader::parse_yaml("config_pull_interval_seconds: 60\n").expect("parse yaml");
    assert_eq!(parsed.endpoint.address, PRODUCTION_GRPC);
    assert_eq!(parsed.enrollment_endpoint, PRODUCTION_ENROLLMENT);
}

#[test]
fn installer_defaults_match_the_binary() {
    let script = get_sh();
    assert_eq!(
        readonly_value(&script, "PRODUCTION_GRPC_ENDPOINT"),
        PRODUCTION_GRPC
    );
    assert_eq!(
        readonly_value(&script, "PRODUCTION_ENROLLMENT_ENDPOINT"),
        PRODUCTION_ENROLLMENT
    );
    assert_eq!(
        readonly_value(&script, "DEFAULT_GRPC_ENDPOINT"),
        "${PRODUCTION_GRPC_ENDPOINT}"
    );
    assert_eq!(
        readonly_value(&script, "DEFAULT_ENROLLMENT_ENDPOINT"),
        "${PRODUCTION_ENROLLMENT_ENDPOINT}"
    );
}

/// Directories whose names are skipped anywhere in the tree: build output,
/// VCS data, tests and their fixtures (which name staging on purpose), and
/// the story files (history).
const SKIPPED_DIRS: &[&str] = &[
    ".git",
    "target",
    "tests",
    "fixtures",
    "stories",
    "coverage",
    "node_modules",
    "__pycache__",
];

fn scan(dir: &Path, offenders: &mut Vec<String>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let kind = entry.file_type().expect("file type");
        if kind.is_dir() {
            if !SKIPPED_DIRS.contains(&name.as_ref()) {
                scan(&path, offenders);
            }
            continue;
        }
        // CHANGELOG is generated from commit messages (history).
        if !kind.is_file() || name == "CHANGELOG.md" {
            continue;
        }
        let small = entry.metadata().is_ok_and(|m| m.len() <= 2 * 1024 * 1024);
        if !small {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue; // not UTF-8: binaries
        };
        let is_get_sh = path.canonicalize().ok() == repo_root().join("get.sh").canonicalize().ok();
        for (number, line) in text.lines().enumerate() {
            if !is_staging_host(line) {
                continue;
            }
            // The only allowed place: the staging entry of the pair table.
            if is_get_sh && line.starts_with("readonly STAGING_") {
                continue;
            }
            offenders.push(format!("{}:{}: {line}", path.display(), number + 1));
        }
    }
}

#[test]
fn staging_hosts_only_in_the_pair_table_and_tests() {
    let mut offenders = Vec::new();
    scan(&repo_root(), &mut offenders);
    assert!(
        offenders.is_empty(),
        "staging host outside the get.sh pair table and the tests:\n{}",
        offenders.join("\n")
    );

    // The pair table itself still has the staging opt-in.
    let script = get_sh();
    let staging: Vec<&str> = script.lines().filter(|l| is_staging_host(l)).collect();
    assert_eq!(staging.len(), 2, "{staging:?}");
}
