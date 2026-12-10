//! Reference test for the YAML parser (HU279, D4/AC2).
//!
//! The JSON fixtures were recorded with the parser in use before the switch
//! (`serde_yaml` 0.9.34). Any parser must turn the same YAML into exactly the
//! same configuration. The comparison goes through `serde_json::Value`, whose
//! equality ignores object key order, so `HashMap` iteration order does not
//! matter (with or without serde_json's `preserve_order`).
//!
//! Re-record (only when a config file changes on purpose):
//! `UPDATE_FIXTURES=1 cargo test -p agent-config --test parse_reference`

use std::path::PathBuf;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn check(yaml: PathBuf, fixture: &str) {
    let contents = std::fs::read_to_string(&yaml).expect("read yaml");
    let config = agent_config::loader::parse_yaml(&contents).expect("parse yaml");
    let mut actual = serde_json::to_value(&config).expect("config to json");
    actual.sort_all_objects();
    let fixture_path = manifest_dir().join("tests/fixtures").join(fixture);

    if std::env::var("UPDATE_FIXTURES").as_deref() == Ok("1") {
        let pretty = serde_json::to_string_pretty(&actual).expect("pretty json");
        std::fs::write(&fixture_path, pretty + "\n").expect("write fixture");
        return;
    }

    let expected: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&fixture_path).expect("read fixture"))
            .expect("fixture json");
    assert_eq!(
        actual,
        expected,
        "{} differs from {fixture}",
        yaml.display()
    );
}

#[test]
fn production_config_parses_like_the_reference() {
    check(manifest_dir().join("../../config/agent.yaml"), "agent.json");
}

#[test]
fn dev_config_parses_like_the_reference() {
    check(
        manifest_dir().join("../../config/agent-dev.yaml"),
        "agent-dev.json",
    );
}

#[test]
fn staging_config_parses_like_the_reference() {
    check(
        manifest_dir().join("tests/fixtures/staging-agent.yaml"),
        "staging-agent.json",
    );
}

/// Configs written by the installers and the Helm chart (rendered with the
/// example hosts; recorded with serde_yaml 0.9.34 like the files above).
#[test]
fn installer_and_helm_configs_parse_like_the_reference() {
    for name in [
        "getsh-server",
        "getsh-dev",
        "install-sh",
        "helm-default",
        "helm-logs",
    ] {
        check(
            manifest_dir().join(format!("tests/fixtures/{name}.yaml")),
            &format!("{name}.json"),
        );
    }
}

#[test]
fn invalid_yaml_is_a_parse_error() {
    let result = agent_config::loader::parse_yaml("collectors: [name: cpu\n  enabled: true");
    assert!(
        matches!(result, Err(agent_config::ConfigError::Yaml(_))),
        "{result:?}"
    );
}

/// HU286 D2: every interval the repo configs, the installers, the Helm chart
/// and the staging ConfigMap declare is inside its collector's range, so
/// honoring the intervals never stops one of them from starting.
#[test]
fn known_configs_declare_intervals_inside_the_ranges() {
    let files = [
        manifest_dir().join("../../config/agent.yaml"),
        manifest_dir().join("../../config/agent-dev.yaml"),
        manifest_dir().join("tests/fixtures/staging-agent.yaml"),
        manifest_dir().join("tests/fixtures/getsh-server.yaml"),
        manifest_dir().join("tests/fixtures/getsh-dev.yaml"),
        manifest_dir().join("tests/fixtures/install-sh.yaml"),
        manifest_dir().join("tests/fixtures/helm-default.yaml"),
        manifest_dir().join("tests/fixtures/helm-logs.yaml"),
    ];
    for file in files {
        let contents = std::fs::read_to_string(&file).expect("read yaml");
        let parsed = agent_config::loader::parse_yaml(&contents).expect("parse yaml");
        // Only the collectors: other sections of some fixtures (plaintext
        // upstream in the Helm examples) are not valid on their own.
        let mut all_enabled = parsed.collectors.clone();
        for entry in &mut all_enabled {
            entry.enabled = true;
        }
        for collectors in [parsed.collectors, all_enabled] {
            let config = agent_config::LocalAgentConfig {
                collectors,
                ..Default::default()
            };
            if let Err(e) = agent_config::loader::validate(&config) {
                panic!("{}: {e}", file.display());
            }
        }
    }
}
