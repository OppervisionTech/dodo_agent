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
