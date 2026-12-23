//! YAML edge cases must parse like the parser in use before HU279
//! (`serde_yaml` 0.9.34), so a config that loads today keeps loading after
//! the upgrade (T4: the agent must not stop starting on a hand-edited file).
//!
//! `fixtures/compat-cases.json` was recorded with `serde_yaml` 0.9.34 by a
//! recorder kept out of the repo (`serde_yaml` must stay out of `Cargo.lock`).
//! `expected: null` means `serde_yaml` rejected the input.

use serde_json::Value;

/// Inputs on which the new parser is deliberately allowed to differ.
const ACCEPTED_DIVERGENCES: &[(&str, &str)] = &[
    (
        "int_tag_on_quoted",
        "`!!int \"5000\"` is accepted as 5000; serde_yaml rejected it",
    ),
    (
        "interval_null",
        "an empty interval_seconds is the collector's default (HU286 D1); the u32 field rejected it",
    ),
];

fn parse(yaml: &str) -> Result<Value, String> {
    agent_config::loader::parse_yaml(yaml)
        .map(|config| {
            let mut value = serde_json::to_value(&config).expect("config to json");
            value.sort_all_objects();
            value
        })
        .map_err(|e| e.to_string())
}

#[test]
fn edge_cases_parse_like_serde_yaml() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/compat-cases.json"
    );
    let cases: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(path).expect("read cases"))
            .expect("cases json");
    assert!(cases.len() >= 90, "fixture lost cases: {}", cases.len());

    let mut failures = Vec::new();
    for case in &cases {
        let name = case["name"].as_str().expect("name");
        let yaml = case["yaml"].as_str().expect("yaml");
        let actual = parse(yaml);
        if ACCEPTED_DIVERGENCES.iter().any(|(n, _)| *n == name) {
            assert!(actual.is_ok(), "{name}: {actual:?}");
            continue;
        }
        match (&case["expected"], &actual) {
            (Value::Null, Err(_)) => {}
            (expected, Ok(value)) if expected == value => {}
            (Value::Null, Ok(_)) => failures.push(format!("{name}: accepted, serde_yaml rejected")),
            (_, Err(e)) => failures.push(format!("{name}: rejected, serde_yaml accepted ({e})")),
            (_, Ok(_)) => failures.push(format!("{name}: parsed to a different config")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn parse_errors_do_not_echo_neighbouring_lines() {
    // A type error next to a secret must not copy the secret into the error,
    // which is printed on startup and logged on every hot-reload attempt.
    let yaml = "collectors:\n  - name: db\n    interval_seconds: 10\n    parameters:\n      dsn: \"postgresql://monitor:not-a-real-secret@db:5432/app\"\n      timeout: [5]\n";
    let error = parse(yaml).expect_err("type error");
    assert!(!error.contains("not-a-real-secret"), "{error}");
    assert!(
        error.contains("line"),
        "error should still locate the problem: {error}"
    );
}
