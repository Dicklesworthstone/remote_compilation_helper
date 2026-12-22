//! README regression tests.
//!
//! Bead reference: bd-1gu1 (Tests: README quick-install + diagram presence)

use std::path::PathBuf;

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir.parent().unwrap_or(&manifest_dir).to_path_buf()
}

#[test]
fn readme_contains_quick_install_and_diagram() {
    let readme_path = repo_root().join("README.md");
    let readme = std::fs::read_to_string(&readme_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", readme_path.display()));

    let required = [
        (
            "easy_mode_curl_one_liner",
            r#"curl -fsSL "https://raw.githubusercontent.com/Dicklesworthstone/remote_compilation_helper/main/install.sh?$(date +%s)" | bash -s -- --easy-mode"#,
        ),
        ("rch_diagram_webp_reference", "rch_diagram.webp"),
    ];

    let mut missing = Vec::new();
    for (name, snippet) in required {
        if !readme.contains(snippet) {
            missing.push(format!("{name} (expected to contain: {snippet})"));
        }
    }

    assert!(
        missing.is_empty(),
        "README regression: missing snippet(s) in {}: {}",
        readme_path.display(),
        missing.join("; ")
    );
}

/// Someone who copies the example must get the defaults it documents. Settings
/// that change something belong in it as comments (bd-y0jg3).
#[test]
fn readme_config_example_states_the_defaults() {
    fn compare(path: &str, shown: &toml::Value, default: Option<&serde_json::Value>) {
        match shown {
            toml::Value::Table(table) => {
                for (key, value) in table {
                    let default = default.and_then(|default| default.get(key));
                    compare(&format!("{path}.{key}"), value, default);
                }
            }
            value => assert_eq!(
                Some(&serde_json::to_value(value).unwrap()),
                default,
                "the README example sets {path} to something else than the default"
            ),
        }
    }
    let readme = std::fs::read_to_string(repo_root().join("README.md")).unwrap();
    let (_, example) = readme
        .split_once("### Minimal Example\n\n```toml\n")
        .unwrap();
    let (example, _) = example.split_once("\n```\n").unwrap();
    let example: toml::Value = toml::from_str(example).unwrap();
    let default = serde_json::to_value(rch_common::RchConfig::default()).unwrap();
    compare("config", &example, Some(&default));
}
