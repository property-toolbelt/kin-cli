//! The Claude Desktop extension manifest (`packaging/mcpb/manifest.json`)
//! against the binary it packages, so a release cannot ship a manifest that
//! names a tool or a version the binary does not have. The release workflow
//! validates the schema with the `mcpb` CLI.

use std::process::Command;

use serde_json::{json, Value};

fn manifest() -> Value {
    let path = format!(
        "{}/packaging/mcpb/manifest.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn the_manifest_version_is_the_crate_version() {
    assert_eq!(manifest()["version"], env!("CARGO_PKG_VERSION"));
}

/// AGENTS.md names the spec's tag; a pin bump that forgets it leaves agents
/// reading the wrong spec.
#[test]
fn agents_md_names_the_pinned_cli_common_tag() {
    let root = env!("CARGO_MANIFEST_DIR");
    let cargo = std::fs::read_to_string(format!("{root}/Cargo.toml")).unwrap();
    let tag = cargo
        .lines()
        .find(|l| l.starts_with("pk-cli-core"))
        .and_then(|l| l.split("tag = \"").nth(1))
        .and_then(|rest| rest.split('"').next())
        .expect("pk-cli-core is pinned to a tag");
    let agents = std::fs::read_to_string(format!("{root}/AGENTS.md")).unwrap();
    assert!(
        agents.contains(&format!("**{tag}**")),
        "AGENTS.md does not name {tag}"
    );
}

#[test]
fn the_manifest_lists_exactly_the_served_tools() {
    let listed: Vec<String> = manifest()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    let home = std::env::temp_dir().join(format!("kin-packaging-test-{}", std::process::id()));
    let out = Command::new(env!("CARGO_BIN_EXE_kin"))
        .args(["mcp", "--list-tools"])
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &home)
        .output()
        .unwrap();
    assert!(out.status.success());
    let served: Vec<String> = serde_json::from_slice::<Value>(&out.stdout).unwrap()["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(listed, served);
}

/// The extension asks for one setting, the kin profile, and passes it as
/// `--profile`: every tool call needs one (there is no default), and a profile
/// name is no credential. Nothing secret goes in: a token expires, so it would not
/// last in a settings form, and the password never reaches a tool. The binary
/// reads what `kin --profile <NAME> auth login` stored.
#[test]
fn every_platform_runs_mcp_for_the_configured_profile_with_no_credential() {
    let m = manifest();
    let settings = m["user_config"].as_object().expect("user_config");
    assert_eq!(
        settings.keys().collect::<Vec<_>>(),
        ["profile"],
        "the profile is the only setting"
    );
    assert_eq!(settings["profile"]["type"], "string");
    assert_eq!(settings["profile"]["required"], true);
    let config = &m["server"]["mcp_config"];
    let mut configs = vec![config.clone()];
    for os in ["win32", "linux"] {
        configs.push(config["platform_overrides"][os].clone());
    }
    for c in &configs {
        assert_eq!(
            c["args"],
            json!(["mcp", "--profile", "${user_config.profile}"]),
            "{c}"
        );
        assert!(
            c["command"]
                .as_str()
                .unwrap()
                .starts_with("${__dirname}/server/"),
            "{c}"
        );
        assert!(c.get("env").is_none(), "{c}");
    }
    let text = m["long_description"].as_str().unwrap();
    assert!(text.contains("kin --profile <NAME> auth login"), "{text}");
    assert!(text.contains("kin profiles add <NAME>"), "{text}");
}
