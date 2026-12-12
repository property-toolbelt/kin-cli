//! Black-box tests of the binary's surface. None of them reaches the
//! keychain or the network: each case either renders help/info or is refused
//! by argument checks that run before any credential read (SPEC §1.5). The
//! config directory and the home directory (where the vault lives) are a temp
//! dir, never the developer's, and the vault's keychain service is a test one.

use assert_cmd::Command;
use predicates::prelude::*;

fn kin(config_home: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("kin").unwrap();
    cmd.env("XDG_CONFIG_HOME", config_home)
        .env("HOME", config_home)
        .env("KIN_KEYCHAIN_SERVICE", "piekstra.kin.cli-surface-test")
        .env_remove("KIN_PASSWORD")
        .env_remove("NO_COLOR");
    cmd
}

/// A fresh config dir per call. The counter, not the clock, makes it
/// unique: parallel tests read the same microsecond often enough on macOS,
/// and a shared dir would hand one test another's `username` — and with it
/// a keychain read and a request to Kin.
fn tmp() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kin-cli-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn every_command_renders_help() {
    let home = tmp();
    for args in [
        vec!["--help"],
        vec!["auth", "--help"],
        vec!["auth", "login", "--help"],
        vec!["auth", "status", "--help"],
        vec!["auth", "logout", "--help"],
        vec!["auth", "set-credential", "--help"],
        vec!["auth", "reset", "--help"],
        vec!["profiles", "--help"],
        vec!["profiles", "add", "--help"],
        vec!["profiles", "adopt", "--help"],
        vec!["config", "--help"],
        vec!["config", "set", "--help"],
        vec!["policies", "--help"],
        vec!["policies", "list", "--help"],
        vec!["policies", "get", "--help"],
        vec!["documents", "--help"],
        vec!["documents", "list", "--help"],
        vec!["documents", "download", "--help"],
        vec!["payments", "--help"],
        vec!["payments", "list", "--help"],
        vec!["self-update", "--help"],
        vec!["completions", "--help"],
        vec!["info", "--help"],
        vec!["mcp", "--help"],
    ] {
        kin(&home).args(&args).assert().success();
    }
}

#[test]
fn info_describes_the_cli() {
    let home = tmp();
    let out = kin(&home).arg("info").output().unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], "cli-info/v1");
    assert_eq!(v["name"], "kin");
    assert_eq!(v["spec"], "piekstra-cli/1");
    assert_eq!(v["auth"]["method"], "password");
    assert_eq!(v["profiles"][0], "documents/v1");
    let caps: Vec<&str> = v["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(caps, ["policies", "documents", "payments", "mcp"]);
}

#[test]
fn no_color_in_the_environment_never_fails_a_command() {
    // cli-common v0.15.1: any non-empty NO_COLOR disables color, per
    // no-color.org; before it, NO_COLOR=1 was a usage error.
    let home = tmp();
    for v in ["1", "true", "0", ""] {
        kin(&home)
            .env("NO_COLOR", v)
            .args(["info"])
            .assert()
            .success();
    }
}

#[test]
fn completions_render() {
    let home = tmp();
    for shell in ["bash", "zsh", "fish"] {
        kin(&home)
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains("kin"));
    }
}

/// A config dir with profiles `home` and `work`, `work` carrying `settings`.
fn with_profiles(settings: serde_json::Value) -> std::path::PathBuf {
    let home = tmp();
    let config = serde_json::json!({"profiles": {"home": {}, "work": settings}});
    std::fs::create_dir_all(home.join("kin")).unwrap();
    std::fs::write(home.join("kin").join("config.json"), config.to_string()).unwrap();
    home
}

/// Every command that touches a Kin login, as run without `--profile`.
const ACCOUNT_COMMANDS: &[&[&str]] = &[
    &["auth", "login"],
    &["auth", "login", "--code", "123456"],
    &["auth", "status"],
    &["auth", "logout"],
    &["auth", "set-credential", "--stdin"],
    &["policies", "list"],
    &["policies", "get"],
    &["documents", "list"],
    &["documents", "download", "declaration_page"],
    &["payments", "list"],
    &["config", "set", "policy", "KIN-1"],
    &["config", "unset", "policy"],
];

#[test]
fn an_account_command_without_a_profile_exits_2_listing_the_profiles() {
    let home = with_profiles(serde_json::json!({"username": "pat@example.com"}));
    for args in ACCOUNT_COMMANDS {
        kin(&home)
            .args(*args)
            .assert()
            .code(2)
            .stderr(predicate::str::contains("--profile <NAME>"))
            .stderr(predicate::str::contains("home, work"));
    }
    let out = kin(&home)
        .args(["--json", "policies", "list"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["error"]["code"], "usage");
    assert!(v["error"]["message"]
        .as_str()
        .unwrap()
        .contains("home, work"));
}

#[test]
fn with_no_profile_configured_the_error_names_profiles_add() {
    let home = tmp();
    for args in ACCOUNT_COMMANDS {
        kin(&home)
            .args(*args)
            .assert()
            .code(2)
            .stderr(predicate::str::contains("kin profiles add <NAME>"))
            .stderr(predicate::str::contains("kin profiles adopt <NAME>"));
    }
}

#[test]
fn an_unknown_or_malformed_profile_is_a_usage_error() {
    let home = with_profiles(serde_json::json!({}));
    for name in ["office", "Work", ""] {
        kin(&home)
            .args(["--profile", name, "policies", "list"])
            .assert()
            .code(2);
    }
}

#[test]
fn commands_that_touch_no_account_need_no_profile() {
    let home = with_profiles(serde_json::json!({}));
    for args in [
        vec!["--version"],
        vec!["info"],
        vec!["profiles", "list"],
        vec!["completions", "zsh"],
        vec!["config", "path"],
        vec!["config", "show"],
        vec!["mcp", "--list-tools"],
    ] {
        kin(&home).args(&args).assert().success();
    }
}

#[test]
fn profiles_add_list_rename_and_remove() {
    let home = tmp();
    for name in ["work", "home"] {
        kin(&home)
            .args(["--json", "profiles", "add", name])
            .assert()
            .success()
            .stdout(predicate::str::contains("profile-change/v1"));
    }
    let list = |home: &std::path::Path| -> Vec<String> {
        let out = kin(home)
            .args(["--json", "profiles", "list"])
            .output()
            .unwrap();
        assert!(out.status.success());
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["schema"], "profile-list/v1");
        v["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(list(&home), ["home", "work"]);
    kin(&home)
        .args(["profiles", "add", "work"])
        .assert()
        .code(2);
    kin(&home)
        .args(["profiles", "rename", "work", "office"])
        .assert()
        .success();
    assert_eq!(list(&home), ["home", "office"]);
    // Removing asks; with no terminal to ask on it needs --force.
    kin(&home)
        .args(["profiles", "remove", "office"])
        .assert()
        .code(6);
    kin(&home)
        .args(["profiles", "remove", "office", "--force"])
        .assert()
        .success();
    assert_eq!(list(&home), ["home"]);
}

/// Adding a profile beside a sign-in no profile has adopted says so, from the
/// config alone.
#[test]
fn profiles_add_names_an_unadopted_sign_in() {
    let add = |config: &str| {
        let home = tmp();
        std::fs::create_dir_all(home.join("kin")).unwrap();
        std::fs::write(home.join("kin/config.json"), config).unwrap();
        let out = kin(&home)
            .args(["--json", "profiles", "add", "work"])
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stderr).unwrap()
    };
    let said = add(r#"{"username": "pat@example.com"}"#);
    assert!(said.contains("kin profiles adopt <NAME>"), "{said}");
    assert!(!said.contains("pat@example.com"), "{said}");
    let adopted = add(r#"{"username": "pat@example.com",
            "profiles": {"home": {"legacy_credential": "pat@example.com"}}}"#);
    assert!(!adopted.contains("adopt"), "{adopted}");
    assert!(!add("{}").contains("adopt"));
}

#[test]
fn adopt_with_no_sign_in_from_before_profiles_is_a_usage_error() {
    // No top-level username: kin looks for no keychain item at all.
    let home = tmp();
    kin(&home)
        .args(["profiles", "adopt", "home"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("kin profiles add home"));
}

#[test]
fn plain_gro_is_refused_at_config_set_and_at_login() {
    let home = with_profiles(serde_json::json!({}));
    for args in [
        vec!["config", "set", "mailbox", "gro"],
        vec!["--profile", "work", "config", "set", "mailbox", "gro"],
    ] {
        kin(&home)
            .args(&args)
            .assert()
            .code(2)
            .stderr(predicate::str::contains("gro:<profile>"))
            .stderr(predicate::str::contains("gro profiles list"));
    }
    // A config written before this release: the login stops before the
    // keychain or Kin.
    let home = with_profiles(serde_json::json!({
        "username": "pat@example.com",
        "mailbox": "gro"
    }));
    kin(&home)
        .args(["--profile", "work", "auth", "login"])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("gro:<profile>"))
        .stderr(predicate::str::contains("gro profiles list"));
}

#[test]
fn bad_arguments_are_usage_errors() {
    let home = with_profiles(serde_json::json!({}));
    for args in [
        vec!["policies", "get", "--term", "last-year"],
        vec!["documents", "download"],
        vec!["documents", "download", "--all"],
        vec!["documents", "download", "--all", "-o", "-"],
        vec!["documents", "download", "x", "--all", "-o", "d"],
        vec!["documents", "list", "--since", "yesterday"],
        vec!["payments", "list", "--past", "--all"],
        vec!["auth", "login", "--channel", "sms"],
        vec!["auth", "login", "--username", "not-an-email"],
        vec!["auth", "login", "--code", "12"],
        vec!["config", "set", "mailbox", "gmail"],
        vec!["config", "set", "otp_channel", "pigeon"],
        vec!["config", "set", "nonsense", "x"],
    ] {
        kin(&home)
            .args(["--profile", "work"])
            .args(&args)
            .assert()
            .code(2);
    }
}

#[test]
fn a_usage_error_in_json_mode_is_one_error_document() {
    let home = tmp();
    let out = kin(&home)
        .args(["--json", "documents", "download"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["error"]["code"], "usage");
    assert!(v["error"]["message"].as_str().unwrap().contains("--all"));
}

#[test]
fn reads_without_a_configured_login_are_auth_errors() {
    // A profile with no username: exit 3 before any keychain read.
    let home = with_profiles(serde_json::json!({}));
    for args in [
        vec!["policies", "list"],
        vec!["documents", "list"],
        vec!["payments", "list"],
    ] {
        kin(&home)
            .args(["--profile", "work"])
            .args(&args)
            .assert()
            .code(3)
            .stderr(predicate::str::contains(
                "kin --profile work auth login --username",
            ));
    }
}

#[test]
fn auth_status_works_logged_out() {
    let home = with_profiles(serde_json::json!({}));
    let out = kin(&home)
        .args(["--json", "--profile", "work", "auth", "status"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], "auth-status/v1");
    assert_eq!(v["authenticated"], false);
    assert_eq!(v["method"], "password");
}

#[test]
fn config_round_trips_through_a_temp_dir() {
    let home = with_profiles(serde_json::json!({}));
    let work = |args: &[&str]| {
        let mut cmd = kin(&home);
        cmd.args(["--profile", "work"]).args(args);
        cmd
    };
    work(&["config", "set", "username", "pat@example.com"])
        .assert()
        .success();
    work(&["config", "set", "mailbox", "gro:work"])
        .assert()
        .success();
    let out = work(&["--json", "config", "show"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], "profile-settings/v1");
    assert_eq!(v["profile"], "work");
    assert_eq!(v["settings"]["username"], "pat@example.com");
    assert_eq!(v["settings"]["mailbox"], "gro:work");
    // The setting is the profile's: the file keeps it under its name.
    let out = kin(&home)
        .args(["--json", "config", "show"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], "config-file/v1");
    assert_eq!(v["profiles"]["work"]["mailbox"], "gro:work");
    assert!(v.get("mailbox").is_none());
    assert_eq!(v["profiles"]["home"], serde_json::json!({}));
    work(&["config", "unset", "mailbox"]).assert().success();
    kin(&home)
        .args(["config", "path"])
        .assert()
        .success()
        .stdout(predicate::str::contains(home.to_str().unwrap()));
}

/// `--from-env` given the password instead of a variable's name: refused before the
/// profile or the keychain, and not repeated. One that looks like a name is too.
#[test]
fn a_secret_given_to_from_env_is_refused_and_not_repeated() {
    let home = with_profiles(serde_json::json!({"username": "pat@example.com"}));
    for pasted in ["dummyPassword1", "dummy-password!", "dummy=password", ""] {
        for command in ["login", "set-credential"] {
            let out = kin(&home)
                .args(["--profile", "work", "auth", command, "--from-env", pasted])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(2), "{command} {pasted}");
            let said = String::from_utf8_lossy(&out.stderr);
            assert!(said.contains("name of an environment variable"), "{said}");
            assert!(pasted.is_empty() || !said.contains(pasted), "{said}");
        }
    }
}
