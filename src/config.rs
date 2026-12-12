//! Non-secret settings, `${XDG_CONFIG_HOME:-~/.config}/kin/config.json`
//! (`pk-cli-config`).
//!
//! Every setting belongs to a profile (one Kin login): `profiles.<name>.*`.
//! The keys at the top level are what `kin` kept before it had profiles;
//! only the profile that adopted that sign-in (`kin profiles adopt <NAME>`)
//! reads them, for any key its own settings leave unset.

use pk_cli_config::profile::{ProfileName, Profiles};
use pk_cli_config::ConfigStore;
use pk_cli_core::CliError;
use pk_cli_secrets::{OpRef, SourceOrder};
use serde::{Deserialize, Serialize};

pub const KEYS: &str = "username, policy, otp_channel, mailbox, op_ref, secret_sources";

/// One login's settings.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    /// The Kin login email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Default policy number when the account has more than one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Where Kin sends the one-time code: `email` (default) or `text`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otp_channel: Option<String>,
    /// Where to read an emailed code: `gro:<profile>` (that gro profile's
    /// Gmail), or `none` (default: prompt, or `--code`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox: Option<String>,
    /// Where 1Password keeps the Kin password (`op://vault/item/field`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_ref: Option<OpRef>,
    /// Password source order, e.g. `op,keychain` (default `env,keychain,op`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_sources: Option<SourceOrder>,
}

impl Settings {
    pub fn channel(&self) -> &str {
        self.otp_channel.as_deref().unwrap_or("email")
    }

    /// Each key unset here taken from `older`.
    fn or(self, older: &Settings) -> Settings {
        Settings {
            username: self.username.or_else(|| older.username.clone()),
            policy: self.policy.or_else(|| older.policy.clone()),
            otp_channel: self.otp_channel.or_else(|| older.otp_channel.clone()),
            mailbox: self.mailbox.or_else(|| older.mailbox.clone()),
            op_ref: self.op_ref.or_else(|| older.op_ref.clone()),
            secret_sources: self.secret_sources.or_else(|| older.secret_sources.clone()),
        }
    }

    /// Set `key` to `value`, checked.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), CliError> {
        match key {
            "username" => self.username = Some(validate_email(value)?),
            "policy" => self.policy = Some(value.trim().to_string()),
            "otp_channel" => self.otp_channel = Some(validate_channel(value)?),
            "mailbox" => {
                parse_mailbox(value)?;
                self.mailbox = Some(value.to_string());
            }
            "op_ref" => self.op_ref = Some(value.parse().map_err(CliError::Usage)?),
            "secret_sources" => self.secret_sources = Some(value.parse().map_err(CliError::Usage)?),
            other => return Err(unknown_key(other)),
        }
        Ok(())
    }

    /// Remove `key`.
    pub fn unset(&mut self, key: &str) -> Result<(), CliError> {
        match key {
            "username" => self.username = None,
            "policy" => self.policy = None,
            "otp_channel" => self.otp_channel = None,
            "mailbox" => self.mailbox = None,
            "op_ref" => self.op_ref = None,
            "secret_sources" => self.secret_sources = None,
            other => return Err(unknown_key(other)),
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        *self == Settings::default()
    }
}

fn unknown_key(key: &str) -> CliError {
    CliError::Usage(format!("unknown config key `{key}` (known: {KEYS})"))
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Config {
    /// The settings `kin` kept before it had profiles. Read only by the
    /// profile that adopted the earlier sign-in, never written again except
    /// to clear them.
    #[serde(flatten)]
    pub legacy: Settings,
    /// The profiles, one per Kin login; every account command names one.
    #[serde(default, skip_serializing_if = "Profiles::is_empty")]
    pub profiles: Profiles,
}

impl Config {
    /// What `name` runs with: its own settings and, for the profile that
    /// adopted the sign-in from before profiles, the top-level settings for
    /// any key it leaves unset.
    pub fn settings(&self, name: &ProfileName) -> Result<Settings, CliError> {
        let own: Settings = self.profiles.settings(name)?;
        Ok(if self.profiles.legacy_credential(name).is_some() {
            own.or(&self.legacy)
        } else {
            own
        })
    }

    /// Change `name`'s own settings. For the adopted profile the top-level
    /// keys are folded in first, so a change never hides one it left alone,
    /// and then cleared, so `unset` takes effect.
    pub fn update_settings(
        &mut self,
        name: &ProfileName,
        change: impl FnOnce(&mut Settings) -> Result<(), CliError>,
    ) -> Result<(), CliError> {
        let mut settings = self.settings(name)?;
        change(&mut settings)?;
        self.profiles.set_settings(name, &settings)?;
        if self.profiles.legacy_credential(name).is_some() {
            self.legacy = Settings::default();
        }
        Ok(())
    }
}

/// The copy of the config kept before the first write that drops its
/// top-level (pre-profiles) settings: `config.json.pre-profiles`.
pub const PRE_PROFILES_SUFFIX: &str = "pre-profiles";

/// Save `cfg`. When this write drops the top-level settings kin kept before
/// profiles (they move under the adopted profile, or go with it), the file as
/// it was is copied to `config.json.pre-profiles` first, once: kin 0.2 reads
/// only those keys, so the copy is how to go back to it.
pub fn save(store: &ConfigStore, cfg: &Config) -> Result<(), CliError> {
    let path = store.path()?;
    if cfg.legacy.is_empty() && path.exists() {
        let on_disk: Config = store.load()?;
        if !on_disk.legacy.is_empty() {
            let mut name = path.as_os_str().to_owned();
            name.push(format!(".{PRE_PROFILES_SUFFIX}"));
            let copy = std::path::PathBuf::from(name);
            if !copy.exists() {
                // `copy` keeps the file's owner-only mode.
                std::fs::copy(&path, &copy).map_err(|e| {
                    CliError::Other(format!("keeping a copy at {}: {e}", copy.display()))
                })?;
            }
        }
    }
    store.save(cfg)
}

pub fn validate_channel(v: &str) -> Result<String, CliError> {
    match v {
        "email" | "text" => Ok(v.to_string()),
        other => Err(CliError::Usage(format!(
            "`{other}` is not a code channel (expected `email` or `text`)"
        ))),
    }
}

/// What `mailbox` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MailboxSetting {
    None,
    /// gro, reading the named gro profile's Gmail.
    Gro(String),
}

/// `gro` alone: gro has no default profile, so it names no mailbox.
fn gro_needs_a_profile() -> CliError {
    CliError::Usage(
        "mailbox `gro` names no Gmail account: gro has no default profile; \
         use `gro:<profile>` (`gro profiles list` names them)"
            .into(),
    )
    .with_remedy("`kin --profile <NAME> config set mailbox gro:<profile>`")
}

pub fn parse_mailbox(v: &str) -> Result<MailboxSetting, CliError> {
    match v {
        "none" => Ok(MailboxSetting::None),
        "gro" => Err(gro_needs_a_profile()),
        _ => {
            let profile = v.strip_prefix("gro:").ok_or_else(|| {
                CliError::Usage(format!(
                    "`{v}` is not a mailbox (expected `none` or `gro:<profile>`)"
                ))
            })?;
            let ok = profile
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric())
                && profile
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
            if !ok {
                return Err(CliError::Usage(format!(
                    "`{profile}` is not a gro profile name"
                )));
            }
            Ok(MailboxSetting::Gro(profile.to_string()))
        }
    }
}

/// A login email as kin keeps and compares it: trimmed and lowercased, since
/// Kin's logins (like email addresses in practice) do not depend on case.
pub fn normalize_email(v: &str) -> String {
    v.trim().to_lowercase()
}

/// A login email, checked and normalized (`normalize_email`).
pub fn validate_email(v: &str) -> Result<String, CliError> {
    let v = v.trim();
    let ok = v.len() <= 254
        && v.split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
        && !v.chars().any(|c| c.is_whitespace() || c.is_control());
    if ok {
        Ok(normalize_email(v))
    } else {
        Err(CliError::Usage(format!("`{v}` is not an email address")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_settings_parse() {
        assert_eq!(parse_mailbox("none").unwrap(), MailboxSetting::None);
        assert_eq!(
            parse_mailbox("gro:work").unwrap(),
            MailboxSetting::Gro("work".into())
        );
        for bad in ["gmail", "gro", "gro:", "gro:a b", "gro:--ref"] {
            assert_eq!(parse_mailbox(bad).unwrap_err().exit_code(), 2, "{bad}");
        }
    }

    #[test]
    fn plain_gro_names_the_profile_form_and_gros_list() {
        let e = parse_mailbox("gro").unwrap_err();
        assert_eq!(e.exit_code(), 2);
        let text = e.to_string();
        assert!(text.contains("gro:<profile>"), "{text}");
        assert!(text.contains("gro profiles list"), "{text}");
    }

    fn name(n: &str) -> ProfileName {
        ProfileName::parse(n).unwrap()
    }

    fn config(raw: serde_json::Value) -> Config {
        serde_json::from_value(raw).unwrap()
    }

    #[test]
    fn a_new_profile_reads_only_its_own_settings() {
        let cfg = config(serde_json::json!({
            "username": "old@example.com",
            "policy": "KIN-1",
            "profiles": {"work": {"username": "work@example.com"}}
        }));
        let s = cfg.settings(&name("work")).unwrap();
        assert_eq!(s.username.as_deref(), Some("work@example.com"));
        assert_eq!(s.policy, None);
    }

    #[test]
    fn the_adopted_profile_falls_back_to_the_top_level() {
        let cfg = config(serde_json::json!({
            "username": "old@example.com",
            "mailbox": "gro:home",
            "profiles": {"home": {"legacy_credential": "old@example.com", "policy": "KIN-2"}}
        }));
        let s = cfg.settings(&name("home")).unwrap();
        assert_eq!(s.username.as_deref(), Some("old@example.com"));
        assert_eq!(s.mailbox.as_deref(), Some("gro:home"));
        assert_eq!(s.policy.as_deref(), Some("KIN-2"));
    }

    #[test]
    fn changing_the_adopted_profile_moves_the_top_level_under_it() {
        let mut cfg = config(serde_json::json!({
            "username": "old@example.com",
            "mailbox": "gro:home",
            "profiles": {"home": {"legacy_credential": "old@example.com"}}
        }));
        cfg.update_settings(&name("home"), |s| s.unset("mailbox"))
            .unwrap();
        assert!(cfg.legacy.is_empty());
        let s = cfg.settings(&name("home")).unwrap();
        assert_eq!(s.username.as_deref(), Some("old@example.com"));
        assert_eq!(s.mailbox, None);
        assert_eq!(
            cfg.profiles.legacy_credential(&name("home")),
            Some("old@example.com")
        );
    }

    #[test]
    fn the_first_write_that_drops_the_top_level_keeps_a_copy() {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kin-config-copy-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let before = serde_json::json!({
            "username": "old@example.com",
            "profiles": {"home": {"legacy_credential": "old@example.com"}}
        });
        std::fs::write(&path, before.to_string()).unwrap();
        let store = ConfigStore::new("kin").with_override(Some(path.clone()));
        let copy = dir.join("config.json.pre-profiles");

        // A write that keeps the top level makes no copy.
        let cfg: Config = store.load().unwrap();
        save(&store, &cfg).unwrap();
        assert!(!copy.exists());

        let mut cfg: Config = store.load().unwrap();
        cfg.update_settings(&name("home"), |s| s.set("policy", "KIN-1"))
            .unwrap();
        save(&store, &cfg).unwrap();
        let kept: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&copy).unwrap()).unwrap();
        assert_eq!(kept["username"], "old@example.com");
        let now: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(now.get("username").is_none());
        assert_eq!(now["profiles"]["home"]["username"], "old@example.com");
    }

    #[test]
    fn channels_and_emails_validate() {
        assert!(validate_channel("email").is_ok());
        assert!(validate_channel("sms").is_err());
        assert!(validate_email("pat@example.com").is_ok());
        assert_eq!(
            validate_email("  PAT@example.com ").unwrap(),
            "pat@example.com"
        );
        for bad in [
            "pat",
            "pat@",
            "@example.com",
            "pat@example",
            "pat @example.com",
        ] {
            assert!(validate_email(bad).is_err(), "{bad}");
        }
    }
}
