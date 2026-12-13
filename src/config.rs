//! Non-secret settings, `${XDG_CONFIG_HOME:-~/.config}/kin/config.json`
//! (`pk-cli-config`).
//!
//! Every setting belongs to a profile (one Kin login): `profiles.<name>.*`.
//! The keys at the top level are what `kin` kept before it had profiles;
//! only the profile that adopted that sign-in (`kin profiles adopt <NAME>`)
//! reads them, for any key its own settings leave unset.

use std::path::PathBuf;

use pk_cli_config::profile::{ProfileName, Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::private_file::{self, Replace};
use pk_cli_core::CliError;
use pk_cli_secrets::{OpRef, SourceOrder};
use serde::{Deserialize, Serialize};

pub const KEYS: &str = "username, policy, otp_channel, mailbox, op_ref";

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
    /// Where to read an emailed code: `gro:<profile>` (that gro profile's Gmail: kin
    /// then signs in by itself), or `none` (default: a person is prompted or passes
    /// `--code`; a run without a terminal does not sign in by itself).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox: Option<String>,
    /// Where 1Password keeps the Kin password (`op://vault/item/field`), which `auth
    /// login` and `auth set-credential` fetch and store. No sign-in reads 1Password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op_ref: Option<OpRef>,
    /// The password source order of releases before 0.5.0, no longer read: a sign-in
    /// sends the stored password alone. Kept so a config that has it still reads, and
    /// `config unset` removes it.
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
            "secret_sources" => {
                return Err(CliError::Usage(
                    "secret_sources is no longer read: a sign-in sends the stored password \
                     alone; `auth login --op` or `op_ref` store it from 1Password, and `config \
                     unset secret_sources` removes the old setting"
                        .into(),
                ))
            }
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
            other => {
                return Err(CliError::Usage(format!(
                    "unknown config key `{other}` (known: {KEYS}; `secret_sources`, no longer \
                     read, can still be unset)"
                )))
            }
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

/// The copy of the config as kin 0.2 last wrote it: `config.json.pre-profiles`.
pub const PRE_PROFILES_SUFFIX: &str = "pre-profiles";

/// Change the config, for a write that keeps every login. One
/// [`ConfigStore::update`], so `change` sees the file as it is now, under the
/// config lock, and no concurrent writer is undone. Do keychain and network
/// work before, never inside `change`.
///
/// Kin 0.2 reads only the top-level settings, so the copy at
/// `config.json.pre-profiles` is how to go back to it. The write that gives a
/// file its first profile replaces the copy with the file as it was: 0.2
/// writes no `profiles`, so that file is 0.2's latest, also after a rollback
/// and a second upgrade. A file with profiles is this version's and never
/// replaces a copy; it is copied only where there is none and the write drops
/// the top-level settings, which this version otherwise leaves as 0.2 did.
pub fn update<R>(
    store: &ConfigStore,
    change: impl FnOnce(&mut Config) -> Result<R, CliError>,
) -> Result<R, CliError> {
    store.update(|cfg: &mut Config| {
        let from_before_profiles = cfg.profiles.is_empty();
        let had_top_level = !cfg.legacy.is_empty();
        let result = change(cfg)?;
        let has_copy = pre_profiles_copy(store)?.exists();
        let copy = if from_before_profiles {
            !cfg.profiles.is_empty() && (had_top_level || has_copy)
        } else {
            had_top_level && cfg.legacy.is_empty() && !has_copy
        };
        if copy {
            // The file still holds what was loaded: it is written after this.
            keep_pre_profiles_copy(store)?;
        }
        Ok(result)
    })
}

fn pre_profiles_copy(store: &ConfigStore) -> Result<PathBuf, CliError> {
    let mut name = store.path()?.into_os_string();
    name.push(format!(".{PRE_PROFILES_SUFFIX}"));
    Ok(PathBuf::from(name))
}

/// Remove the copy, which names a login that is being forgotten. One already
/// gone is fine.
fn remove_pre_profiles_copy(store: &ConfigStore) -> Result<(), CliError> {
    let copy = pre_profiles_copy(store)?;
    match std::fs::remove_file(&copy) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(CliError::Other(format!("removing {}: {e}", copy.display())))
        }
        _ => Ok(()),
    }
}

/// Make `config.json.pre-profiles` the config file as it is, owner-only and
/// whole or not at all. With no config file a copy goes: 0.2's
/// `auth logout --forget` deletes the file, and the copy names that login.
fn keep_pre_profiles_copy(store: &ConfigStore) -> Result<(), CliError> {
    let copy = pre_profiles_copy(store)?;
    let failed = |e| CliError::Other(format!("keeping a copy at {}: {e}", copy.display()));
    match std::fs::read(store.path()?) {
        Ok(bytes) => private_file::write(&copy, &bytes, Replace::Always).map_err(failed),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => remove_pre_profiles_copy(store),
        Err(e) => Err(failed(e)),
    }
}

/// `auth login --username|--channel`: store what was given for `profile`, and
/// return the config as it now is. What is already in effect writes nothing,
/// so an adopted profile's top-level settings stay where they are.
pub fn store_login(
    store: &ConfigStore,
    profile: &StoredProfile,
    username: Option<&str>,
    channel: Option<&str>,
) -> Result<Config, CliError> {
    change(store, profile, |cfg, name| {
        let now = cfg.settings(name)?;
        let differs = |given: Option<&str>, kept: &Option<String>| {
            given.is_some_and(|given| kept.as_deref() != Some(given))
        };
        if differs(username, &now.username) || differs(channel, &now.otp_channel) {
            cfg.update_settings(name, |s| {
                if let Some(username) = username {
                    s.username = Some(username.to_string());
                }
                if let Some(channel) = channel {
                    s.otp_channel = Some(channel.to_string());
                }
                Ok(())
            })?;
        }
        Ok(cfg.clone())
    })
}

/// [`update`] of the profile a command read as `profile`, under the name it has
/// now: one that was removed is an error, also when another has its name.
pub fn change<R>(
    store: &ConfigStore,
    profile: &StoredProfile,
    change: impl FnOnce(&mut Config, &ProfileName) -> Result<R, CliError>,
) -> Result<R, CliError> {
    update(store, |cfg| {
        let name = cfg.profiles.holder(profile)?;
        change(cfg, &name)
    })
}

/// The name `profile` has now. Refuses when it is no longer as the command
/// read it (`read`): another command changed its settings (a new sign-in,
/// say), or removed it. A rename changes neither.
pub fn check_unchanged(
    cfg: &Config,
    profile: &StoredProfile,
    read: &Settings,
) -> Result<ProfileName, CliError> {
    let now = cfg.profiles.holder(profile);
    if let Ok(name) = &now {
        if cfg.settings(name)? == *read {
            return Ok(name.clone());
        }
    }
    let name = now.unwrap_or_else(|_| profile.name().clone());
    Err(CliError::Other(format!(
        "profile `{name}` changed while this command signed it out; the config is left as the \
         other change made it"
    ))
    .with_remedy(format!(
        "see `kin profiles list`, then run `kin --profile {name} auth logout --forget` again \
         to finish"
    )))
}

/// `auth logout --forget`: run `delete`, which removes `profile`'s password and
/// session, then clear its settings, both only while they are what the command
/// read ([`check_unchanged`]). The settings go last, so a run that fails after
/// `delete` finds the same profile when run again, and finishes.
pub fn forget_login<R>(
    store: &ConfigStore,
    profile: &StoredProfile,
    read: &Settings,
    delete: impl FnOnce() -> Result<R, CliError>,
) -> Result<R, CliError> {
    check_unchanged(&store.load()?, profile, read)?;
    let deleted = delete()?;
    forget_settings(store, profile, read)?;
    Ok(deleted)
}

/// Make `profile` an empty one. It gets a new storage name, so a sign-in that
/// was running stores nothing in it. The adopted one stops being that: its
/// `legacy_credential` is the login's email and names the keychain item just
/// deleted, so the next sign-in is kept in the vault like any other profile's.
/// The copy from before profiles goes too: it holds the same login.
fn forget_settings(
    store: &ConfigStore,
    profile: &StoredProfile,
    read: &Settings,
) -> Result<(), CliError> {
    store.update(|cfg: &mut Config| {
        let name = &check_unchanged(cfg, profile, read)?;
        if cfg.profiles.legacy_credential(name).is_some() {
            cfg.legacy = Settings::default();
            remove_pre_profiles_copy(store)?;
        }
        cfg.profiles.remove(name);
        cfg.profiles.add(name.clone());
        Ok(())
    })
}

/// `profiles remove` of the adopted profile: drop the top-level settings that
/// were its sign-in's (`item`, the keychain account), and the copy of them.
pub fn forget_pre_profiles(
    store: &ConfigStore,
    profile: &StoredProfile,
    item: &str,
) -> Result<(), CliError> {
    store.update(|cfg: &mut Config| {
        // Only while this profile still owns that sign-in.
        let now = cfg.profiles.holder(profile).ok();
        if now.and_then(|name| cfg.profiles.legacy_credential(&name)) == Some(item) {
            cfg.legacy = Settings::default();
            remove_pre_profiles_copy(store)?;
        }
        Ok(())
    })
}

/// Whether a sign-in from before profiles is configured that no profile has
/// adopted. Reads the config alone, never the keychain.
pub fn has_unadopted_login(cfg: &Config) -> bool {
    cfg.legacy.username.is_some() && cfg.profiles.legacy_owner().is_none()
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

    /// No longer read, `secret_sources` can be removed and not set; both errors agree.
    #[test]
    fn secret_sources_can_only_be_unset() {
        let mut s = Settings::default();
        let e = s.set("secret_sources", "keychain").unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert!(e.to_string().contains("no longer read"), "{e}");
        assert!(e.to_string().contains("config unset secret_sources"), "{e}");
        assert!(s.is_empty());

        let mut s: Settings = serde_json::from_str(r#"{"secret_sources":"keychain"}"#).unwrap();
        assert!(s.secret_sources.is_some());
        s.unset("secret_sources").unwrap();
        assert!(s.is_empty());

        assert!(!KEYS.contains("secret_sources"));
        let e = s.unset("nonsense").unwrap_err();
        assert!(
            e.to_string()
                .contains("`secret_sources`, no longer read, can still be unset"),
            "{e}"
        );
        let e = s.set("nonsense", "x").unwrap_err();
        assert!(e.to_string().contains(KEYS), "{e}");
    }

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

    /// A config file holding `contents`, its lock beside it: no test reaches
    /// the real `~/.config`.
    fn on_disk(contents: serde_json::Value) -> (ConfigStore, std::path::PathBuf) {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kin-config-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), contents.to_string()).unwrap();
        (store_in(&dir), dir)
    }

    fn store_in(dir: &std::path::Path) -> ConfigStore {
        ConfigStore::new("kin")
            .with_override(Some(dir.join("config.json")))
            .with_lock_dir(dir)
    }

    #[test]
    fn dropping_the_top_level_keeps_a_copy_where_there_is_none() {
        let before = serde_json::json!({
            "username": "old@example.com",
            "profiles": {"home": {"legacy_credential": "old@example.com"}, "work": {}}
        });
        let (store, dir) = on_disk(before.clone());
        let copy = dir.join("config.json.pre-profiles");

        // A write that keeps the top level makes no copy.
        update(&store, |cfg| {
            cfg.update_settings(&name("work"), |s| s.set("policy", "KIN-2"))
        })
        .unwrap();
        assert!(!copy.exists());

        // Nor does one that fails.
        let refused: Result<(), _> = update(&store, |cfg| {
            cfg.legacy = Settings::default();
            Err(CliError::Other("no".into()))
        });
        assert!(refused.is_err());
        assert!(!copy.exists());

        update(&store, |cfg| {
            cfg.update_settings(&name("home"), |s| s.set("policy", "KIN-1"))
        })
        .unwrap();
        let read = |path: &std::path::Path| -> serde_json::Value {
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
        };
        assert_eq!(read(&copy)["username"], "old@example.com");
        let now = read(&dir.join("config.json"));
        assert!(now.get("username").is_none());
        assert_eq!(now["profiles"]["home"]["username"], "old@example.com");
    }

    /// Settings stored for two profiles at once, with profiles added at the
    /// same moment, all land.
    #[test]
    fn concurrent_writes_all_land() {
        let (_, dir) = on_disk(serde_json::json!({"profiles": {"home": {}, "work": {}}}));
        let barrier = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for i in 0..8 {
                let (dir, barrier) = (&dir, &barrier);
                scope.spawn(move || {
                    let store = store_in(dir);
                    barrier.wait();
                    update(&store, |cfg| match i {
                        0 => cfg.update_settings(&name("home"), |s| s.set("policy", "KIN-1")),
                        1 => cfg.update_settings(&name("work"), |s| s.set("mailbox", "gro:work")),
                        2 => cfg.update_settings(&name("work"), |s| s.set("policy", "KIN-2")),
                        _ => {
                            cfg.profiles.add(name(&format!("p{i}")));
                            Ok(())
                        }
                    })
                    .unwrap();
                });
            }
        });
        let cfg: Config = store_in(&dir).load().unwrap();
        assert_eq!(cfg.profiles.names().count(), 7);
        let of = |n: &str| cfg.settings(&name(n)).unwrap();
        assert_eq!(of("home").policy.as_deref(), Some("KIN-1"));
        assert_eq!(of("work").policy.as_deref(), Some("KIN-2"));
        assert_eq!(of("work").mailbox.as_deref(), Some("gro:work"));
    }

    /// The profile `n` as a command reads it at its start.
    fn at(store: &ConfigStore, n: &str) -> StoredProfile {
        let cfg: Config = store.load().unwrap();
        cfg.profiles.stored(&name(n)).unwrap()
    }

    #[test]
    fn a_login_stores_what_it_was_given_and_nothing_else() {
        let before = serde_json::json!({
            "username": "old@example.com",
            "profiles": {"home": {"legacy_credential": "old@example.com"}}
        });
        let (store, dir) = on_disk(before);
        // In effect already, from the top level: nothing moves.
        store_login(&store, &at(&store, "home"), Some("old@example.com"), None).unwrap();
        assert!(!dir.join("config.json.pre-profiles").exists());

        let cfg = store_login(&store, &at(&store, "home"), None, Some("text")).unwrap();
        let s = cfg.settings(&name("home")).unwrap();
        assert_eq!(s.username.as_deref(), Some("old@example.com"));
        assert_eq!(s.otp_channel.as_deref(), Some("text"));

        // Renamed since the command read it, with its name given to another:
        // stored in the same profile. Removed: refused, not written back.
        update(&store, |cfg| Ok(cfg.profiles.add(name("work")))).unwrap();
        let work = at(&store, "work");
        update(&store, |cfg| {
            cfg.profiles.rename(&name("work"), &name("office"))?;
            Ok(cfg.profiles.add(name("work")))
        })
        .unwrap();
        let cfg = store_login(&store, &work, Some("pat@example.com"), None).unwrap();
        let office = cfg.settings(&name("office")).unwrap();
        assert_eq!(office.username.as_deref(), Some("pat@example.com"));
        assert!(cfg.settings(&name("work")).unwrap().is_empty());
        update(&store, |cfg| Ok(cfg.profiles.remove(&name("office")))).unwrap();
        let gone = store_login(&store, &work, Some("pat@example.com"), None);
        assert!(gone.is_err());
        let cfg: Config = store.load().unwrap();
        assert!(cfg.settings(&name("work")).unwrap().is_empty());
    }

    #[test]
    fn a_forget_clears_only_the_settings_it_signed_out() {
        let (store, _) = on_disk(serde_json::json!({"profiles": {
            "home": {"username": "home@example.com"},
            "work": {"username": "work@example.com"}
        }}));
        let of = |n: &str| {
            let cfg: Config = store.load().unwrap();
            cfg.settings(&name(n)).unwrap()
        };
        let read = of("work");
        // Another command stores a setting while this one signs out.
        update(&store, |cfg| {
            cfg.update_settings(&name("work"), |s| s.set("policy", "KIN-1"))
        })
        .unwrap();
        assert!(forget_settings(&store, &at(&store, "work"), &read).is_err());
        assert_eq!(of("work").policy.as_deref(), Some("KIN-1"));
        // Run again, it reads the settings as they now are, and finishes.
        forget_settings(&store, &at(&store, "work"), &of("work")).unwrap();
        assert!(of("work").is_empty());
        assert!(!of("home").is_empty());
        // Renamed meanwhile, and its name given to another: the same profile
        // is forgotten.
        let (home, read) = (at(&store, "home"), of("home"));
        store
            .update(|cfg: &mut Config| {
                cfg.profiles.rename(&name("home"), &name("house"))?;
                cfg.profiles.add(name("home"));
                cfg.update_settings(&name("home"), |s| s.set("policy", "KIN-9"))
            })
            .unwrap();
        forget_settings(&store, &home, &read).unwrap();
        assert!(of("house").is_empty());
        assert_eq!(of("home").policy.as_deref(), Some("KIN-9"));
        // A profile removed meanwhile is not reported as forgotten.
        let home = at(&store, "home");
        store
            .update(|cfg: &mut Config| Ok(cfg.profiles.remove(&name("home"))))
            .unwrap();
        let gone = forget_settings(&store, &home, &Settings::default()).unwrap_err();
        assert_eq!(gone.exit_code(), 1);
        assert!(gone.to_string().contains("`home` changed"), "{gone}");
    }

    /// Forgetting or removing the adopted profile leaves its login in neither the
    /// config nor the copy, whether or not the top level had moved before.
    #[test]
    fn forgetting_the_adopted_login_removes_the_copy_of_it() {
        for moved_before in [false, true] {
            for remove in [false, true] {
                let (store, dir) = on_disk(serde_json::json!({
                    "username": "old@example.com",
                    "profiles": {"home": {"legacy_credential": "old@example.com"}, "work": {}}
                }));
                let copy = dir.join("config.json.pre-profiles");
                if moved_before {
                    store_login(&store, &at(&store, "home"), None, Some("text")).unwrap();
                    assert!(copy.exists());
                }
                // Another profile's goodbye leaves the copy alone.
                forget_settings(&store, &at(&store, "work"), &Settings::default()).unwrap();
                forget_pre_profiles(&store, &at(&store, "work"), "old@example.com").unwrap();
                assert_eq!(copy.exists(), moved_before);

                if remove {
                    forget_pre_profiles(&store, &at(&store, "home"), "old@example.com").unwrap();
                } else {
                    let cfg: Config = store.load().unwrap();
                    let read = cfg.settings(&name("home")).unwrap();
                    forget_settings(&store, &at(&store, "home"), &read).unwrap();
                }
                assert!(!copy.exists());
                let cfg: Config = store.load().unwrap();
                assert!(cfg.legacy.is_empty());
                if !remove {
                    // `profiles remove` drops the entry itself after this.
                    let file = std::fs::read_to_string(dir.join("config.json")).unwrap();
                    assert!(!file.contains("old@example.com"), "{file}");
                    assert!(cfg.profiles.contains(&name("home")));
                    assert_eq!(cfg.profiles.legacy_owner(), None);
                }
            }
        }
    }

    /// A forget whose config write fails after the keychain item went: the
    /// same command finishes it, and the next sign-in is kept in the vault.
    #[cfg(unix)]
    #[test]
    fn a_forget_that_fails_after_deleting_the_item_completes_when_run_again() {
        use crate::bundle::{self, BundleStore, MemVault};
        use pk_cli_auth::profile::Slot;
        use std::os::unix::fs::PermissionsExt;

        const OLD: &str = "old@example.com";
        const NEW: &str = "new@example.com";
        let dir = on_disk(serde_json::json!({
            "username": OLD,
            "profiles": {"home": {"legacy_credential": OLD}}
        }))
        .1;
        // The lock is elsewhere, so only the write itself fails.
        let lock = dir.join("lock");
        std::fs::create_dir(&lock).unwrap();
        let store = ConfigStore::new("kin")
            .with_override(Some(dir.join("config.json")))
            .with_lock_dir(lock);
        let home = name("home");
        let slot =
            || crate::session::slot(&store.load::<Config>().unwrap().profiles, &home).unwrap();
        let creds = MemVault::default();
        let sign_in = |account: &str| {
            bundle::update(&creds, &slot(), account, |b| {
                b.password = Some("dummy-password".into())
            })
            .unwrap();
        };
        let item = Slot::Keychain(OLD.into());
        sign_in(OLD);
        assert!(creds.load(&item).unwrap().is_some());

        let forget = || {
            let read = store.load::<Config>().unwrap().settings(&home).unwrap();
            let slot = slot();
            forget_login(&store, &at(&store, "home"), &read, || creds.delete(&slot))
        };
        let writable = |mode| {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        writable(0o500);
        let failed = forget();
        writable(0o700);
        assert!(failed.is_err());
        assert!(creds.load(&item).unwrap().is_none());

        assert!(!forget().unwrap(), "the item was gone already");
        let file = std::fs::read_to_string(dir.join("config.json")).unwrap();
        assert!(!file.contains(OLD), "{file}");

        store_login(&store, &at(&store, "home"), Some(NEW), None).unwrap();
        sign_in(NEW);
        assert!(creds.load(&slot()).unwrap().is_some());
        for email in [OLD, NEW] {
            assert!(creds.load(&Slot::Keychain(email.into())).unwrap().is_none());
        }
    }

    /// Upgrade, go back to 0.2 with the copy, change a setting there, upgrade
    /// again: the copy is 0.2's newer file, from the first write on, and no
    /// file this version wrote replaces it.
    #[test]
    fn a_second_upgrade_replaces_the_copy() {
        let (store, dir) = on_disk(serde_json::json!({}));
        let (path, copy) = (
            dir.join("config.json"),
            dir.join("config.json.pre-profiles"),
        );
        let adopt = || {
            update(&store, |cfg| {
                cfg.profiles.adopt_legacy(name("home"), "old@example.com")
            })
        };
        let change = |policy: &str| {
            update(&store, |cfg| {
                cfg.update_settings(&name("home"), |s| s.set("policy", policy))
            })
            .unwrap();
        };
        let read = |path| std::fs::read_to_string(path).unwrap();

        for (policy, rolled_back) in [("KIN-1", false), ("KIN-2", true)] {
            if rolled_back {
                std::fs::copy(&copy, &path).unwrap();
            }
            // As 0.2 writes it: its own keys, at the top level.
            let old = format!(r#"{{"username": "old@example.com", "policy": "{policy}"}}"#);
            std::fs::write(&path, &old).unwrap();

            // A refused change leaves both files, and can be run again.
            let before = copy.exists().then(|| read(&copy));
            let refused: Result<(), _> = update(&store, |cfg| {
                cfg.profiles.add(name("home"));
                Err(CliError::Other("no".into()))
            });
            assert!(refused.is_err());
            assert_eq!(copy.exists().then(|| read(&copy)), before);

            adopt().unwrap();
            assert_eq!(read(&copy), old);
            change("KIN-8");
            change("KIN-9");
            assert_eq!(read(&copy), old);
        }
        assert!(!read(&path).contains("KIN-2"));

        // Every setting unset with 0.2: the copy no longer names the login.
        std::fs::write(&path, "{}").unwrap();
        update(&store, |cfg| Ok(cfg.profiles.add(name("work")))).unwrap();
        assert_eq!(read(&copy), "{}");

        // Forgotten with 0.2, which deletes the config: no copy either.
        std::fs::remove_file(&path).unwrap();
        update(&store, |cfg| Ok(cfg.profiles.add(name("work")))).unwrap();
        assert!(path.exists() && !copy.exists());
    }

    /// The config write failing after the copy was made: the copy is still
    /// 0.2's file, and stays so when the change is run again.
    #[test]
    fn a_write_that_fails_after_the_copy_can_be_run_again() {
        let old = serde_json::json!({"username": "old@example.com"});
        let (store, dir) = on_disk(old.clone());
        let copy = dir.join("config.json.pre-profiles");
        let read = || -> serde_json::Value {
            serde_json::from_str(&std::fs::read_to_string(&copy).unwrap()).unwrap()
        };
        // The copy a failed write left, from the same file.
        keep_pre_profiles_copy(&store).unwrap();
        for _ in 0..2 {
            update(&store, |cfg| {
                cfg.profiles.adopt_legacy(name("home"), "old@example.com")
            })
            .unwrap();
            assert_eq!(read(), old);
        }
    }

    /// A config this version wrote holds nothing from before profiles to copy.
    #[test]
    fn a_config_with_no_top_level_settings_is_never_copied() {
        let (store, dir) = on_disk(serde_json::json!({}));
        update(&store, |cfg| {
            cfg.profiles.add(name("work"));
            cfg.update_settings(&name("work"), |s| s.set("policy", "KIN-1"))
        })
        .unwrap();
        assert!(!dir.join("config.json.pre-profiles").exists());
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
