//! `kin profiles …`: what kin keeps under a profile's name, for
//! `pk_cli_config::profile::command::run`.
//!
//! A profile signed in since profiles existed keeps its bundle in kin's vault
//! as `<profile>/bundle`; `rename` and `remove` move or delete those entries
//! (file writes, no new keychain item). The profile that adopted the sign-in
//! from before profiles keeps reading the keychain item it always used
//! (service `piekstra.kin`, account = the Kin login email): `rename` leaves it
//! where it is, and `remove` deletes it and the top-level settings that went
//! with it.

use pk_cli_auth::profile::{remove_vault_leftover, vault_leftovers};
use pk_cli_auth::refresh_lock::RefreshLock;
use pk_cli_auth::vault::{KeyStore, ProfileRemoval, Vault};
use pk_cli_config::profile::command::{Change, DropEntry, ProfileHost};
use pk_cli_config::profile::leftovers::{Leftover, Leftovers, LeftoversArgs};
use pk_cli_config::profile::{DefaultHelp, Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::CliError;
use pk_cli_secrets::QuietRead;

use crate::config::{self, Config};
use crate::session::BIN;

/// The `profiles` command's view of kin.
pub struct Host<'a> {
    pub config: &'a ConfigStore,
    /// The keychain service `piekstra.kin`, where the sign-in from before
    /// profiles is kept.
    pub keychain: &'a dyn KeyStore,
    pub vault: &'a Vault,
    pub lock: &'a dyn Fn() -> Result<RefreshLock, CliError>,
    pub quiet: bool,
}

impl Host<'_> {
    /// Files the vault could not decrypt are left as they are; say so.
    fn note(&self, removed: &ProfileRemoval) {
        if removed.unreadable > 0 && !self.quiet {
            eprintln!(
                "{} file(s) in kin's vault ({}) do not decrypt and were left as they are; kin \
                 cannot tell whose they are, so remove them there if you do not need them",
                removed.unreadable,
                self.vault.dir().display()
            );
        }
    }
}

impl ProfileHost for Host<'_> {
    type Help = DefaultHelp;

    fn bin(&self) -> &str {
        BIN
    }

    fn load(&self) -> Result<Profiles, CliError> {
        Ok(self.config.load::<Config>()?.profiles)
    }

    fn save(&self, profiles: &Profiles) -> Result<(), CliError> {
        self.update(&mut |now| {
            *now = profiles.clone();
            Ok(())
        })
    }

    /// The profiles are in the config file other commands write too, so every
    /// change is the store's locked read-modify-write, and the first one
    /// keeps the copy that goes back to kin 0.2 ([`config::update`]).
    fn update(&self, change: Change<'_>) -> Result<(), CliError> {
        config::update(self.config, |cfg| change(&mut cfg.profiles))
    }

    /// By name, as kin keeps one entry for a profile: that needs no vault key,
    /// and a lost one must not keep a profile from being removed.
    fn remove_data(&self, gone: &StoredProfile, drop_entry: DropEntry<'_>) -> Result<(), CliError> {
        let delete = || {
            if let Some(account) = gone.legacy_credential() {
                self.keychain.delete(account)?;
                // The top-level settings were that sign-in's; no profile
                // reads them once it is gone.
                config::forget_pre_profiles(self.config, gone, account)?;
            }
            self.vault
                .remove_entries(gone.storage(), &[crate::bundle::ENTRY])?;
            // A vault never written has no key to remove.
            if self.vault.dir().exists() {
                self.vault.clear_if_empty()?;
            }
            Ok(())
        };
        (self.lock)()?.forget_then(delete, drop_entry)
    }

    /// The vault's entries: kin keeps no browser profile, and the keychain
    /// cannot list an item an adopted profile left.
    fn leftovers(&self, args: &LeftoversArgs, found: &mut Leftovers) -> Result<(), CliError> {
        vault_leftovers(self.vault, args, &[], found)
    }

    fn remove_leftover(&self, left: &Leftover) -> Result<(), CliError> {
        self.note(&(self.lock)()?.forget(|| {
            let removed = remove_vault_leftover(self.vault, left)?;
            self.vault.clear_if_empty()?;
            Ok(removed)
        })?);
        Ok(())
    }

    fn legacy_credential(&self) -> Result<Option<String>, CliError> {
        // Before profiles the bundle's keychain account was the configured
        // username. Look without raising a dialog; only a store that cannot
        // say quietly is read, and the owner runs `adopt` at the keyboard.
        let cfg: Config = self.config.load()?;
        let Some(user) = cfg.legacy.username else {
            return Ok(None);
        };
        let present = match self.keychain.get_quiet(&user)? {
            QuietRead::Found(_) | QuietRead::NeedsPerson => true,
            QuietRead::Absent | QuietRead::AbsentLocked => false,
            // `Unsupported`, and any answer added later: read, which may ask.
            _ => self.keychain.get(&user)?.is_some(),
        };
        Ok(present.then_some(user))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pk_cli_auth::profile::Slot;
    use pk_cli_auth::vault::{MemoryKeys, KEY_ACCOUNT};
    use pk_cli_config::profile::command::{run, ProfilesCommand};
    use pk_cli_config::profile::ProfileName;
    use pk_cli_core::CommonArgs;
    use pk_cli_secrets::Secret;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const OLD: &str = "pat@example.com";

    fn dir() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kin-profiles-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct World {
        /// The config's directory; the vault is `vault/` under it.
        root: PathBuf,
        config: ConfigStore,
        keychain: MemoryKeys,
        /// Where the vault's key is kept.
        vault_keys: std::sync::Arc<MemoryKeys>,
        vault: Vault,
    }

    impl World {
        fn new(config: serde_json::Value) -> Self {
            let root = dir();
            let vault_keys = std::sync::Arc::new(MemoryKeys::new());
            let path = root.join("config.json");
            std::fs::write(&path, config.to_string()).unwrap();
            World {
                root: root.clone(),
                config: ConfigStore::new(BIN)
                    .with_override(Some(path))
                    .with_lock_dir(root.join("lock")),
                keychain: MemoryKeys::new(),
                vault: Vault::new(vault_keys.clone(), root.join("vault")),
                vault_keys,
            }
        }

        fn run(&self, cmd: ProfilesCommand) -> Result<(), CliError> {
            let common = CommonArgs {
                json: true,
                quiet: true,
                ..CommonArgs::default()
            };
            let lock = || Ok(RefreshLock::at(self.root.join("lock/refresh.lock")));
            let host = Host {
                lock: &lock,
                config: &self.config,
                keychain: &self.keychain,
                vault: &self.vault,
                quiet: true,
            };
            run(&cmd, &host, &common)
        }

        /// The entry profile `name`'s bundle is kept in.
        fn entry(&self, name: &str) -> String {
            self.stored(name).storage().entry(crate::bundle::ENTRY)
        }

        fn stored(&self, name: &str) -> StoredProfile {
            let name = ProfileName::parse(name).unwrap();
            self.cfg().profiles.stored(&name).unwrap()
        }

        /// Make config writes fail (the directory read-only) or work again.
        /// The vault's own directory is apart and stays writable.
        #[cfg(unix)]
        fn config_writable(&self, writable: bool) {
            use std::os::unix::fs::PermissionsExt;
            let mode = if writable { 0o700 } else { 0o500 };
            std::fs::set_permissions(&self.root, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn cfg(&self) -> Config {
            self.config.load().unwrap()
        }

        fn names(&self) -> Vec<String> {
            self.cfg().profiles.names().map(|n| n.to_string()).collect()
        }
    }

    fn add(name: &str) -> ProfilesCommand {
        ProfilesCommand::Add { name: name.into() }
    }

    /// `profiles leftovers` finds what an interrupted rename of kin 0.3 or a
    /// removed config left, and never what a profile uses, the adopted
    /// keychain item or an entry that is no profile's.
    #[test]
    fn leftovers_are_only_what_no_profile_uses() {
        // `work` is from kin 0.3: stored under its own name.
        let w = World::new(serde_json::json!({
            "username": OLD,
            "profiles": {"work": {}, "home": {"legacy_credential": OLD}}
        }));
        w.keychain.set(OLD, &Secret::new("{}")).unwrap();
        let list = || {
            let mut found = Leftovers::new(BIN, &w.cfg().profiles).unwrap();
            let lock = || Ok(RefreshLock::at(w.root.join("lock/refresh.lock")));
            let host = Host {
                lock: &lock,
                config: &w.config,
                keychain: &w.keychain,
                vault: &w.vault,
                quiet: true,
            };
            host.leftovers(&LeftoversArgs::default(), &mut found)
                .unwrap();
            let names = found.list().leftovers.into_iter();
            names
                .map(|l| l.storage_name.to_string())
                .collect::<Vec<_>>()
        };
        // An empty vault has no key to ask for.
        assert!(list().is_empty());
        assert_eq!(w.vault_keys.reads(), 0);

        w.run(add("second")).unwrap();
        w.run(ProfilesCommand::Rename {
            from: "work".into(),
            to: "office".into(),
        })
        .unwrap();
        let kept = [
            "work/bundle".to_string(),
            w.entry("second"),
            w.entry("home"),
            "bundle".into(),
            "_shared/client".into(),
            "drive/work/token".into(),
        ];
        assert_eq!(w.entry("office"), kept[0]);
        for entry in kept.iter().map(String::as_str).chain([
            "half-renamed/bundle",
            "home.0a1b2c3d4e5f6a7b/bundle",
            "second/bundle",
        ]) {
            w.vault.put(entry, &Secret::new("{}")).unwrap();
        }
        let left = ["half-renamed", "home.0a1b2c3d4e5f6a7b", "second"];
        assert_eq!(list(), left);

        let delete = |storage: &str| {
            w.run(ProfilesCommand::Leftovers(LeftoversArgs {
                remove: Some(storage.into()),
                force: true,
                ..LeftoversArgs::default()
            }))
        };
        let all = w.vault.names().unwrap();
        for used in &kept {
            let storage = used.split_once('/').map_or(used.as_str(), |(s, _)| s);
            assert!(delete(storage).is_err(), "{storage}");
        }
        assert!(delete(OLD).is_err());
        assert!(delete("office").is_err(), "a profile's name is no key");
        assert_eq!(w.vault.names().unwrap(), all);

        for storage in left {
            delete(storage).unwrap();
        }
        assert!(list().is_empty());
        let mut kept = kept.to_vec();
        kept.sort();
        assert_eq!(w.vault.names().unwrap(), kept);
        assert!(w.keychain.get(OLD).unwrap().is_some());
        assert_eq!(w.names(), ["home", "office", "second"]);
    }

    /// A removal reads no vault key, so neither a lost one nor one that is not
    /// given keeps a profile.
    #[test]
    fn a_remove_needs_no_vault_key() {
        use pk_cli_core::Reason;
        struct Refusing(Option<CliError>);
        impl KeyStore for Refusing {
            fn get(&self, _: &str) -> Result<Option<Secret>, CliError> {
                self.0.clone().map_or(Ok(None), Err)
            }
            fn set(&self, _: &str, _: &Secret) -> Result<(), CliError> {
                panic!("a key was made")
            }
            fn delete(&self, _: &str) -> Result<bool, CliError> {
                panic!("the key was deleted")
            }
        }
        for keys in [
            None,
            Some(CliError::Keychain("denied".into())),
            Some(CliError::Auth("not answered".into()).because(Reason::CredentialUnreadable)),
        ] {
            let w = World::new(serde_json::json!({}));
            w.run(add("work")).unwrap();
            w.run(add("home")).unwrap();
            let (work, home) = (w.entry("work"), w.entry("home"));
            for entry in [&work, &home] {
                w.vault.put(entry, &Secret::new("{}")).unwrap();
            }
            let vault = Vault::new(Refusing(keys), w.vault.dir());
            let lock = || Ok(RefreshLock::at(w.root.join("lock/refresh.lock")));
            let host = Host {
                lock: &lock,
                config: &w.config,
                keychain: &w.keychain,
                vault: &vault,
                quiet: true,
            };
            let remove = ProfilesCommand::Remove {
                name: "work".into(),
                force: true,
            };
            run(&remove, &host, &CommonArgs::default()).unwrap();
            assert_eq!(w.names(), ["home"]);
            assert!(!w.vault.contains(&work).unwrap());
            assert!(w.vault.contains(&home).unwrap());
        }
    }

    #[test]
    fn a_rename_moves_nothing_and_a_remove_takes_its_own() {
        let w = World::new(serde_json::json!({}));
        w.run(add("work")).unwrap();
        w.run(add("home")).unwrap();
        assert_eq!(w.names(), ["home", "work"]);
        let (work, home) = (w.entry("work"), w.entry("home"));
        w.vault.put(&work, &Secret::new("{}")).unwrap();
        w.vault.put(&home, &Secret::new("{}")).unwrap();

        w.run(ProfilesCommand::Rename {
            from: "work".into(),
            to: "office".into(),
        })
        .unwrap();
        assert_eq!(w.names(), ["home", "office"]);
        assert_eq!(w.entry("office"), work);
        assert!(w.vault.contains(&work).unwrap());

        w.run(ProfilesCommand::Remove {
            name: "office".into(),
            force: true,
        })
        .unwrap();
        assert_eq!(w.names(), ["home"]);
        assert!(!w.vault.contains(&work).unwrap());
        assert!(w.vault.contains(&home).unwrap());
        // Nothing reached the keychain item kept from before profiles.
        assert_eq!(w.keychain.reads() + w.keychain.writes(), 0);
    }

    #[test]
    fn adopt_names_the_keychain_item_from_before_profiles() {
        let w = World::new(serde_json::json!({"username": OLD, "mailbox": "gro:home"}));
        w.keychain.set(OLD, &Secret::new("{}")).unwrap();
        w.run(ProfilesCommand::Adopt {
            name: "home".into(),
        })
        .unwrap();
        let cfg = w.cfg();
        let home = ProfileName::parse("home").unwrap();
        assert_eq!(cfg.profiles.legacy_credential(&home), Some(OLD));
        // The adopted profile reads the settings it had before profiles.
        let s = cfg.settings(&home).unwrap();
        assert_eq!(s.username.as_deref(), Some(OLD));
        assert_eq!(s.mailbox.as_deref(), Some("gro:home"));
        // The file as kin 0.2 left it is kept beside this one.
        let copy = std::fs::read_to_string(w.root.join("config.json.pre-profiles")).unwrap();
        assert!(copy.contains(OLD) && !copy.contains("profiles"), "{copy}");
        // Again: unchanged, not a second profile.
        w.run(ProfilesCommand::Adopt {
            name: "home".into(),
        })
        .unwrap();
        assert_eq!(w.names(), ["home"]);
    }

    #[test]
    fn adopt_with_no_earlier_sign_in_is_a_usage_error() {
        // No username: nothing is looked up at all.
        let w = World::new(serde_json::json!({}));
        let e = w
            .run(ProfilesCommand::Adopt {
                name: "home".into(),
            })
            .unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert_eq!(w.keychain.reads(), 0);
        // A username with no item behind it: nothing to adopt either.
        let w = World::new(serde_json::json!({"username": OLD}));
        let e = w
            .run(ProfilesCommand::Adopt {
                name: "home".into(),
            })
            .unwrap_err();
        assert_eq!(e.exit_code(), 2);
        assert!(w.names().is_empty());
    }

    #[test]
    fn the_adopted_item_stays_on_a_rename_and_goes_on_a_remove() {
        let w = World::new(serde_json::json!({"username": OLD, "policy": "KIN-1"}));
        w.keychain.set(OLD, &Secret::new("{}")).unwrap();
        w.run(ProfilesCommand::Adopt {
            name: "home".into(),
        })
        .unwrap();
        w.run(ProfilesCommand::Rename {
            from: "home".into(),
            to: "house".into(),
        })
        .unwrap();
        let house = ProfileName::parse("house").unwrap();
        assert_eq!(w.cfg().profiles.legacy_credential(&house), Some(OLD));
        assert!(w.keychain.get(OLD).unwrap().is_some());

        w.run(ProfilesCommand::Remove {
            name: "house".into(),
            force: true,
        })
        .unwrap();
        assert!(w.names().is_empty());
        assert!(w.keychain.get(OLD).unwrap().is_none());
        assert!(w.cfg().legacy.is_empty());
    }

    /// Removing the adopted profile, with the config write failing after its
    /// keychain item went: running the same remove again finishes it.
    #[cfg(unix)]
    #[test]
    fn a_remove_that_fails_after_deleting_the_item_completes_when_run_again() {
        let w = World::new(serde_json::json!({"username": OLD, "policy": "KIN-1"}));
        w.keychain.set(OLD, &Secret::new("{}")).unwrap();
        w.run(ProfilesCommand::Adopt {
            name: "home".into(),
        })
        .unwrap();
        let remove = || ProfilesCommand::Remove {
            name: "home".into(),
            force: true,
        };
        w.config_writable(false);
        let failed = w.run(remove());
        w.config_writable(true);
        assert!(failed.is_err());
        assert!(w.keychain.get(OLD).unwrap().is_none());
        assert_eq!(w.names(), ["home"]);

        w.run(remove()).unwrap();
        assert!(w.names().is_empty());
        assert!(w.cfg().legacy.is_empty());
    }

    /// The `sh` blocks under "Rolling back" in CHANGELOG.md: to 0.2, to this
    /// version again, that after 0.2 deleted its config, and deleting the copies.
    #[cfg(unix)]
    fn rollback_steps() -> [String; 4] {
        let text = include_str!("../CHANGELOG.md");
        let section = text.split_once("\n### Rolling back\n").unwrap().1;
        let section = section.split_once("\n## ").unwrap().0;
        let blocks: Vec<String> = section
            .split("```sh\n")
            .skip(1)
            .map(|block| block.split_once("```").unwrap().0.to_string())
            .collect();
        blocks.try_into().unwrap()
    }

    #[cfg(unix)]
    impl World {
        /// Run `script` with `~/.config/kin` this world's directory, and what it
        /// said when it failed. Only the system's own tools are on its `PATH`
        /// and nothing else is in its environment, so a block that came to name
        /// `kin` could reach neither the installed one nor its keychain.
        fn sh(&self, script: &str) -> Result<(), String> {
            let home = self.root.join("home");
            if !home.exists() {
                std::fs::create_dir_all(home.join(".config")).unwrap();
                std::os::unix::fs::symlink(&self.root, home.join(".config/kin")).unwrap();
            }
            let out = std::process::Command::new("/bin/sh")
                .args(["-c", script])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &home)
                .output()
                .unwrap();
            if out.status.success() {
                return Ok(());
            }
            let said = String::from_utf8_lossy(&out.stderr);
            Err(format!("{}: {said}\n{script}", out.status))
        }

        /// The config and its two copies, each `None` when it is not there.
        fn files(&self) -> [Option<String>; 3] {
            ["", ".profiles", ".pre-profiles"]
                .map(|s| std::fs::read_to_string(self.root.join(format!("config.json{s}"))).ok())
        }

        /// Run `script`, then again: the second run fails and changes nothing.
        fn sh_twice(&self, script: &str) {
            self.sh(script).unwrap();
            let after = self.files();
            self.sh(script).unwrap_err();
            assert_eq!(self.files(), after, "{script}");
        }
    }

    /// The CHANGELOG's steps as written, there and back, each run twice: every
    /// profile has the settings and the sign-in it had, and the copy is 0.2's
    /// newest file.
    #[cfg(unix)]
    #[test]
    fn the_rollback_steps_give_the_profiles_back() {
        let w = World::new(serde_json::json!({"username": OLD, "policy": "KIN-1"}));
        let home = ProfileName::parse("home").unwrap();
        let work = ProfileName::parse("work").unwrap();
        let file = |name: &str| w.root.join(name);
        let set = |name: &ProfileName, key: &str, value: &str| {
            config::update(&w.config, |cfg| {
                cfg.update_settings(name, |s| s.set(key, value))
            })
            .unwrap();
        };
        w.keychain.set(OLD, &Secret::new("{}")).unwrap();
        w.run(ProfilesCommand::Adopt {
            name: "home".into(),
        })
        .unwrap();
        w.run(add("work")).unwrap();
        set(&work, "username", "work@example.com");
        set(&home, "mailbox", "gro:home");
        let work_entry = w.entry("work");
        w.vault.put(&work_entry, &Secret::new("{}")).unwrap();
        let before = std::fs::read_to_string(file("config.json")).unwrap();

        // Back to 0.2, which reads the copy and writes only its own keys.
        let [to_0_2, back, back_after_forget, delete_copies] = rollback_steps();
        w.sh_twice(&to_0_2);
        assert_eq!(w.files()[1].as_deref(), Some(before.as_str()));
        let mut old = w.cfg().legacy;
        assert_eq!(old.username.as_deref(), Some(OLD));
        old.set("policy", "KIN-2").unwrap();
        let newest = serde_json::to_string(&old).unwrap();
        std::fs::write(file("config.json"), &newest).unwrap();

        // And to this version again.
        // The block for a config 0.2 deleted does nothing while there is one.
        let waiting = w.files();
        w.sh(&back_after_forget).unwrap_err();
        assert_eq!(w.files(), waiting);
        w.sh_twice(&back);
        assert_eq!(w.files(), [Some(before), None, Some(newest.clone())]);
        assert_eq!(w.names(), ["home", "work"]);
        let cfg = w.cfg();
        let settings = cfg.settings(&home).unwrap();
        assert_eq!(settings.policy.as_deref(), Some("KIN-1"));
        assert_eq!(settings.mailbox.as_deref(), Some("gro:home"));
        assert_eq!(
            cfg.settings(&work).unwrap().username.as_deref(),
            Some("work@example.com")
        );
        let slot = |name| crate::session::slot(&cfg.profiles, name).unwrap();
        assert_eq!(slot(&home), Slot::Keychain(OLD.into()));
        assert!(w.keychain.get(OLD).unwrap().is_some());
        assert_eq!(slot(&work), Slot::Vault(work_entry.clone().into()));
        assert!(w.vault.contains(&work_entry).unwrap());

        // Later writes leave the copy at 0.2's newest file.
        set(&home, "policy", "KIN-3");
        assert_eq!(
            std::fs::read_to_string(file("config.json.pre-profiles")).unwrap(),
            newest
        );

        // Leaving for good: the added profile goes with the vault's key, and
        // 0.2's config and sign-in stay.
        w.run(ProfilesCommand::Remove {
            name: "work".into(),
            force: true,
        })
        .unwrap();
        assert!(w.vault.names().unwrap().is_empty());
        assert!(w.vault_keys.get(KEY_ACCOUNT).unwrap().is_none());
        w.sh_twice(&to_0_2);
        for _ in 0..2 {
            w.sh(&delete_copies).unwrap();
            assert_eq!(w.files(), [Some(newest.clone()), None, None]);
        }
        assert!(w.keychain.get(OLD).unwrap().is_some());
    }

    /// An adopted profile that was forgotten and signed in again is in the vault:
    /// leaving for good removes it like an added one, and nothing is left.
    #[test]
    fn a_forgotten_adopted_profile_is_removed_from_the_vault() {
        let w = World::new(serde_json::json!({"username": OLD}));
        let home = ProfileName::parse("home").unwrap();
        w.keychain.set(OLD, &Secret::new("{}")).unwrap();
        w.run(ProfilesCommand::Adopt {
            name: "home".into(),
        })
        .unwrap();
        // What `config show` prints, and the steps tell the two apart by.
        let shown = || serde_json::to_string(&w.cfg()).unwrap();
        assert!(shown().contains("legacy_credential"));
        let read = w.cfg().settings(&home).unwrap();
        config::forget_login(&w.config, &w.stored("home"), &read, || {
            w.keychain.delete(OLD)
        })
        .unwrap();
        assert!(!shown().contains("legacy_credential"));

        config::store_login(&w.config, &w.stored("home"), Some(OLD), None).unwrap();
        let Slot::Vault(entry) = crate::session::slot(&w.cfg().profiles, &home).unwrap() else {
            panic!("a forgotten profile signs in to the vault");
        };
        w.vault.put(&entry, &Secret::new("{}")).unwrap();
        assert!(w.vault_keys.get(KEY_ACCOUNT).unwrap().is_some());

        w.run(ProfilesCommand::Remove {
            name: "home".into(),
            force: true,
        })
        .unwrap();
        assert!(!w.vault.contains(&entry).unwrap());
        assert!(w.vault_keys.get(KEY_ACCOUNT).unwrap().is_none());
        assert!(w.keychain.get(OLD).unwrap().is_none());
        assert!(!shown().contains(OLD));
        assert!(!w.root.join("config.json.pre-profiles").exists());
    }

    /// Removing a profile takes its entry when that does not decrypt, and the
    /// vault's key only with the last entry.
    #[test]
    fn a_remove_takes_a_damaged_entry_and_the_key_with_the_last() {
        let w = World::new(serde_json::json!({}));
        let remove = |name: &str| {
            w.run(ProfilesCommand::Remove {
                name: name.into(),
                force: true,
            })
            .unwrap()
        };
        w.run(add("work")).unwrap();
        w.run(add("home")).unwrap();
        let work_entry = w.entry("work");
        w.vault.put(&work_entry, &Secret::new("{}")).unwrap();
        for file in std::fs::read_dir(w.vault.dir()).unwrap().flatten() {
            if !file.file_name().to_string_lossy().starts_with('.') {
                std::fs::write(file.path(), b"PKV1 damaged").unwrap();
            }
        }
        w.vault.put(&w.entry("home"), &Secret::new("{}")).unwrap();

        remove("work");
        assert!(!w.vault.contains(&work_entry).unwrap());
        assert!(w.vault_keys.get(KEY_ACCOUNT).unwrap().is_some());
        remove("home");
        assert!(w.vault_keys.get(KEY_ACCOUNT).unwrap().is_none());
    }

    /// The same steps with no copy to restore, and after 0.2 deleted the config.
    #[cfg(unix)]
    #[test]
    fn the_rollback_steps_lose_nothing_where_a_file_is_missing() {
        let [to_0_2, back, back_after_forget, _] = rollback_steps();
        let config = serde_json::json!({"profiles": {"work": {"policy": "KIN-1"}}});
        let w = World::new(config.clone());
        let kept = Some(config.to_string());

        // No copy: the config is saved and stays, however often it is run.
        for _ in 0..2 {
            w.sh(&to_0_2).unwrap_err();
            assert_eq!(w.files(), [kept.clone(), kept.clone(), None]);
        }

        // 0.2 wrote nothing: this version's own file is not kept as 0.2's.
        w.sh_twice(&back);
        assert_eq!(w.files(), [kept.clone(), None, None]);
        // It did, in either layout: its file is.
        for by_0_2 in [r#"{"policy":"KIN-2"}"#, "{\n  \"policy\": \"KIN-2\"\n}"] {
            let _ = std::fs::remove_file(w.root.join("config.json.pre-profiles"));
            w.sh(&to_0_2).unwrap_err();
            std::fs::write(w.root.join("config.json"), by_0_2).unwrap();
            w.sh_twice(&back);
            assert_eq!(w.files(), [kept.clone(), None, Some(by_0_2.into())]);
        }
        std::fs::remove_file(w.root.join("config.json.pre-profiles")).unwrap();
        w.sh(&to_0_2).unwrap_err();

        // 0.2 signed in, then forgot that login, which deletes its config.
        std::fs::write(w.root.join("config.json.pre-profiles"), "{}").unwrap();
        std::fs::remove_file(w.root.join("config.json")).unwrap();
        w.sh(&back).unwrap_err();
        assert_eq!(w.files(), [None, kept.clone(), Some("{}".into())]);
        w.sh_twice(&back_after_forget);
        assert_eq!(w.files(), [kept, None, None]);
        assert_eq!(w.names(), ["work"]);
    }

    /// Removing a profile whose entries are already gone succeeds.
    #[test]
    fn removing_a_profile_with_nothing_left_succeeds() {
        let w = World::new(serde_json::json!({}));
        w.run(add("work")).unwrap();
        w.run(ProfilesCommand::Remove {
            name: "work".into(),
            force: true,
        })
        .unwrap();
        assert!(w.names().is_empty());
    }
}
