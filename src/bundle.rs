//! Everything `kin` keeps secret for one profile, as one bundle.
//!
//! The password, the portal session and a login parked while it waits for
//! its one-time code are one JSON value, kept where the profile's
//! [`Slot`] says: the vault entry `<profile>/bundle` (`~/.config/kin/vault/`,
//! under the vault's one keychain key), or, for the profile that adopted the
//! sign-in from before profiles, the keychain item it always used (service
//! `piekstra.kin`, account = the Kin login email), so that item's Always
//! Allow carries over. One value, not three, because on macOS every item a
//! freshly built binary reads is its own permission prompt (SPEC §1.7).
//!
//! Two views over the bundle plug it into the shared crates:
//! [`PasswordView`] is the keychain source of the `SecretResolver`, and
//! [`ParkedView`] is the `ParkingSlot` the one-time-code login parks in.

use std::cell::RefCell;
use std::collections::BTreeMap;

use pk_cli_auth::otp::{ParkedLogin, ParkingSlot};
use pk_cli_auth::profile::Slot;
use pk_cli_auth::vault::Vault;
use pk_cli_core::CliError;
use pk_cli_secrets::{CredentialStore, KeychainRead, Secret};
use serde::{Deserialize, Serialize};

use crate::config::normalize_email;
use crate::jar::Jar;

/// A profile's bundle.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Bundle {
    /// The Kin login email the bundle belongs to. A profile's username can
    /// change, and its slot does not, so a bundle is used only for the login
    /// it names. A bundle written before profiles has none: it belongs to the
    /// email its keychain item is named after.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jar: Option<Jar>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parked: Option<ParkedLogin>,
}

impl std::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bundle")
            .field("account", &self.account)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("jar", &self.jar)
            .field("parked", &self.parked)
            .finish()
    }
}

impl Bundle {
    pub fn is_empty(&self) -> bool {
        self.password.is_none() && self.jar.is_none() && self.parked.is_none()
    }

    pub fn has_session(&self) -> bool {
        self.jar.as_ref().is_some_and(Jar::has_session)
    }

    /// Whether this bundle, kept in `slot`, is login `account`'s. Emails are
    /// compared normalized (`config::normalize_email`), so a bundle stored
    /// under another case of the same email, before or since normalizing, is
    /// still that login's. The keychain item's own name is never changed.
    pub fn belongs_to(&self, slot: &Slot, account: &str) -> bool {
        let same = |a: &str| normalize_email(a) == normalize_email(account);
        match (&self.account, slot) {
            (Some(owner), _) => same(owner),
            (None, Slot::Keychain(item)) => same(item),
            (None, Slot::Vault(_)) => false,
        }
    }
}

/// Login `account`'s bundle in `slot`: `None` when there is none, or when the
/// one there is another login's (the profile's username changed since).
pub fn load(
    store: &dyn BundleStore,
    slot: &Slot,
    account: &str,
) -> Result<Option<Bundle>, CliError> {
    Ok(store
        .load(slot)?
        .filter(|bundle| bundle.belongs_to(slot, account)))
}

/// The vault entry, under `<profile>/`, a profile's bundle is kept in.
pub const ENTRY: &str = "bundle";

/// Where bundles live: the vault or the adopted keychain item in the binary,
/// a map in tests.
pub trait BundleStore {
    fn service(&self) -> &str;
    fn load(&self, slot: &Slot) -> Result<Option<Bundle>, CliError>;
    fn save(&self, slot: &Slot, bundle: &Bundle) -> Result<(), CliError>;
    fn delete(&self, slot: &Slot) -> Result<bool, CliError>;
}

/// The binary's store: the keychain service `piekstra.kin` for the adopted
/// item, and the vault for every other profile.
pub struct Store {
    pub keychain: CredentialStore,
    pub vault: Vault,
}

impl Store {
    pub fn for_binary(bin: &str) -> Result<Self, CliError> {
        Ok(Store {
            keychain: CredentialStore::for_binary(bin),
            vault: Vault::for_binary(bin)?,
        })
    }

    /// `auth logout --forget`: delete the bundle in `slot`, and the vault's key
    /// with the last entry. An entry no profile names (an unfinished rename's)
    /// still needs the key, so the vault itself decides, under its lock.
    pub fn forget(&self, slot: &Slot) -> Result<(), CliError> {
        slot.delete(&self.keychain, &self.vault)?;
        if matches!(slot, Slot::Vault(_)) {
            self.vault.clear_if_empty()?;
        }
        Ok(())
    }
}

impl BundleStore for Store {
    fn service(&self) -> &str {
        self.keychain.service()
    }
    fn load(&self, slot: &Slot) -> Result<Option<Bundle>, CliError> {
        slot.get_json(&self.keychain, &self.vault)
    }
    fn save(&self, slot: &Slot, bundle: &Bundle) -> Result<(), CliError> {
        slot.set_json(&self.keychain, &self.vault, bundle)
    }
    fn delete(&self, slot: &Slot) -> Result<bool, CliError> {
        slot.delete(&self.keychain, &self.vault)
    }
}

/// A slot as one map key, for [`MemVault`].
fn key(slot: &Slot) -> String {
    match slot {
        Slot::Keychain(account) => format!("keychain:{account}"),
        Slot::Vault(entry) => format!("vault:{entry}"),
    }
}

/// An in-memory store, for tests: the real keychain is never touched by
/// `cargo test` (every read from an ad-hoc-signed test binary is a prompt).
#[derive(Default)]
pub struct MemVault {
    items: RefCell<BTreeMap<String, String>>,
}

impl BundleStore for MemVault {
    fn service(&self) -> &str {
        "piekstra.kin.test"
    }
    fn load(&self, slot: &Slot) -> Result<Option<Bundle>, CliError> {
        Ok(self
            .items
            .borrow()
            .get(&key(slot))
            .and_then(|raw| serde_json::from_str(raw).ok()))
    }
    fn save(&self, slot: &Slot, bundle: &Bundle) -> Result<(), CliError> {
        let raw = serde_json::to_string(bundle)
            .map_err(|e| CliError::Other(format!("serializing the bundle: {e}")))?;
        self.items.borrow_mut().insert(key(slot), raw);
        Ok(())
    }
    fn delete(&self, slot: &Slot) -> Result<bool, CliError> {
        Ok(self.items.borrow_mut().remove(&key(slot)).is_some())
    }
}

/// Read-modify-write of login `account`'s bundle in `slot`. Another login's
/// bundle there is not read from: a change replaces it, and a change that
/// leaves nothing (a sign-out) leaves it alone.
pub fn update(
    store: &dyn BundleStore,
    slot: &Slot,
    account: &str,
    change: impl FnOnce(&mut Bundle),
) -> Result<(), CliError> {
    let stored = store.load(slot)?;
    let ours = stored.as_ref().is_some_and(|b| b.belongs_to(slot, account));
    let mut bundle = stored.filter(|_| ours).unwrap_or_default();
    change(&mut bundle);
    if bundle.is_empty() {
        if ours {
            store.delete(slot)?;
        }
        Ok(())
    } else {
        bundle.account = Some(normalize_email(account));
        store.save(slot, &bundle)
    }
}

/// The bundle's password as the resolver's keychain source. The resolver
/// asks by account (the login email); the profile's slot answers, and only
/// with a bundle that is that login's.
pub struct PasswordView<'a> {
    pub store: &'a dyn BundleStore,
    pub slot: &'a Slot,
}

impl KeychainRead for PasswordView<'_> {
    fn service(&self) -> &str {
        self.store.service()
    }
    fn get(&self, account: &str) -> Result<Option<Secret>, CliError> {
        Ok(load(self.store, self.slot, account)?
            .and_then(|b| b.password)
            .map(Secret::new))
    }
}

/// The bundle's parked login as the one-time-code flow's parking slot.
pub struct ParkedView<'a> {
    pub store: &'a dyn BundleStore,
    pub slot: &'a Slot,
    /// The login email the parked login is for.
    pub account: &'a str,
}

impl ParkingSlot for ParkedView<'_> {
    fn load(&self) -> Result<Option<ParkedLogin>, CliError> {
        Ok(load(self.store, self.slot, self.account)?.and_then(|b| b.parked))
    }
    fn save(&self, parked: &ParkedLogin) -> Result<(), CliError> {
        update(self.store, self.slot, self.account, |b| {
            b.parked = Some(parked.clone())
        })
    }
    fn clear(&self) -> Result<(), CliError> {
        update(self.store, self.slot, self.account, |b| b.parked = None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_parked_view_meets_the_slot_contract() {
        let vault = MemVault::default();
        let at = Slot::Vault("work/bundle".into());
        let slot = ParkedView {
            store: &vault,
            slot: &at,
            account: "pat@example.com",
        };
        pk_cli_auth::otp::check_slot_contract(&slot);
    }

    #[test]
    fn parking_keeps_the_password_and_session() {
        let vault = MemVault::default();
        let at = &Slot::Keychain("pat@example.com".into());
        let acct = "pat@example.com";
        let mut jar = Jar::new();
        jar.set_cookie("_bright-policy_session=dummy");
        update(&vault, at, acct, |b| {
            b.password = Some("dummy-password".into());
            b.jar = Some(jar.clone());
        })
        .unwrap();
        let slot = ParkedView {
            store: &vault,
            slot: at,
            account: acct,
        };
        slot.save(&ParkedLogin::new("in-flight", 100)).unwrap();
        slot.clear().unwrap();
        let b = vault.load(at).unwrap().unwrap();
        assert_eq!(b.password.as_deref(), Some("dummy-password"));
        assert_eq!(b.jar, Some(jar));
        assert!(b.parked.is_none());
    }

    #[test]
    fn an_emptied_bundle_removes_the_item() {
        let vault = MemVault::default();
        let a = Slot::Vault("a/bundle".into());
        update(&vault, &a, "pat@example.com", |b| {
            b.password = Some("x".into())
        })
        .unwrap();
        update(&vault, &a, "pat@example.com", |b| b.password = None).unwrap();
        assert!(vault.load(&a).unwrap().is_none());
    }

    #[test]
    fn the_password_view_reads_only_the_password() {
        let vault = MemVault::default();
        let a = Slot::Vault("a/bundle".into());
        let b = Slot::Vault("b/bundle".into());
        update(&vault, &a, "pat@example.com", |b| {
            b.password = Some("dummy-password".into())
        })
        .unwrap();
        let view = PasswordView {
            store: &vault,
            slot: &a,
        };
        assert_eq!(
            view.get("pat@example.com").unwrap().unwrap().expose(),
            "dummy-password"
        );
        // Another login's password is never handed out.
        assert!(view.get("other@example.com").unwrap().is_none());
        let other = PasswordView {
            store: &vault,
            slot: &b,
        };
        assert!(other.get("pat@example.com").unwrap().is_none());
    }

    /// A profile whose username changed: the old login's bundle is neither read
    /// for the new one nor removed by its sign-out, and its first write replaces it.
    #[test]
    fn a_bundle_serves_only_the_login_it_belongs_to() {
        let vault = MemVault::default();
        let at = Slot::Vault("work/bundle".into());
        let mut jar = Jar::new();
        jar.set_cookie("_bright-policy_session=dummy");
        update(&vault, &at, "old@example.com", |b| {
            b.password = Some("old-password".into());
            b.jar = Some(jar.clone());
        })
        .unwrap();
        assert!(load(&vault, &at, "new@example.com").unwrap().is_none());
        update(&vault, &at, "new@example.com", |b| b.jar = None).unwrap();
        assert!(load(&vault, &at, "old@example.com").unwrap().is_some());
        update(&vault, &at, "new@example.com", |b| {
            b.password = Some("new-password".into())
        })
        .unwrap();
        let b = load(&vault, &at, "new@example.com").unwrap().unwrap();
        assert_eq!(b.password.as_deref(), Some("new-password"));
        assert!(
            b.jar.is_none(),
            "the old login's session is not carried over"
        );
        assert!(load(&vault, &at, "old@example.com").unwrap().is_none());
    }

    /// A bundle from before profiles names no login: it is the login its keychain
    /// item is named after, and no other.
    #[test]
    fn a_pre_profiles_bundle_belongs_to_its_items_email() {
        let b = Bundle {
            password: Some("x".into()),
            ..Bundle::default()
        };
        let item = Slot::Keychain("old@example.com".into());
        assert!(b.belongs_to(&item, "old@example.com"));
        assert!(!b.belongs_to(&item, "new@example.com"));
        assert!(!b.belongs_to(&Slot::Vault("work/bundle".into()), "old@example.com"));
    }

    /// A username that differs only in case is the same login: its password and
    /// session are kept, and a write stores the email normalized.
    #[test]
    fn a_case_only_change_keeps_the_bundle() {
        let vault = MemVault::default();
        let at = Slot::Vault("work/bundle".into());
        update(&vault, &at, "pat@example.com", |b| {
            b.password = Some("dummy-password".into())
        })
        .unwrap();
        let b = load(&vault, &at, " PAT@example.com").unwrap().unwrap();
        assert_eq!(b.password.as_deref(), Some("dummy-password"));
        update(&vault, &at, "PAT@example.com", |b| b.jar = None).unwrap();
        assert_eq!(
            vault.load(&at).unwrap().unwrap().account.as_deref(),
            Some("pat@example.com")
        );
    }

    /// A bundle stored before emails were normalized, in mixed case, still
    /// matches; so does a pre-profiles item named in mixed case.
    #[test]
    fn a_mixed_case_bundle_from_before_still_matches() {
        let vault = MemVault::default();
        let at = Slot::Vault("work/bundle".into());
        vault
            .save(
                &at,
                &Bundle {
                    account: Some("Pat@example.com".into()),
                    password: Some("dummy-password".into()),
                    ..Bundle::default()
                },
            )
            .unwrap();
        assert!(load(&vault, &at, "pat@example.com").unwrap().is_some());
        let old = Bundle {
            password: Some("x".into()),
            ..Bundle::default()
        };
        assert!(old.belongs_to(&Slot::Keychain("Pat@example.com".into()), "pat@example.com"));
    }

    /// The vault's key outlives a forgotten profile while any entry is left, one
    /// no profile names included, and goes with the last.
    #[test]
    fn forgetting_the_last_entry_removes_the_vaults_key() {
        use pk_cli_auth::vault::{KeyStore, MemoryKeys, KEY_ACCOUNT};
        let dir = std::env::temp_dir().join(format!("kin-forget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let keys = std::sync::Arc::new(MemoryKeys::new());
        let store = Store {
            // Never reached: both slots are the vault's.
            keychain: CredentialStore::new("piekstra.kin.forget-test"),
            vault: Vault::new(keys.clone(), &dir),
        };
        let work = Slot::Vault("work/bundle".into());
        let stray = Slot::Vault("half-renamed/bundle".into());
        for slot in [&work, &stray] {
            update(&store, slot, "pat@example.com", |b| {
                b.password = Some("dummy-password".into())
            })
            .unwrap();
        }
        store.forget(&work).unwrap();
        assert!(store.load(&work).unwrap().is_none());
        assert!(store.load(&stray).unwrap().is_some());
        assert!(keys.get(KEY_ACCOUNT).unwrap().is_some());

        store.forget(&stray).unwrap();
        assert!(keys.get(KEY_ACCOUNT).unwrap().is_none());
        // Run again after a failure, it has nothing left to do.
        store.forget(&stray).unwrap();
    }

    #[test]
    fn debug_never_shows_the_password() {
        let b = Bundle {
            password: Some("dummy-password".into()),
            ..Bundle::default()
        };
        assert!(!format!("{b:?}").contains("dummy-password"));
    }
}
