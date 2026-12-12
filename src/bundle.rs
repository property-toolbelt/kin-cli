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

use crate::jar::Jar;

/// The keychain item's contents.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Bundle {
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

/// Read-modify-write of one profile's bundle.
pub fn update(
    store: &dyn BundleStore,
    slot: &Slot,
    change: impl FnOnce(&mut Bundle),
) -> Result<(), CliError> {
    let mut bundle = store.load(slot)?.unwrap_or_default();
    change(&mut bundle);
    if bundle.is_empty() {
        store.delete(slot)?;
        Ok(())
    } else {
        store.save(slot, &bundle)
    }
}

/// The bundle's password as the resolver's keychain source. The resolver
/// asks by account (the login email); the profile's slot is what answers.
pub struct PasswordView<'a> {
    pub store: &'a dyn BundleStore,
    pub slot: &'a Slot,
}

impl KeychainRead for PasswordView<'_> {
    fn service(&self) -> &str {
        self.store.service()
    }
    fn get(&self, _account: &str) -> Result<Option<Secret>, CliError> {
        Ok(self
            .store
            .load(self.slot)?
            .and_then(|b| b.password)
            .map(Secret::new))
    }
}

/// The bundle's parked login as the one-time-code flow's parking slot.
pub struct ParkedView<'a> {
    pub store: &'a dyn BundleStore,
    pub slot: &'a Slot,
}

impl ParkingSlot for ParkedView<'_> {
    fn load(&self) -> Result<Option<ParkedLogin>, CliError> {
        Ok(self.store.load(self.slot)?.and_then(|b| b.parked))
    }
    fn save(&self, parked: &ParkedLogin) -> Result<(), CliError> {
        update(self.store, self.slot, |b| b.parked = Some(parked.clone()))
    }
    fn clear(&self) -> Result<(), CliError> {
        update(self.store, self.slot, |b| b.parked = None)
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
        };
        pk_cli_auth::otp::check_slot_contract(&slot);
    }

    #[test]
    fn parking_keeps_the_password_and_session() {
        let vault = MemVault::default();
        let acct = &Slot::Keychain("pat@example.com".into());
        let mut jar = Jar::new();
        jar.set_cookie("_bright-policy_session=dummy");
        update(&vault, acct, |b| {
            b.password = Some("dummy-password".into());
            b.jar = Some(jar.clone());
        })
        .unwrap();
        let slot = ParkedView {
            store: &vault,
            slot: acct,
        };
        slot.save(&ParkedLogin::new("in-flight", 100)).unwrap();
        slot.clear().unwrap();
        let b = vault.load(acct).unwrap().unwrap();
        assert_eq!(b.password.as_deref(), Some("dummy-password"));
        assert_eq!(b.jar, Some(jar));
        assert!(b.parked.is_none());
    }

    #[test]
    fn an_emptied_bundle_removes_the_item() {
        let vault = MemVault::default();
        let a = Slot::Vault("a/bundle".into());
        update(&vault, &a, |b| b.password = Some("x".into())).unwrap();
        update(&vault, &a, |b| b.password = None).unwrap();
        assert!(vault.load(&a).unwrap().is_none());
    }

    #[test]
    fn the_password_view_reads_only_the_password() {
        let vault = MemVault::default();
        let a = Slot::Vault("a/bundle".into());
        let b = Slot::Vault("b/bundle".into());
        update(&vault, &a, |b| b.password = Some("dummy-password".into())).unwrap();
        let view = PasswordView {
            store: &vault,
            slot: &a,
        };
        assert_eq!(view.get("any").unwrap().unwrap().expose(), "dummy-password");
        let other = PasswordView {
            store: &vault,
            slot: &b,
        };
        assert!(other.get("any").unwrap().is_none());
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
