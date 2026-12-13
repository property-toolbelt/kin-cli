//! Everything `kin` keeps secret for one profile, as one bundle.
//!
//! The password, the portal session and a login parked while it waits for
//! its one-time code are one JSON value, kept where the profile's
//! [`Slot`] says: the vault entry `<storage name>/bundle` (`~/.config/kin/vault/`,
//! under the vault's one keychain key), or, for the profile that adopted the
//! sign-in from before profiles, the keychain item it always used (service
//! `piekstra.kin`, account = the Kin login email), so that item's Always
//! Allow carries over. One value, not three, because on macOS every item a
//! freshly built binary reads is its own permission prompt (SPEC §1.7).
//!
//! [`ParkedView`] plugs the bundle into the shared crates: the `ParkingSlot` the
//! one-time-code login parks in. The password beside it is sent only through the
//! guard (`session::GuardedLogin`), and what came of its last try is kept with it.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use pk_cli_auth::otp::{ParkedLogin, ParkingSlot};
use pk_cli_auth::password_guard::PasswordGuard;
use pk_cli_auth::profile::Slot;
use pk_cli_auth::refresh_lock::RefreshLock;
use pk_cli_auth::vault::{Held, KeyStore, Vault, KEY_UNUSABLE};
use pk_cli_config::profile::StoredProfile;
use pk_cli_config::ConfigStore;
use pk_cli_core::{CliError, Reason};
use pk_cli_secrets::{CredentialStore, Secret};
use serde::{Deserialize, Serialize};

use crate::config::{normalize_email, Config};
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
    /// What came of the last try of the password, which can stop the next one
    /// (`pk_cli_auth::password_guard`). In the bundle beside the password, so the two
    /// are one write.
    #[serde(flatten)]
    pub guard: PasswordGuard,
    /// Codes an unattended sign-in requested whose email the mailbox never gave, since
    /// the last sign-in. The second stops sign-ins without a person.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub codes_missed: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl Bundle {
    /// Store a sign-in's session, and in the same write clear the count of codes the
    /// mailbox missed: a second write could fail and lose a sign-in that worked.
    pub fn signed_in(&mut self, jar: Jar) {
        self.jar = Some(jar);
        self.codes_missed = 0;
    }
}

impl std::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bundle")
            .field("account", &self.account)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("jar", &self.jar)
            .field("parked", &self.parked)
            .field("guard", &self.guard)
            .field("codes_missed", &self.codes_missed)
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

/// The reason of a stored bundle that is there and does not read: its vault
/// entry does not decrypt, or what it holds is not a bundle. The next sign-in
/// replaces it ([`store_password`]).
pub const UNREADABLE: Reason = Reason::Provider("stored_sign_in_unreadable");

/// Says nothing of what is stored or whose it is.
fn unreadable() -> CliError {
    CliError::Other("the stored sign-in is damaged and cannot be read".into()).because(UNREADABLE)
}

/// Whether `e` says that what is stored can never be read again: a damaged
/// bundle, or a vault whose key is gone. Not a keychain that has yet to answer.
pub fn is_lost(e: &CliError) -> bool {
    matches!(e.reason(), Some(r) if r == UNREADABLE || r == KEY_UNUSABLE)
}

/// Give an error about a lost sign-in the commands that mend it. `command` is
/// the profile's `kin --profile <NAME>`, and `vault` the directory of the vault:
/// with its key lost no command lists or removes an entry that no profile has.
pub fn with_commands(e: CliError, command: &str, vault: &Path) -> CliError {
    match e.reason() {
        Some(r) if r == UNREADABLE => e.with_remedy(format!(
            "run `{command} auth login`, which signs in again and replaces it"
        )),
        // No entry is written either until the last one is gone.
        Some(r) if r == KEY_UNUSABLE => e.with_remedy(format!(
            "run `{command} auth logout --forget`, and the same for every other profile but one \
             made by `kin profiles adopt` (it is not in the vault), then sign in again. If the key \
             is still lost then, delete the files in {}, which removes every sign-in kept there",
            vault.display()
        )),
        _ => e,
    }
}

/// The vault entry, under `<storage name>/`, a profile's bundle is kept in.
pub const ENTRY: &str = "bundle";

/// Where bundles live: the vault or the adopted keychain item in the binary,
/// a map in tests.
pub trait BundleStore {
    fn service(&self) -> &str;
    fn load(&self, slot: &Slot) -> Result<Option<Bundle>, CliError>;
    fn save(&self, slot: &Slot, bundle: &Bundle) -> Result<(), CliError>;
    fn delete(&self, slot: &Slot) -> Result<bool, CliError>;
    /// Run a read and the write that follows from it, with no other command's
    /// write in between.
    fn locked(&self, run: &mut dyn FnMut() -> Result<(), CliError>) -> Result<(), CliError> {
        run()
    }
}

/// The binary's store: the keychain service `piekstra.kin` for the adopted
/// item, and the vault for every other profile.
pub struct Store {
    /// The items of `piekstra.kin`: the adopted profile's bundle.
    pub keychain: Arc<dyn KeyStore>,
    service: String,
    pub vault: Vault,
    /// Reads of the adopted item that give up, for a server.
    bounded: Option<BoundedItem>,
}

/// How long a server waits for the keychain to answer one read.
const SERVER_WAIT: Duration = Duration::from_secs(20);

impl Store {
    pub fn new(keychain: CredentialStore, vault: Vault) -> Self {
        Store {
            service: keychain.service().to_string(),
            keychain: Arc::new(keychain),
            vault,
            bounded: None,
        }
    }

    pub fn for_binary(bin: &str) -> Result<Self, CliError> {
        #[cfg(feature = "test-keys")]
        if let Some(dir) = test_keys::dir()? {
            return Ok(Self::at(Arc::new(test_keys::Files::at(&dir)), &dir));
        }
        Ok(Self::new(
            CredentialStore::for_binary(bin),
            Vault::for_binary(bin)?,
        ))
    }

    /// A store over `keys`, its vault in `dir`: a test's.
    #[cfg(any(test, feature = "test-keys"))]
    pub fn at(keys: Arc<dyn KeyStore>, dir: &Path) -> Self {
        Store {
            service: "piekstra.kin".into(),
            vault: Vault::new(Arc::clone(&keys), dir.join("vault")),
            keychain: keys,
            bounded: None,
        }
    }

    /// [`for_binary`](Self::for_binary) for a server nobody may be watching: a
    /// keychain read that raises a dialog fails after [`SERVER_WAIT`] instead
    /// of blocking the call, and while it is open no call raises another. Make
    /// one for the process: its vault reads the key once and keeps it.
    pub fn for_server(bin: &str) -> Result<Self, CliError> {
        #[cfg(feature = "test-keys")]
        if test_keys::dir()?.is_some() {
            return Self::for_binary(bin);
        }
        Ok(Store {
            service: CredentialStore::for_binary(bin).service().to_string(),
            keychain: Arc::new(CredentialStore::for_binary(bin)),
            vault: Vault::for_binary(bin)?.bound_key_reads(SERVER_WAIT),
            bounded: Some(BoundedItem::new(
                CredentialStore::for_binary(bin),
                SERVER_WAIT,
            )),
        })
    }

    /// What is in `slot`: nothing, a bundle, or one that is lost ([`is_lost`]). An
    /// error is the keychain's not having given it.
    pub fn held(&self, slot: &Slot) -> Result<Held<Bundle>, CliError> {
        match self.load(slot) {
            Ok(None) => Ok(Held::Nothing),
            Ok(Some(bundle)) => Ok(Held::Is(bundle)),
            Err(e) if is_lost(&e) => Ok(Held::Lost(e)),
            Err(e) => Err(e),
        }
    }

    /// Whether a sign-in to `slot` could be stored, before a password is read or
    /// a code is sent.
    pub fn before_signin(&self, slot: &Slot) -> Result<(), CliError> {
        match slot {
            Slot::Vault(_) => self.vault.before_signin(),
            Slot::Keychain(_) => self.keychain.reach().failure().map_or(Ok(()), Err),
        }
    }

    /// `auth logout --forget`: delete the bundle in `slot`, and the vault's key
    /// with the last entry. An entry no profile names (an unfinished rename's)
    /// still needs the key, so the vault itself decides, under its lock.
    pub fn forget(&self, slot: &Slot) -> Result<(), CliError> {
        self.delete_slot(slot)?;
        if matches!(slot, Slot::Vault(_)) {
            self.vault.clear_if_empty()?;
        }
        Ok(())
    }

    fn delete_slot(&self, slot: &Slot) -> Result<bool, CliError> {
        match slot {
            Slot::Keychain(account) => self.keychain.delete(account),
            Slot::Vault(entry) if entry.spared() => Ok(false),
            Slot::Vault(entry) => self.vault.delete(entry),
        }
    }
}

impl BundleStore for Store {
    fn service(&self) -> &str {
        &self.service
    }
    fn load(&self, slot: &Slot) -> Result<Option<Bundle>, CliError> {
        let stored = match (slot, &self.bounded) {
            (Slot::Keychain(account), Some(bounded)) => bounded.get(account),
            (Slot::Keychain(account), None) => self.keychain.get(account),
            (Slot::Vault(entry), _) => self.vault.get(entry.own()?),
        }
        .map_err(|e| match e.reason() {
            Some(Reason::CredentialUnreadable) => unreadable(),
            _ => e,
        })?;
        stored.as_ref().map(decode).transpose()
    }
    fn save(&self, slot: &Slot, bundle: &Bundle) -> Result<(), CliError> {
        match slot {
            Slot::Keychain(account) => {
                let json = serde_json::to_string(bundle)
                    .map_err(|e| CliError::Other(format!("serializing the bundle: {e}")))?;
                self.keychain.set(account, &Secret::new(json))
            }
            Slot::Vault(entry) => self.vault.put_json(entry.own()?, bundle),
        }
    }
    fn delete(&self, slot: &Slot) -> Result<bool, CliError> {
        self.delete_slot(slot)
    }
}

fn decode(stored: &Secret) -> Result<Bundle, CliError> {
    serde_json::from_str(stored.expose()).map_err(|_| unreadable())
}

type ItemRead = Result<Option<Secret>, CliError>;

/// A read in the background: the account asked for, and what the keychain
/// answered with when it did.
type Waiting = (String, Receiver<(Instant, ItemRead)>);

/// Keychain reads that give up after `wait`, as `Vault::bound_key_reads` holds
/// the vault's key to: one that has not answered goes on in the background, and
/// until it does every read fails at once instead of raising another dialog.
/// Its answer then serves the next read, so one "Allow" is not lost, if that
/// comes within `wait` of it. An older one is dropped and the item read again:
/// unlike the vault's key, it changes with every sign-in and logout.
struct BoundedItem {
    keys: Arc<dyn KeyStore>,
    wait: Duration,
    waiting: Mutex<Option<Waiting>>,
}

impl BoundedItem {
    fn new(keys: impl KeyStore + 'static, wait: Duration) -> Self {
        BoundedItem {
            keys: Arc::new(keys),
            wait,
            waiting: Mutex::new(None),
        }
    }

    fn get(&self, account: &str) -> ItemRead {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((asked, answer)) = waiting.take() {
            match answer.try_recv() {
                Ok((at, read)) if asked == account && at.elapsed() <= self.wait => return read,
                Err(TryRecvError::Empty) => {
                    *waiting = Some((asked, answer));
                    return Err(unanswered());
                }
                // An old answer, another account's, or a read that died: ask anew.
                Ok(_) | Err(TryRecvError::Disconnected) => {}
            }
        }
        let (tx, answer) = mpsc::channel();
        let (keys, asked) = (Arc::clone(&self.keys), account.to_string());
        std::thread::spawn(move || {
            let read = keys.get(&asked);
            let _ = tx.send((Instant::now(), read));
        });
        match answer.recv_timeout(self.wait) {
            Ok((_, read)) => read,
            Err(RecvTimeoutError::Timeout) => {
                *waiting = Some((account.to_string(), answer));
                Err(unanswered())
            }
            Err(RecvTimeoutError::Disconnected) => Err(CliError::Keychain(
                "the keychain read ended without an answer".into(),
            )),
        }
    }
}

/// The reason is the one the vault gives for the same.
fn unanswered() -> CliError {
    CliError::Auth("the keychain has not yet answered whether kin may read its item".into())
        .because(Reason::KeyNotRead)
        .with_remedy("answer the keychain dialog, choosing Always Allow, then try again")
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
    let mut change = Some(change);
    store.locked(&mut || {
        let stored = store.load(slot)?;
        match change.take() {
            Some(change) => apply(store, slot, account, stored, change),
            None => Ok(()),
        }
    })
}

/// [`update`] for a command that only read: it keeps up the session it used. A
/// profile that was removed ([`GONE`]) or is another login's by now
/// ([`ACCOUNT_MISMATCH`]) keeps nothing, and that is no failure: what was read
/// was the login's the command started for.
pub fn write_back(
    store: &dyn BundleStore,
    slot: &Slot,
    account: &str,
    change: impl FnOnce(&mut Bundle),
) -> Result<(), CliError> {
    match update(store, slot, account, change) {
        Err(e) if [Some(GONE), Some(ACCOUNT_MISMATCH)].contains(&e.reason()) => Ok(()),
        written => written,
    }
}

/// Store login `account`'s password, for a sign-in: as [`update`], but a bundle
/// that does not read ([`UNREADABLE`]) is replaced, so signing in again mends it.
pub fn store_password(
    store: &dyn BundleStore,
    slot: &Slot,
    account: &str,
    password: String,
) -> Result<(), CliError> {
    store.locked(&mut || {
        let stored = readable(store.load(slot))?;
        let password = password.clone();
        let guard = PasswordGuard::for_new_password()?;
        apply(store, slot, account, stored, |b| {
            b.password = Some(password);
            // What came of an earlier password says nothing about this one.
            b.guard = guard;
            b.codes_missed = 0;
        })
    })
}

/// A load for a sign-in, to which a bundle that does not read is none.
pub fn readable(loaded: Result<Option<Bundle>, CliError>) -> Result<Option<Bundle>, CliError> {
    match loaded {
        Err(e) if e.reason() == Some(UNREADABLE) => Ok(None),
        other => other,
    }
}

/// [`update`] of what was `stored`, for a caller that looked at it.
pub(crate) fn apply(
    store: &dyn BundleStore,
    slot: &Slot,
    account: &str,
    stored: Option<Bundle>,
    change: impl FnOnce(&mut Bundle),
) -> Result<(), CliError> {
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

/// The reason of a write refused because the profile was removed meanwhile.
pub const GONE: Reason = Reason::Provider("profile_removed");

/// The reason of a write refused because the profile is now for another Kin
/// login than the one the command started for.
pub const ACCOUNT_MISMATCH: Reason = Reason::AccountMismatch;

/// The store for one command as one login: it writes under the refresh lock,
/// and only while its profile is there and still that login's. A removal, or a
/// sign-in as another login, stays as it was.
pub struct Guarded<'a> {
    pub store: Store,
    pub config: &'a ConfigStore,
    pub lock: RefreshLock,
    pub profile: StoredProfile,
    /// The login the command started for.
    pub account: Option<String>,
    /// Set while this holds the lock, which cannot be taken twice.
    pub held: Cell<bool>,
}

impl Guarded<'_> {
    pub(crate) fn check(&self) -> Result<(), CliError> {
        let cfg: Config = self.config.load()?;
        let name = (cfg.profiles.holder(&self.profile)).map_err(|e| e.because(GONE))?;
        let now = cfg.settings(&name)?.username;
        let same = |a: &Option<String>| a.as_deref().map(normalize_email);
        if same(&now) == same(&self.account) {
            return Ok(());
        }
        Err(CliError::Auth(format!(
            "profile `{name}` was changed to another Kin login while this command ran; nothing \
             was stored"
        ))
        .because(ACCOUNT_MISMATCH)
        .with_remedy(format!(
            "check the profile's username with `kin --profile {name} config show`, then run the \
             command again"
        )))
    }
}

impl BundleStore for Guarded<'_> {
    fn service(&self) -> &str {
        self.store.service()
    }
    fn load(&self, slot: &Slot) -> Result<Option<Bundle>, CliError> {
        self.store.load(slot)
    }
    fn save(&self, slot: &Slot, bundle: &Bundle) -> Result<(), CliError> {
        self.locked(&mut || self.store.save(slot, bundle))
    }
    fn delete(&self, slot: &Slot) -> Result<bool, CliError> {
        self.store.delete(slot)
    }
    fn locked(&self, run: &mut dyn FnMut() -> Result<(), CliError>) -> Result<(), CliError> {
        if self.held.get() {
            return run();
        }
        self.lock.store_signin(|| {
            self.check()?;
            self.held.set(true);
            let done = run();
            self.held.set(false);
            done
        })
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

    /// A config with the profile `work` for `someone@example.com`, a vault with
    /// its key in memory, and the store of a command that runs as it.
    struct World {
        dir: std::path::PathBuf,
        config: ConfigStore,
        keys: Arc<pk_cli_auth::vault::MemoryKeys>,
    }

    const ME: &str = "someone@example.com";

    impl World {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("kin-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let config = ConfigStore::new("kin")
                .with_override(Some(dir.join("config.json")))
                .with_lock_dir(dir.clone());
            let w = World {
                dir,
                config,
                keys: Arc::default(),
            };
            w.change(|cfg| {
                cfg.profiles.add(name_of("work"));
                cfg.update_settings(&name_of("work"), |s| s.set("username", ME))
            });
            w
        }

        fn change(&self, change: impl FnOnce(&mut Config) -> Result<(), CliError>) {
            crate::config::update(&self.config, change).unwrap();
        }

        fn store(&self, keys: impl KeyStore + 'static) -> (Guarded<'_>, Slot) {
            let cfg: Config = self.config.load().unwrap();
            let vault = Vault::new(keys, self.dir.join("vault"));
            let store = Guarded {
                // Never used: the profile's bundle is in the vault.
                store: Store::new(CredentialStore::new("piekstra.kin.hermetic-tests"), vault),
                config: &self.config,
                lock: RefreshLock::for_test(),
                profile: cfg.profiles.stored(&name_of("work")).unwrap(),
                account: Some(ME.into()),
                held: Cell::default(),
            };
            let slot = crate::session::slot(&cfg.profiles, &name_of("work")).unwrap();
            (store, slot)
        }
    }

    fn name_of(n: &str) -> pk_cli_config::profile::ProfileName {
        pk_cli_config::profile::ProfileName::parse(n).unwrap()
    }

    /// What a command stores goes to its profile also after a rename, and
    /// nowhere once the profile was removed or is for another login.
    #[test]
    fn a_command_stores_only_for_the_login_it_started_for() {
        let w = World::new("guarded");
        let (store, slot) = w.store(w.keys.clone());
        let keep = |password: &str| store_password(&store, &slot, ME, password.into());
        let kept = || load(&store, &slot, ME).unwrap().unwrap().password;
        keep("one").unwrap();

        w.change(|cfg| {
            cfg.profiles.rename(&name_of("work"), &name_of("office"))?;
            cfg.profiles.add(name_of("work"));
            Ok(())
        });
        keep("two").unwrap();
        assert_eq!(kept().as_deref(), Some("two"));

        let login = |email: &str| {
            w.change(|cfg| cfg.update_settings(&name_of("office"), |s| s.set("username", email)))
        };
        login("other@example.com");
        let e = keep("three").unwrap_err();
        assert_eq!((e.exit_code(), e.reason()), (3, Some(ACCOUNT_MISMATCH)));
        login(ME);

        w.change(|cfg| {
            cfg.profiles.remove(&name_of("office"));
            Ok(())
        });
        assert_eq!(keep("four").unwrap_err().reason(), Some(GONE));
        assert_eq!(kept().as_deref(), Some("two"));
        std::fs::remove_dir_all(&w.dir).unwrap();
    }

    /// Every session a logout deletes is ended, also one stored meanwhile. The
    /// password stays without `--forget`. Another login's bundle, and one whose
    /// key was not given, are not touched.
    #[test]
    fn a_logout_ends_every_session_it_deletes() {
        use pk_cli_auth::vault::Refusal;
        let jar = |value: &str| {
            let mut jar = Jar::new();
            jar.set_cookie(&format!("{}={value}", crate::jar::SESSION_COOKIE));
            jar
        };
        for forget in [false, true] {
            let w = World::new(&format!("logout-{forget}"));
            let (store, slot) = w.store(w.keys.clone());
            store_password(&store, &slot, ME, "kept".into()).unwrap();
            let sign_in = |value: &str| {
                let jar = jar(value);
                update(&store.store, &slot, ME, |b| b.jar = Some(jar)).unwrap()
            };
            sign_in("first");
            let ended = RefCell::new(Vec::new());
            let end = |jar: &Jar| {
                if ended.borrow().is_empty() {
                    sign_in("second");
                }
                ended.borrow_mut().push(jar.clone());
                true
            };
            for how in Refusal::ALL {
                w.keys.refuse(how);
                let (fresh, _) = w.store(w.keys.clone());
                let e = crate::session::sign_out(&fresh, &slot, ME, forget, &end).unwrap_err();
                assert!(e.key_not_given(), "{how:?}: {e}");
                w.keys.reconnect();
            }
            let done = crate::session::sign_out(&store, &slot, ME, forget, &end).unwrap();
            assert_eq!(done.ended, Some(true));
            assert!(ended.take() == [jar("first"), jar("second")]);
            let left = load(&store, &slot, ME).unwrap();
            assert_eq!(left.is_none(), forget);
            assert!(left.is_none_or(|b| b.jar.is_none() && b.password.is_some()));

            // Another login's by now.
            let theirs = jar("theirs");
            update(&store.store, &slot, "new@example.com", |b| {
                b.jar = Some(theirs)
            })
            .unwrap();
            let ended = Cell::new(0);
            let end = |_: &Jar| {
                ended.set(ended.get() + 1);
                true
            };
            crate::session::sign_out(&store, &slot, ME, forget, &end).unwrap();
            // `--forget` deletes it, so it is ended too.
            let left = load(&store, &slot, "new@example.com").unwrap();
            assert_eq!((left.is_none(), ended.get()), (forget, usize::from(forget)));
            std::fs::remove_dir_all(&w.dir).unwrap();
        }
    }

    /// One sign-out Kin did not confirm is said, also beside one that it did.
    #[test]
    fn a_sign_out_that_is_not_confirmed_is_said() {
        use crate::session::{sign_out, sign_out_note};
        let w = World::new("unconfirmed");
        let (store, slot) = w.store(w.keys.clone());
        let sign_in = |value: &str| {
            let mut jar = Jar::new();
            jar.set_cookie(&format!("{}={value}", crate::jar::SESSION_COOKIE));
            update(&store.store, &slot, ME, |b| b.jar = Some(jar)).unwrap()
        };
        for confirmed in [[true, false], [false, true]] {
            sign_in("first");
            let asked = Cell::new(0);
            let end = |_: &Jar| {
                let n = asked.replace(asked.get() + 1);
                if n == 0 {
                    sign_in("second");
                }
                confirmed[n]
            };
            let done = sign_out(&store, &slot, ME, false, &end).unwrap();
            assert_eq!((asked.get(), done.ended), (2, Some(false)));
            let (said, warning) = sign_out_note(&done);
            assert_eq!(said, "session cleared");
            assert!(warning.unwrap().contains("did not confirm"));
        }
        sign_in("last");
        let done = sign_out(&store, &slot, ME, false, &|_| true).unwrap();
        assert_eq!(sign_out_note(&done), ("signed out of Kin", None));
        let done = sign_out(&store, &slot, ME, false, &|_| panic!("ended")).unwrap();
        assert_eq!(sign_out_note(&done), ("session cleared", None));
        // Gone unread, it is said too.
        sign_in("lost");
        w.keys.forget();
        let (fresh, _) = w.store(w.keys.clone());
        let done = sign_out(&fresh, &slot, ME, true, &|_| panic!("ended")).unwrap();
        assert!(sign_out_note(&done).1.unwrap().contains("did not read"));
        std::fs::remove_dir_all(&w.dir).unwrap();
    }

    /// With the key lost no command removes an entry no profile has, so the
    /// remedy says where the files are.
    #[test]
    fn a_lost_keys_remedy_names_the_vaults_directory() {
        let w = World::new("lost-remedy");
        let (store, slot) = w.store(w.keys.clone());
        store_password(&store, &slot, ME, "x".into()).unwrap();
        w.keys.forget();
        let (store, _) = w.store(w.keys.clone());
        let e = with_commands(store.load(&slot).unwrap_err(), "kin --profile work", &w.dir);
        assert_eq!(e.reason(), Some(KEY_UNUSABLE));
        let says = e.remedy().unwrap();
        assert!(
            says.contains("`kin --profile work auth logout --forget`"),
            "{says}"
        );
        assert!(says.contains(&w.dir.display().to_string()), "{says}");
        assert!(says.contains("removes every sign-in kept there"), "{says}");
        std::fs::remove_dir_all(&w.dir).unwrap();
    }

    /// A key that was not given is not lost: a logout and a new sign-in stop
    /// there, and what is stored stays.
    #[test]
    fn a_key_that_is_not_given_is_not_a_lost_sign_in() {
        use pk_cli_auth::vault::Refusal;
        let w = World::new("refused");
        let (given, slot) = w.store(w.keys.clone());
        store_password(&given, &slot, ME, "kept".into()).unwrap();
        for how in Refusal::ALL.map(Some).into_iter().chain([None]) {
            match how {
                Some(how) => w.keys.refuse(how),
                None => w.keys.cut_off(),
            }
            let (store, slot) = w.store(w.keys.clone());
            let e = store.store.before_signin(&slot).unwrap_err();
            assert!(e.key_not_given(), "{how:?}: {e}");
            assert!(store.store.held(&slot).unwrap_err().key_not_given());
            let e = store_password(&store, &slot, ME, "new".into()).unwrap_err();
            assert!(e.key_not_given(), "{how:?}: {e}");
            w.keys.reconnect();
        }
        let kept = load(&given, &slot, ME).unwrap().unwrap().password;
        assert_eq!(kept.as_deref(), Some("kept"));
        // With the key gone it is lost.
        let (store, slot) = w.store(pk_cli_auth::vault::MemoryKeys::new());
        assert!(is_lost(&load(&store, &slot, ME).unwrap_err()));
        std::fs::remove_dir_all(&w.dir).unwrap();
    }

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
        let store = Store::new(
            // Never reached: both slots are the vault's.
            CredentialStore::new("piekstra.kin.forget-test"),
            Vault::new(keys.clone(), &dir),
        );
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

    /// A vault entry that does not decrypt, and one that holds no bundle: every
    /// read says so without quoting it, a sign-in replaces it, a forget removes it.
    #[test]
    fn a_damaged_entry_is_replaced_by_a_sign_in_and_removed_by_a_forget() {
        use pk_cli_auth::vault::MemoryKeys;
        let dir = std::env::temp_dir().join(format!("kin-damaged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(
            CredentialStore::new("piekstra.kin.damaged-test"),
            Vault::new(MemoryKeys::new(), &dir),
        );
        let at = Slot::Vault("work/bundle".into());
        let email = "pat@example.com";
        let spoil: [&dyn Fn(); 2] = [
            &|| {
                // Only the entry: the vault's own files start with a dot.
                for file in std::fs::read_dir(&dir).unwrap().flatten() {
                    if !file.file_name().to_string_lossy().starts_with('.') {
                        std::fs::write(file.path(), b"PKV1 damaged").unwrap();
                    }
                }
            },
            &|| {
                store
                    .vault
                    .put("work/bundle", &Secret::new("\"dummy-fragment\""))
                    .unwrap()
            },
        ];
        for spoil in spoil {
            let sign_in = || {
                store_password(&store, &at, email, "dummy-password".into()).unwrap();
                update(&store, &at, email, |b| b.parked = None).unwrap();
                let b = load(&store, &at, email).unwrap().unwrap();
                assert_eq!(b.password.as_deref(), Some("dummy-password"));
            };
            sign_in();
            spoil();
            let e = load(&store, &at, email).unwrap_err();
            assert!(is_lost(&e), "{e:?}");
            assert!(!format!("{e:?}").contains("dummy-fragment"), "{e:?}");
            let shown = with_commands(e, "kin --profile work", Path::new("/vault")).to_string();
            assert!(shown.contains("`kin --profile work auth login`"), "{shown}");
            // Nothing but a sign-in writes over it.
            assert!(update(&store, &at, email, |b| b.jar = None).is_err());
            sign_in();

            spoil();
            store.forget(&at).unwrap();
            assert!(store.load(&at).unwrap().is_none());
        }
    }

    /// A keychain item whose first read waits on a dialog; later ones do not.
    #[derive(Clone)]
    struct Dialog {
        item: Arc<Mutex<Option<&'static str>>>,
        reads: Arc<std::sync::atomic::AtomicUsize>,
        allow: Arc<Mutex<Receiver<()>>>,
        answered: mpsc::Sender<()>,
    }

    impl KeyStore for Dialog {
        fn get(&self, _: &str) -> Result<Option<Secret>, CliError> {
            use std::sync::atomic::Ordering;
            let first = self.reads.fetch_add(1, Ordering::SeqCst) == 0;
            if first {
                self.allow.lock().unwrap().recv().unwrap();
            }
            let read = self.item.lock().unwrap().map(Secret::new);
            if first {
                self.answered.send(()).unwrap();
            }
            Ok(read)
        }
        fn set(&self, _: &str, _: &Secret) -> Result<(), CliError> {
            unreachable!()
        }
        fn delete(&self, _: &str) -> Result<bool, CliError> {
            unreachable!()
        }
    }

    const EMAIL: &str = "pat@example.com";

    /// A bounded read of `Dialog` that gave up, and the answer given since.
    fn answered_late(wait: Duration) -> (BoundedItem, Dialog) {
        let (press, allow) = mpsc::channel();
        let (answered, landed) = mpsc::channel();
        let keychain = Dialog {
            item: Arc::new(Mutex::new(Some("old session"))),
            reads: Arc::default(),
            allow: Arc::new(Mutex::new(allow)),
            answered,
        };
        let item = BoundedItem::new(keychain.clone(), wait);
        for _ in 0..3 {
            let e = item.get(EMAIL).unwrap_err();
            assert_eq!(e.reason(), Some(Reason::KeyNotRead));
        }
        assert_eq!(keychain.reads(), 1, "one dialog, however many calls");
        press.send(()).unwrap();
        landed.recv().unwrap();
        (item, keychain)
    }

    impl Dialog {
        fn reads(&self) -> usize {
            self.reads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    /// The next read that answers.
    fn next(item: &BoundedItem) -> Option<String> {
        (0..500)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(10));
                item.get(EMAIL).ok()
            })
            .expect("the keychain answers")
            .map(|read| read.expose().to_string())
    }

    /// A keychain that does not answer: the read gives up, no second one is made
    /// while it waits, and its answer serves a call made soon after.
    #[test]
    fn a_bounded_read_gives_up_and_asks_once() {
        let (item, keychain) = answered_late(Duration::from_secs(1));
        assert_eq!(next(&item).as_deref(), Some("old session"));
        assert_eq!(keychain.reads(), 1);
        // It serves one call; the next reads the item.
        assert_eq!(next(&item).as_deref(), Some("old session"));
        assert_eq!(keychain.reads(), 2);
    }

    /// An answer nobody called for in time is dropped: the item is read again, so
    /// a sign-in or a logout made meanwhile holds.
    #[test]
    fn a_late_answer_does_not_outlive_a_sign_in_or_a_logout() {
        for now in [Some("new session"), None] {
            let wait = Duration::from_millis(50);
            let (item, keychain) = answered_late(wait);
            *keychain.item.lock().unwrap() = now;
            std::thread::sleep(wait * 4);
            assert_eq!(next(&item).as_deref(), now);
            assert!(keychain.reads() > 1);
        }
    }

    /// A bundle with a record of a refused password, and two missed codes.
    fn guarded_bundle() -> Bundle {
        use pk_cli_auth::password_guard::{send_password, PasswordGuard, Sender, Unsigned, Why};
        let mut b = Bundle {
            password: Some("dummy-password".into()),
            guard: PasswordGuard::for_new_password().unwrap(),
            codes_missed: 2,
            ..Bundle::default()
        };
        let refused = send_password(
            &mut b,
            |b| &mut b.guard,
            1_700_000_000,
            Sender::Run,
            |_| Ok(()),
            |_| CliError::Auth("blocked".into()),
            |_| -> Result<(), Unsigned> {
                Err(Unsigned::because(
                    Why::Refused,
                    CliError::Auth("refused".into()),
                ))
            },
        );
        assert!(refused.is_err());
        assert!(b.guard.record().is_some());
        b
    }

    /// The record and the count go out and come back; 0.4.0's reader skips both.
    #[test]
    fn a_bundle_keeps_its_record_and_count() {
        let b = guarded_bundle();
        let json = serde_json::to_string(&b).unwrap();
        let back: Bundle = serde_json::from_str(&json).unwrap();
        assert_eq!(back.guard, b.guard);
        assert_eq!(back.codes_missed, 2);
        assert_eq!(back.password.as_deref(), Some("dummy-password"));
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(v["password_block"].is_object(), "{v}");
        assert_eq!(v["codes_missed"], 2);
    }

    /// A bundle 0.4.0 wrote has neither: no record, nothing missed, and it reads.
    #[test]
    fn a_bundle_from_before_the_guard_reads_as_nothing_on_record() {
        let json = r#"{"account":"someone@example.com","password":"dummy-password","jar":null}"#;
        let b: Bundle = serde_json::from_str(json).unwrap();
        assert!(b.guard.record().is_none());
        assert_eq!(b.codes_missed, 0);
        let v = serde_json::to_value(&b).unwrap();
        assert!(
            v.get("codes_missed").is_none() && v.get("password_block").is_none(),
            "{v}"
        );
    }

    /// Kin's own `save`, `load` and `delete` (over a `KeyStore`, for the tests' keychain)
    /// do what the shared `Slot` methods do with a vault entry another profile adopted:
    /// no read, no write, and a delete that leaves it.
    #[test]
    fn a_vault_entry_another_profile_adopted_is_left_as_the_shared_slot_leaves_it() {
        use pk_cli_auth::profile::ADOPTED_BY_ANOTHER_PROFILE;
        let dir = std::env::temp_dir().join(format!("kin-spared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let keys = Arc::new(pk_cli_auth::vault::MemoryKeys::new());
        let store = Store::at(keys, &dir);
        let profiles: pk_cli_config::profile::Profiles = serde_json::from_str(&format!(
            r#"{{"work":{{}},"owner1":{{"legacy_credential":"work/{ENTRY}"}}}}"#
        ))
        .unwrap();
        let adopted = format!("work/{ENTRY}");
        store.vault.put_json(&adopted, &guarded_bundle()).unwrap();
        let slot = Slot::of(&profiles, &name_of("work"), ENTRY).unwrap();
        assert!(
            matches!(&slot, Slot::Vault(entry) if entry.spared()),
            "{slot:?}"
        );

        let mine = Bundle::default();
        for e in [
            store.load(&slot).map(|_| ()).unwrap_err(),
            store.save(&slot, &mine).unwrap_err(),
        ] {
            assert_eq!(
                (e.exit_code(), e.reason()),
                (1, Some(ADOPTED_BY_ANOTHER_PROFILE)),
                "{e}"
            );
        }
        assert!(!store.delete(&slot).unwrap());
        assert!(store.vault.get(&adopted).unwrap().is_some());

        // The shared methods, over the same vault, answer the same.
        let keychain = CredentialStore::new("piekstra.kin.hermetic-tests");
        let shared = slot
            .get_json::<Bundle>(&keychain, &store.vault)
            .unwrap_err();
        assert_eq!(shared.reason(), Some(ADOPTED_BY_ANOTHER_PROFILE));
        assert!(!slot.delete(&keychain, &store.vault).unwrap());
        assert!(store.vault.get(&adopted).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The adopted keychain item holds the bundle as JSON text, as the shared
    /// `set_json` writes it and `get_json` reads it, and a delete removes it.
    #[test]
    fn the_adopted_item_holds_the_bundle_as_json() {
        let dir = std::env::temp_dir().join(format!("kin-adopted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let keys = Arc::new(pk_cli_auth::vault::MemoryKeys::new());
        let store = Store::at(keys.clone(), &dir);
        let slot = Slot::Keychain(ME.into());
        let b = guarded_bundle();
        store.save(&slot, &b).unwrap();

        let item = keys.get(ME).unwrap().unwrap();
        let read: Bundle = serde_json::from_str(item.expose()).unwrap();
        assert_eq!(
            serde_json::to_value(&read).unwrap(),
            serde_json::to_value(&b).unwrap()
        );
        assert_eq!(store.load(&slot).unwrap().unwrap().guard, b.guard);

        assert!(store.delete(&slot).unwrap());
        assert!(keys.get(ME).unwrap().is_none());
        assert!(store.load(&slot).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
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

/// In a tests' run (`KIN_TEST_KEYS`, feature `test-keys`), the portal the test runs on
/// 127.0.0.1 (`KIN_TEST_PORTAL`), and no other: a run that names none, or one off this
/// machine, stops before any request. `None` outside a tests' run.
#[cfg(feature = "test-keys")]
pub fn test_portal() -> Result<Option<String>, CliError> {
    if test_keys::dir()?.is_none() {
        return Ok(None);
    }
    match std::env::var("KIN_TEST_PORTAL") {
        Ok(base) if base.starts_with("http://127.0.0.1:") => Ok(Some(base)),
        _ => Err(CliError::Usage(
            "a run with KIN_TEST_KEYS talks to a portal on 127.0.0.1 alone (KIN_TEST_PORTAL)"
                .into(),
        )),
    }
}

/// The keychain of the black-box tests: files under their own home. Each `kin` a test
/// runs is a new build, which a keychain item would make macOS ask about. In a build with
/// the feature `test-keys` alone, which no release has, so no variable moves a secret of
/// an installed `kin` into a file.
#[cfg(feature = "test-keys")]
pub(crate) mod test_keys {
    use std::path::{Path, PathBuf};

    use pk_cli_auth::vault::KeyStore;
    use pk_cli_core::private_file::{self, Replace};
    use pk_cli_core::CliError;
    use pk_cli_secrets::{Reach, Secret};

    /// The test's `kin` directory, when `$KIN_TEST_KEYS` is set.
    pub fn dir() -> Result<Option<PathBuf>, CliError> {
        let set = |name| std::env::var_os(name).filter(|v| !v.is_empty());
        if set("KIN_TEST_KEYS").is_none() {
            return Ok(None);
        }
        match set("XDG_CONFIG_HOME") {
            Some(base) => Ok(Some(PathBuf::from(base).join("kin"))),
            None => Err(CliError::Usage(
                "KIN_TEST_KEYS goes with XDG_CONFIG_HOME, so a test's sign-ins are never the \
                 owner's"
                    .into(),
            )),
        }
    }

    /// Owner-only files in an owner-only directory, one for each item.
    pub struct Files(PathBuf);

    impl Files {
        pub fn at(dir: &Path) -> Self {
            Self(dir.join("test-keys"))
        }
    }

    fn failed(e: std::io::Error) -> CliError {
        CliError::Keychain(format!("the test's key file: {e}"))
    }

    impl KeyStore for Files {
        fn get(&self, account: &str) -> Result<Option<Secret>, CliError> {
            match std::fs::read_to_string(self.0.join(account)) {
                Ok(v) => Ok(Some(Secret::new(v))),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(failed(e)),
            }
        }
        fn set(&self, account: &str, value: &Secret) -> Result<(), CliError> {
            private_file::create_dir_all(&self.0).map_err(failed)?;
            let bytes = value.expose().as_bytes();
            private_file::write(&self.0.join(account), bytes, Replace::Always).map_err(failed)
        }
        fn delete(&self, account: &str) -> Result<bool, CliError> {
            match std::fs::remove_file(self.0.join(account)) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(failed(e)),
            }
        }
        fn reach(&self) -> Reach {
            Reach::Reachable
        }
    }
}
