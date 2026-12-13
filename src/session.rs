//! Signing in, and reading the portal with a stored session.
//!
//! A read replays the stored session. When Kin has let it lapse, the read
//! signs in again once — the stored password, the code from the mailbox when
//! one is configured, else a prompt — and retries. Every sign-in asks Kin for a
//! code, so a run without a terminal signs in only with a mailbox: without one
//! it sends nothing and ends with exit 3.
//!
//! The password goes out in one place, [`GuardedLogin::request_code`], under the
//! refresh lock and through `pk_cli_auth::password_guard`: one that Kin refused,
//! or answered with a lock, stops every later run before it sends anything. An
//! unattended run requests no new code while an earlier one waits; a second code
//! the mailbox never gave stops unattended sign-ins until a person acts.

use pk_cli_auth::otp::{
    Clock, CodeSent, CodeShape, GroMailbox, MailQuery, Mailbox, OtpCode, OtpLogin, OtpTransport,
    ParkedLogin, Poll, DEFAULT_MAX_AGE_SECS,
};
use pk_cli_auth::password_guard::{send_password, PasswordBlock, Sender, Unsigned, Why};
use pk_cli_auth::profile::Slot;
use pk_cli_auth::sign_out::{SignOut, SignedOut};
use pk_cli_auth::vault::Held;
use pk_cli_config::profile::{ProfileName, Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::{CliError, Reason};
use pk_cli_secrets::Secret;

use crate::bundle::{self, Bundle, BundleStore, Guarded, ParkedView};
use crate::client::{path_of, GuardPermit, Http, KinLogin, Page};
use crate::config::{parse_mailbox, Config, MailboxSetting, Settings};
use crate::jar::Jar;
use crate::parse::{self, Term};

pub const BIN: &str = "kin";

/// The reason of a run that requests no code while an earlier one waits.
pub const CODE_WAITING: Reason = Reason::Provider("code_waiting");

/// Seconds since 1970.
pub fn now() -> u64 {
    // The tests' clock, to reach a parked login's end and the pause after an unknown
    // outcome; in a build with the feature `test-keys` alone, which no release has.
    #[cfg(feature = "test-keys")]
    if let Some(t) = std::env::var("KIN_TEST_NOW")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        return t;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// [`now`] as the code login's clock.
struct KinClock;

impl Clock for KinClock {
    fn now_unix(&self) -> u64 {
        now()
    }
    fn sleep(&self, d: std::time::Duration) {
        std::thread::sleep(d)
    }
}

/// Kin's code email: `notification@help.kin.com`, "Requested One-Time
/// Password". Its snippet carries the six-digit code.
pub const CODE_QUERY: &str = "from:help.kin.com subject:\"One-Time Password\"";

/// What every command that talks to Kin needs.
pub struct Ctx<'a> {
    pub store: &'a dyn BundleStore,
    /// The profile's settings (`Config::settings`).
    pub cfg: &'a Settings,
    /// The Kin login email.
    pub account: String,
    /// Where the profile's bundle is kept.
    pub slot: Slot,
    /// The profile, for the commands a message names.
    pub profile: StoredProfile,
    /// Where the profile is looked up, for the name it has now.
    pub config: &'a ConfigStore,
    pub verbose: bool,
    pub quiet: bool,
    pub interactive: bool,
}

impl Ctx<'_> {
    /// `kin --profile <NAME>`, the start of every command a message names.
    pub fn command(&self) -> String {
        command(self.config, &self.profile)
    }

    fn note(&self, msg: &str) {
        if !self.quiet {
            eprintln!("{msg}");
        }
    }
}

/// `kin --profile <NAME>` for `profile` as it is called now, for a message: it
/// can be renamed while a command waits for a code, and another profile can
/// get its name. `<NAME>` once it was removed.
pub fn command(config: &ConfigStore, profile: &StoredProfile) -> String {
    let name = match config.load::<Config>() {
        Ok(cfg) => cfg.profiles.holder(profile).ok(),
        Err(_) => Some(profile.name().clone()),
    };
    let name = name.map_or("<NAME>".to_string(), |n| n.to_string());
    format!("{BIN} --profile {name}")
}

/// Where profile `name`'s bundle is kept.
pub fn slot(profiles: &Profiles, name: &ProfileName) -> Result<Slot, CliError> {
    Slot::of(profiles, name, bundle::ENTRY)
}

/// The Kin login email: `--username`, else the profile's username.
pub fn account(
    cfg: &Settings,
    profile: &ProfileName,
    explicit: Option<&str>,
) -> Result<String, CliError> {
    explicit
        .map(str::to_string)
        .or_else(|| cfg.username.clone())
        .ok_or_else(|| {
            CliError::Auth(format!(
                "profile `{profile}` has no Kin login configured — run \
                 `{BIN} --profile {profile} auth login --username <EMAIL>`"
            ))
        })
}

/// The configured mailbox, if any: `gro:<profile>` reads that gro
/// profile's Gmail. Plain `gro` is a usage error: gro has no default
/// profile, so it names no mailbox.
/// `command` is the profile's `kin --profile <NAME>`, for the error's remedy.
pub fn mailbox(cfg: &Settings, command: &str) -> Result<Option<Box<dyn Mailbox>>, CliError> {
    let Some(setting) = cfg.mailbox.as_deref() else {
        return Ok(None);
    };
    let parsed = parse_mailbox(setting).map_err(|e| {
        e.with_remedy(format!(
            "`{command} config set mailbox gro:<gro profile>`, or `{command} config unset mailbox`"
        ))
    })?;
    match parsed {
        MailboxSetting::None => Ok(None),
        MailboxSetting::Gro(p) => {
            #[cfg(feature = "test-keys")]
            if let Some(file) = test_mailbox::file()? {
                return Ok(Some(Box::new(test_mailbox::File(file))));
            }
            Ok(Some(Box::new(GroMailbox::new().profile(p)?)))
        }
    }
}

/// Whether the profile's sign-ins read their code from a mailbox: one is set, and
/// Kin sends the code by email. Then, and only then, a run without a terminal signs
/// in by itself.
pub fn reads_codes(cfg: &Settings) -> bool {
    let configured = cfg
        .mailbox
        .as_deref()
        .and_then(|m| parse_mailbox(m).ok())
        .is_some_and(|m| !matches!(m, MailboxSetting::None));
    configured && cfg.channel() == "email"
}

/// Built only here, inside the guard: what makes a [`GuardPermit`].
pub struct Sealed(());

/// The sign-in, as `OtpLogin` calls it: the password goes out here, through the
/// guard, and the parked login is kept before the lock is let go.
pub struct GuardedLogin<'a> {
    pub ctx: &'a Ctx<'a>,
    pub inner: KinLogin,
    pub sender: Sender<'a>,
    /// Whether this run may ask Kin for a code while an earlier one waits: a person
    /// is there, or asked for it.
    pub new_code: bool,
    /// Set once this run asked Kin for a code.
    pub requested: std::cell::Cell<bool>,
    /// When the code this run found waiting, and requested no other for, was sent.
    pub found_waiting: std::cell::RefCell<Option<String>>,
}

impl OtpTransport for GuardedLogin<'_> {
    type Session = Jar;

    fn request_code(&self) -> Result<CodeSent, CliError> {
        let ctx = self.ctx;
        let mut out = None;
        ctx.store.locked(&mut || {
            let mut b = bundle::load(ctx.store, &ctx.slot, &ctx.account)?.unwrap_or_default();
            if !self.new_code {
                let waiting = b
                    .parked
                    .as_ref()
                    .filter(|p| !p.is_stale(now(), DEFAULT_MAX_AGE_SECS));
                if let Some(parked) = waiting {
                    *self.found_waiting.borrow_mut() = Some(parked.session.clone());
                    return Err(code_waiting(ctx, parked));
                }
            }
            let password = b.password.clone().ok_or_else(|| {
                CliError::Auth("no Kin password is stored".into())
                    .because(Reason::NoCredential)
                    .with_remedy(format!("run `{} auth login`", ctx.command()))
            })?;
            let password = Secret::new(password);
            let sent = send_password(
                &mut b,
                |b| &mut b.guard,
                now(),
                self.sender,
                |b| save_own(ctx, b),
                |block| blocked(ctx, block),
                |_| self.inner.request(&password, &GuardPermit(Sealed(()))),
            )?;
            // Kept now, so a run that waited for the lock finds the code waiting.
            let mut parked = ParkedLogin::new(sent.in_flight.clone(), now());
            parked.channel = sent.channel.clone();
            parked.sent_to_hint = sent.sent_to_hint.clone();
            b.parked = Some(parked);
            save_own(ctx, &b)?;
            self.requested.set(true);
            out = Some(sent);
            Ok(())
        })?;
        out.ok_or_else(|| CliError::Other("the sign-in ended without an answer".into()))
    }

    fn redeem(&self, in_flight: &str, code: &OtpCode) -> Result<Jar, CliError> {
        self.inner.redeem(in_flight, code)
    }
}

/// Write `b` as this login's, under the lock the caller holds.
fn save_own(ctx: &Ctx, b: &Bundle) -> Result<(), CliError> {
    let mut b = b.clone();
    b.account = Some(crate::config::normalize_email(&ctx.account));
    ctx.store.save(&ctx.slot, &b)
}

/// The error of a run that requests no code, since one Kin sent is still waiting.
fn code_waiting(ctx: &Ctx, parked: &ParkedLogin) -> CliError {
    let age = parked.age_secs(now());
    let left = DEFAULT_MAX_AGE_SECS.saturating_sub(age) / 60;
    let command = ctx.command();
    let remedy = match ctx.cfg.mailbox.as_deref().filter(|_| reads_codes(ctx.cfg)) {
        Some(mailbox) => format!(
            "the run that asked for it reads it from the mailbox `{mailbox}` and signs in: run \
             this again in a minute; or enter the code with `{command} auth login --code <CODE>` \
             within {left} minutes"
        ),
        None => format!(
            "enter it with `{command} auth login --code <CODE>` within {left} minutes; a run \
             after that may ask for a new one"
        ),
    };
    CliError::Auth(format!(
        "a code Kin sent {} minutes ago is still waiting, so no new one was requested and \
         nothing was sent",
        age / 60
    ))
    .because(CODE_WAITING)
    .with_remedy(remedy)
}

/// How long a run that found a code waiting, with a mailbox to read it, waits for the run
/// that asked for it to sign in: that run's look through the mailbox (90 seconds), and
/// the sign-in after it.
const WAIT_FOR_OTHER_RUN: Poll = Poll {
    attempts: 24,
    interval: std::time::Duration::from_secs(5),
};

/// The session another run stored while this one waited: a session other than `before`,
/// once the login it found waiting (its in-flight `session`, which stays the same however
/// often the shared flow rewrites the rest of the parked login) is gone or replaced.
/// `None` when none is stored before the looks are spent. A look the store did not
/// answer counts as one that found nothing.
pub fn sign_in_of_other_run(
    load: &dyn Fn() -> Result<Option<Bundle>, CliError>,
    before: Option<&Jar>,
    in_flight: &str,
    poll: Poll,
    pause: &dyn Fn(std::time::Duration),
) -> Option<Jar> {
    for _ in 0..poll.attempts {
        pause(poll.interval);
        let Ok(b) = load() else { continue };
        let b = b.unwrap_or_default();
        if b.parked.as_ref().is_some_and(|p| p.session == in_flight) {
            continue;
        }
        if let Some(jar) = b.jar.filter(|jar| Some(jar) != before) {
            return Some(jar);
        }
    }
    None
}

/// The error of a run that sends nothing, since of what came of an earlier try.
pub fn blocked(ctx: &Ctx, block: &PasswordBlock) -> CliError {
    let command = ctx.command();
    let retry = format!("`{command} auth retry`");
    let new = format!("`{command} auth login --overwrite`");
    let way_on = match (block.why, &block.again_at) {
        (Why::OutcomeUnknown, Some(_)) => {
            format!("a command after that sends it once more by itself, and {retry} now")
        }
        (Why::OutcomeUnknown, None) => {
            format!("{retry} sends it once more; with another password, {new}")
        }
        (Why::Refused, _) => format!("with the password you use at kin.com, {new}"),
        (Why::Locked, _) => format!(
            "unlock the account with Kin first; then {retry}, or with another password {new}"
        ),
        (Why::NeedsPerson, _) => format!(
            "the mailbox gave no code twice: check it, then sign in at a terminal with {retry}"
        ),
    };
    CliError::Auth(format!(
        "the stored Kin password was sent on {}, and Kin {}; it was not sent again, since \
         failed sign-ins can lock the account",
        block.at,
        block.why.said()
    ))
    .because(block.why.reason())
    .with_remedy(way_on)
}

/// The one-time-code login: start one, which sends the stored password through the
/// guard, or finish the parked one (`code` given). Returns the signed-in jar.
///
/// `sender` is who decided that the password goes out ([`Sender::Person`] for `auth
/// retry`). `new_code`: the run may ask for a code while an earlier one waits.
pub fn login(
    ctx: &Ctx,
    code: Option<&OtpCode>,
    sender: Sender<'_>,
    new_code: bool,
) -> Result<Jar, CliError> {
    let channel = ctx.cfg.channel().to_string();
    let inner = KinLogin {
        email: ctx.account.clone(),
        channel: channel.clone(),
        verbose: ctx.verbose,
        command: ctx.command(),
    };
    let transport = GuardedLogin {
        ctx,
        inner,
        sender,
        new_code,
        requested: std::cell::Cell::new(false),
        found_waiting: std::cell::RefCell::new(None),
    };
    // The session there before this run, to tell a sign-in of another run from it.
    let before = match code {
        None => bundle::load(ctx.store, &ctx.slot, &ctx.account)?.and_then(|b| b.jar),
        Some(_) => None,
    };
    let slot = ParkedView {
        store: ctx.store,
        slot: &ctx.slot,
        account: &ctx.account,
    };
    let mail = mailbox(ctx.cfg, &ctx.command())?;
    // Its messages name `<bin> auth login --code <CODE>`; this profile's.
    let command = ctx.command();
    let mut flow = OtpLogin::new(&command, &transport, &slot)
        .interactive(ctx.interactive)
        .quiet(ctx.quiet)
        .clock(&KinClock);
    #[cfg(feature = "test-keys")]
    if test_mailbox::file()?.is_some() {
        flow = flow.poll(pk_cli_auth::otp::Poll {
            attempts: 1,
            interval: std::time::Duration::ZERO,
        });
    }
    if let (Some(mail), "email") = (&mail, channel.as_str()) {
        let query = MailQuery::new(CODE_QUERY)?.code_shape(CodeShape::digits(6, 6));
        flow = flow.mailbox(mail.as_ref(), query);
    }
    let done = flow.login(code);
    let found_waiting = transport.found_waiting.borrow().clone();
    match (&done, found_waiting) {
        // A code this run asked for, by itself, that the mailbox did not give.
        (Err(e), _) if transport.requested.get() && !ctx.interactive && e.is_auth() => {
            Err(code_missed(ctx, e.clone()))
        }
        // Another run asked for the code waiting and reads it from the mailbox: its
        // sign-in is this one's.
        (Err(e), Some(in_flight)) if mail.is_some() && reads_codes(ctx.cfg) => {
            let load = || bundle::load(ctx.store, &ctx.slot, &ctx.account);
            let poll = wait_for_other_run();
            ctx.note("a code another run asked for is waiting; waiting for that run to sign in");
            match sign_in_of_other_run(&load, before.as_ref(), &in_flight, poll, &|d| {
                std::thread::sleep(d)
            }) {
                Some(jar) => Ok(jar),
                None => Err(e.clone()),
            }
        }
        _ => done,
    }
}

/// [`WAIT_FOR_OTHER_RUN`], or in a test build with a mailbox file, one look at once.
fn wait_for_other_run() -> Poll {
    #[cfg(feature = "test-keys")]
    if matches!(test_mailbox::file(), Ok(Some(_))) {
        return Poll {
            attempts: 1,
            interval: std::time::Duration::ZERO,
        };
    }
    WAIT_FOR_OTHER_RUN
}

/// Count a code the mailbox did not give. The second stops unattended sign-ins, as a
/// password that needs a person does, until `auth retry` or a new password.
fn code_missed(ctx: &Ctx, e: CliError) -> CliError {
    let mut said = e.clone().because(CODE_WAITING);
    let counted = ctx.store.locked(&mut || {
        let Some(mut b) = bundle::load(ctx.store, &ctx.slot, &ctx.account)? else {
            return Ok(());
        };
        b.codes_missed += 1;
        if b.codes_missed < 2 {
            return save_own(ctx, &b);
        }
        let why = Why::NeedsPerson;
        let stop = CliError::Auth(format!(
            "the mailbox gave no code twice, so kin signs in by itself no more: {}",
            e.message()
        ))
        .because(why.reason());
        // The password went out in this run and was taken; what is put on record is that
        // the sign-in needs a person.
        let recorded = send_password(
            &mut b,
            |b| &mut b.guard,
            now(),
            Sender::Run,
            |b| save_own(ctx, b),
            |block| blocked(ctx, block),
            |_| -> Result<(), Unsigned> { Err(Unsigned::because(why, stop.clone())) },
        );
        if let Err(stopped) = recorded {
            said = stopped;
        }
        Ok(())
    });
    match counted {
        Ok(()) => said,
        Err(failed) => said.with_note(format_args!("the missed code was not counted: {failed}")),
    }
}

/// The HTML of a page that answered a read, once a redirect to sign-in has been
/// ruled out: anything else is not the page that was asked for.
pub fn signed_in_body(path: &str, page: Page) -> Result<String, CliError> {
    if page.status == 404 {
        return Err(CliError::NotFound(format!(
            "Kin has no page at {}",
            path_of(path)
        )));
    }
    if page.status != 200 {
        return Err(CliError::Upstream(format!(
            "Kin answered HTTP {} for {}",
            page.status,
            path_of(path)
        )));
    }
    if !parse::is_signed_in(&page.body) {
        return Err(CliError::Upstream(format!(
            "{} did not render as a signed-in page (page changed?)",
            path_of(path)
        )));
    }
    Ok(page.body)
}

/// `current` (default), `previous`, or a term's start date (YYYY-MM-DD).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TermSel {
    Current,
    Previous,
    Starting(String),
}

pub fn parse_term(raw: &str) -> Result<TermSel, String> {
    match raw {
        "current" => Ok(TermSel::Current),
        "previous" => Ok(TermSel::Previous),
        d => pk_cli_core::dates::parse_iso(d)
            .map(|c| TermSel::Starting(pk_cli_core::dates::fmt_iso(c)))
            .map_err(|_| {
                format!("`{d}` is not a term (expected current, previous, or YYYY-MM-DD)")
            }),
    }
}

/// Load `path` for the requested term: the page as served, re-requested with
/// `?term=` when another term is wanted, the value coming from the page's own
/// selector. Returns the page and the term it shows.
pub fn page_for_term(
    mut load: impl FnMut(&str) -> Result<String, CliError>,
    path: &str,
    want: &TermSel,
) -> Result<(String, Option<Term>), CliError> {
    let html = load(path)?;
    let terms = parse::terms(&html);
    let selected = terms.iter().position(|t| t.selected);
    let target = match want {
        TermSel::Current => return Ok((html, selected.map(|i| terms[i].clone()))),
        TermSel::Previous => selected.and_then(|i| terms.get(i + 1)),
        TermSel::Starting(d) => terms
            .iter()
            .find(|t| t.start.as_deref() == Some(d.as_str())),
    }
    .cloned()
    .ok_or_else(|| {
        CliError::NotFound(format!(
            "no such term; this policy has: {}",
            terms
                .iter()
                .map(|t| t.label.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })?;
    let html = load(&format!("{path}?term={}", target.value))?;
    Ok((html, Some(target)))
}

/// A portal session for one command.
pub struct Portal<'a> {
    ctx: &'a Ctx<'a>,
    http: Http,
    /// Whether a stored session existed when the command started. Kin sets
    /// a fresh session cookie even on the anonymous redirect to sign-in, so
    /// the jar alone cannot tell "lapsed" from "never signed in".
    had_session: bool,
    /// Whether this command tried to sign in, which it does once.
    relogged: bool,
    /// Whether that sign-in worked: its session is stored, and the count of missed
    /// codes cleared in the same write.
    signed_in: bool,
}

impl<'a> Portal<'a> {
    pub fn open(ctx: &'a Ctx<'a>) -> Result<Self, CliError> {
        let jar = bundle::load(ctx.store, &ctx.slot, &ctx.account)?
            .and_then(|b| b.jar)
            .unwrap_or_default();
        Ok(Portal {
            ctx,
            had_session: jar.has_session(),
            http: Http::new(jar, ctx.verbose)?,
            relogged: false,
            signed_in: false,
        })
    }

    /// A signed-in page's HTML, signing in again once if the session lapsed.
    pub fn page(&mut self, path: &str) -> Result<String, CliError> {
        let mut page = self.http.get_following(path)?;
        if page.needs_login() {
            self.relogin()?;
            page = self.http.get_following(path)?;
            if page.needs_login() {
                return Err(CliError::Auth(format!(
                    "Kin sent the new session back to sign-in — run `{} auth login`",
                    self.ctx.command()
                )));
            }
        }
        signed_in_body(path, page)
    }

    fn relogin(&mut self) -> Result<(), CliError> {
        if self.relogged {
            return Err(CliError::Auth(
                "the Kin session lapsed again right after signing in".into(),
            ));
        }
        self.relogged = true;
        // Every sign-in has Kin send a code. Without a person, only a mailbox reads it.
        if !self.ctx.interactive && !reads_codes(self.ctx.cfg) {
            let command = self.ctx.command();
            return Err(CliError::Auth(
                "the Kin session lapsed; without a terminal and with no mailbox to read the code, \
                 kin does not sign in by itself, so nothing was sent"
                    .into(),
            )
            .because(Reason::PasswordNeedsPerson)
            .with_remedy(format!(
                "run `{command} auth login` at a terminal, or set a mailbox with `{command} \
                 config set mailbox gro:<gro profile>`"
            )));
        }
        if self.had_session {
            self.ctx.note("the Kin session lapsed; signing in again");
        } else {
            self.ctx.note("no stored Kin session; signing in");
        }
        self.http.jar = login(self.ctx, None, Sender::Run, self.ctx.interactive)?;
        self.signed_in = true;
        self.save()
    }

    /// Download through the session (the cookie goes to Kin only).
    pub fn download(&mut self, url: &str) -> Result<Vec<u8>, CliError> {
        match self.http.download(url) {
            Err(CliError::Auth(_)) if !self.relogged => {
                self.relogin()?;
                Ok(self.http.download(url)?.0)
            }
            other => other.map(|(bytes, _)| bytes),
        }
    }

    /// Write the (rotated) session back to the profile's bundle. A session
    /// this command only replayed is not written once the bundle no longer
    /// holds one: an `auth logout` ran meanwhile, and stays done. Nor is any
    /// once the profile was removed or is another login's: what was read was
    /// this login's, so that is no failure of the read.
    pub fn save(&self) -> Result<(), CliError> {
        let jar = self.http.jar.clone();
        bundle::write_back(self.ctx.store, &self.ctx.slot, &self.ctx.account, |b| {
            if self.signed_in {
                b.signed_in(jar);
            } else if b.jar.is_some() {
                b.jar = Some(jar);
            }
        })
    }

    pub fn jar(&self) -> &Jar {
        &self.http.jar
    }
}

/// `auth logout`: end at Kin, with `end`, every session this deletes, and delete
/// it. Another login's bundle (the profile's username changed) stays, but with
/// `forget` the whole bundle goes, whoever's it is, password and all, also one
/// that does not read. `SignedOut::ended` says whether Kin confirmed each end.
pub fn sign_out(
    store: &Guarded,
    slot: &Slot,
    account: &str,
    forget: bool,
    end: &dyn Fn(&Jar) -> bool,
) -> Result<SignedOut, CliError> {
    SignOut {
        lock: &store.lock,
        read: &|| {
            Ok(vec![match store.store.held(slot)? {
                Held::Is(b) if (forget || b.belongs_to(slot, account)) && b.has_session() => {
                    Held::Is(b.jar.unwrap_or_default())
                }
                Held::Is(_) | Held::Nothing => Held::Nothing,
                // Only `--forget` removes what does not read.
                Held::Lost(e) if !forget => return Err(e),
                Held::Lost(e) => Held::Lost(e),
            }])
        },
        // The lock is held, so this goes past `store`, which would take it again.
        delete: &|| {
            store.check()?;
            if forget {
                store.store.forget(slot)?;
                return Ok(true);
            }
            let stored = store.store.load(slot)?;
            bundle::apply(&store.store, slot, account, stored, |b| b.jar = None)?;
            Ok(true)
        },
        // Kin gives the session another cookie with each answer, so two are one
        // sign-in only when they are equal. Ending one twice does no harm.
        same: &|a, b| a == b,
        end,
    }
    .logout(None)
}

/// What `auth logout` says it did at Kin, and the warning when a session may
/// still be live there, which no later run can end.
pub fn sign_out_note(done: &SignedOut) -> (&'static str, Option<&'static str>) {
    const LIVE: &str = "warning: Kin did not confirm the sign-out, so that session may work there \
                        until it lapses. It is no longer stored here";
    const UNREAD: &str = "warning: the stored sign-in did not read, so a session in it was not \
                          signed out of Kin and may work there until it lapses";
    match done.ended {
        Some(true) if done.lost.is_empty() => ("signed out of Kin", None),
        Some(false) => ("session cleared", Some(LIVE)),
        _ if !done.lost.is_empty() => ("session cleared", Some(UNREAD)),
        _ => ("session cleared", None),
    }
}

/// End the session of `http`'s jar at Kin. Whether it is over there: Kin took
/// the sign-out, or no longer knew the session.
pub fn end(http: &mut Http) -> bool {
    if !http.jar.has_session() {
        return false;
    }
    let Ok(home) = http.get_following("/kin_portal") else {
        return false;
    };
    if home.needs_login() {
        return true;
    }
    parse::form_token(&home.body, "/users/sign_out").is_some_and(|token| {
        http.post_form(
            "/users/sign_out",
            &[("_method", "delete"), ("authenticity_token", &token)],
        )
        .is_ok_and(|p| p.is_redirect())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pk_cli_core::Reason;

    /// What a run that found another run's code waiting reads, look by look: the sign-in
    /// it takes, and how many looks it made of five.
    fn waited(looks: Vec<Result<Bundle, ()>>, before: Option<&Jar>) -> (Option<Jar>, usize) {
        let looks = std::cell::RefCell::new(looks.into_iter());
        let taken = std::cell::Cell::new(0);
        let load = || {
            taken.set(taken.get() + 1);
            match looks.borrow_mut().next() {
                Some(Ok(b)) => Ok(Some(b)),
                Some(Err(())) => Err(CliError::Keychain("not answered".into())),
                None => Ok(None),
            }
        };
        let poll = Poll {
            attempts: 5,
            interval: std::time::Duration::ZERO,
        };
        let got = sign_in_of_other_run(&load, before, "in-flight", poll, &|_| {});
        (got, taken.get())
    }

    fn jar_of(value: &str) -> Jar {
        let mut jar = Jar::new();
        jar.set_cookie(&format!("{}={value}", crate::jar::SESSION_COOKIE));
        jar
    }

    /// Two mailbox runs at once: the second takes the first one's sign-in once a session
    /// other than its own lapsed one is stored. The parked login is known by its in-flight
    /// session, not by when it was issued, which the shared flow rewrites; a look that
    /// finds it gone with the lapsed session, or that the store did not answer, is one
    /// more look.
    #[test]
    fn a_run_that_found_a_code_waiting_takes_the_sign_in_of_the_run_that_asked() {
        let old = jar_of("lapsed");
        let with = |session: &str, at: u64, jar: &Jar| Bundle {
            jar: Some(jar.clone()),
            parked: Some(ParkedLogin::new(session, at)),
            ..Bundle::default()
        };
        let waiting = with("in-flight", 100, &old);
        // The same login, as the shared flow writes it again with another time.
        let rewritten = with("in-flight", 250, &old);
        let gone = Bundle {
            jar: Some(old.clone()),
            ..Bundle::default()
        };
        let signed_in = Bundle {
            jar: Some(jar_of("fresh")),
            ..Bundle::default()
        };
        let fresh = Some(jar_of("fresh"));

        let looks = vec![Ok(waiting.clone()), Ok(rewritten), Ok(signed_in.clone())];
        assert_eq!(waited(looks, Some(&old)), (fresh.clone(), 3));

        // Gone before the session is stored: it keeps looking.
        let looks = vec![Ok(gone.clone()), Ok(gone.clone()), Ok(signed_in.clone())];
        assert_eq!(waited(looks, Some(&old)), (fresh.clone(), 3));

        // A look the store did not answer finds nothing.
        let looks = vec![Err(()), Ok(signed_in)];
        assert_eq!(waited(looks, Some(&old)), (fresh, 2));

        // No sign-in in time: still waiting, a new code another run asked for, the lapsed
        // session alone, or no answer at all.
        let new_code = with("another", 300, &old);
        for look in [Ok(waiting), Ok(new_code), Ok(gone), Err(())] {
            assert_eq!(waited(vec![look; 5], Some(&old)), (None, 5));
        }
    }

    /// Kin on a local port: the portal page it answers, and the sign-out.
    fn kin(home: String, sign_out: String) -> String {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let (mut stream, mut buf) = (stream.unwrap(), [0; 8192]);
                let n = stream.read(&mut buf).unwrap();
                let answer = match buf[..n].starts_with(b"POST /users/sign_out ") {
                    true => &sign_out,
                    false => &home,
                };
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        base
    }

    fn answer(status: &str, location: Option<&str>, body: &str) -> String {
        let location = location.map_or(String::new(), |l| format!("location: {l}\r\n"));
        format!(
            "HTTP/1.1 {status}\r\n{location}content-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// `auth logout` warns unless this says the session is over at Kin.
    #[test]
    fn an_end_is_confirmed_by_kin_alone() {
        let form = r#"<form action="/users/sign_out" method="post"><input type="hidden" name="authenticity_token" value="dummy"></form>"#;
        let signed_in = answer("200 OK", None, form);
        let gone = answer("302 Found", Some("/"), "");
        let refused = answer("422 Unprocessable Entity", None, "");
        for (what, home, sign_out, over) in [
            (
                "no session there",
                answer("302 Found", Some("/users/sign_in"), ""),
                &refused,
                true,
            ),
            ("signed out", signed_in.clone(), &gone, true),
            ("sign-out refused", signed_in.clone(), &refused, false),
            (
                "sign-out not redirected",
                signed_in,
                &answer("200 OK", None, ""),
                false,
            ),
            (
                "no form",
                answer("200 OK", None, "<p>home</p>"),
                &gone,
                false,
            ),
            (
                "page failed",
                answer("500 Internal Server Error", None, ""),
                &gone,
                false,
            ),
        ] {
            let mut jar = Jar::default();
            jar.set_cookie(&format!("{}=dummy; path=/", crate::jar::SESSION_COOKIE));
            let mut http = Http::at(&kin(home, sign_out.clone()), jar, false).unwrap();
            assert_eq!(end(&mut http), over, "{what}");
        }
        // Nothing to end, and nobody asked.
        let mut http = Http::at("http://127.0.0.1:9", Jar::default(), false).unwrap();
        assert!(!end(&mut http));
    }

    #[test]
    fn every_profile_the_config_accepts_is_one_gro_accepts() {
        for setting in ["gro:work", "gro:a", "gro:my.profile_2", "gro:x-y"] {
            let MailboxSetting::Gro(p) = parse_mailbox(setting).unwrap() else {
                panic!("{setting} names a profile");
            };
            assert!(GroMailbox::new().profile(p).is_ok(), "{setting}");
        }
        for bad in ["gro", "gro:", "gro:-x", "gro:a b"] {
            assert!(
                parse_mailbox(bad).is_err(),
                "{bad} is refused at config time"
            );
        }
    }

    #[test]
    fn mailbox_settings_resolve_and_plain_gro_is_refused() {
        let mut cfg = Settings::default();
        assert!(mailbox(&cfg, "kin --profile work").unwrap().is_none());
        cfg.mailbox = Some("none".into());
        assert!(mailbox(&cfg, "kin --profile work").unwrap().is_none());
        cfg.mailbox = Some("gro:work".into());
        let gro = mailbox(&cfg, "kin --profile work")
            .unwrap()
            .expect("a gro mailbox");
        // A mailbox with no gro profile fails its preflight; this one has one.
        gro.preflight().unwrap();
        for bad in ["gro", "imap"] {
            cfg.mailbox = Some(bad.into());
            match mailbox(&cfg, "kin --profile work") {
                Err(e) => {
                    assert_eq!(e.exit_code(), 2, "{bad}");
                    let text = e.to_string() + e.remedy().unwrap_or_default();
                    assert!(
                        text.contains("kin --profile work config set mailbox"),
                        "{text}"
                    );
                }
                Ok(_) => panic!("`{bad}` is a usage error"),
            }
        }
    }

    /// A read that finishes after an `auth logout` does not put the session back.
    #[test]
    fn a_replayed_session_is_not_stored_again_after_a_logout() {
        let store = bundle::MemVault::default();
        let cfg = Settings::default();
        let slot = Slot::Vault("work/bundle".into());
        let mut profiles = Profiles::default();
        let work = ProfileName::parse("work").unwrap();
        profiles.add(work.clone());
        let config = ConfigStore::new("kin-none").with_override(Some("/nonexistent/kin"));
        let ctx = Ctx {
            config: &config,
            store: &store,
            cfg: &cfg,
            account: "pat@example.com".into(),
            slot: slot.clone(),
            profile: profiles.stored(&work).unwrap(),
            verbose: false,
            quiet: true,
            interactive: false,
        };
        let mut jar = Jar::new();
        jar.set_cookie("_bright-policy_session=dummy");
        let keep = |jar: Option<Jar>| {
            bundle::update(&store, &slot, &ctx.account, |b| b.jar = jar).unwrap()
        };
        keep(Some(jar.clone()));
        let mut portal = Portal::open(&ctx).unwrap();
        // Still signed in: the session is written back.
        portal.save().unwrap();
        assert!(store.load(&slot).unwrap().is_some());

        keep(None);
        portal.save().unwrap();
        assert!(store.load(&slot).unwrap().is_none());

        // One this command signed in itself is stored.
        portal.signed_in = true;
        portal.save().unwrap();
        assert!(store.load(&slot).unwrap().is_some());
    }

    /// What was read was this login's, so a write that is refused because the
    /// profile was removed or is another login's is no failure of the read. Any
    /// other failure is.
    #[test]
    fn a_read_is_no_failure_when_its_session_is_not_kept() {
        struct Refusing(bundle::MemVault, std::cell::Cell<Option<Reason>>);
        impl BundleStore for Refusing {
            fn service(&self) -> &str {
                self.0.service()
            }
            fn load(&self, slot: &Slot) -> Result<Option<bundle::Bundle>, CliError> {
                self.0.load(slot)
            }
            fn save(&self, slot: &Slot, bundle: &bundle::Bundle) -> Result<(), CliError> {
                self.0.save(slot, bundle)
            }
            fn delete(&self, slot: &Slot) -> Result<bool, CliError> {
                self.0.delete(slot)
            }
            fn locked(
                &self,
                run: &mut dyn FnMut() -> Result<(), CliError>,
            ) -> Result<(), CliError> {
                match self.1.get() {
                    Some(reason) => Err(CliError::Other("refused".into()).because(reason)),
                    None => run(),
                }
            }
        }
        let store = Refusing(bundle::MemVault::default(), std::cell::Cell::new(None));
        let (cfg, slot) = (Settings::default(), Slot::Vault("work/bundle".into()));
        let mut profiles = Profiles::default();
        let work = ProfileName::parse("work").unwrap();
        profiles.add(work.clone());
        let config = ConfigStore::new("kin-none").with_override(Some("/nonexistent/kin"));
        let ctx = Ctx {
            config: &config,
            store: &store,
            cfg: &cfg,
            account: "pat@example.com".into(),
            slot: slot.clone(),
            profile: profiles.stored(&work).unwrap(),
            verbose: false,
            quiet: true,
            interactive: false,
        };
        let jar = |value: &str| {
            let mut jar = Jar::new();
            jar.set_cookie(&format!("_bright-policy_session={value}"));
            jar
        };
        bundle::update(&store, &slot, &ctx.account, |b| b.jar = Some(jar("stored"))).unwrap();
        let mut portal = Portal::open(&ctx).unwrap();
        portal.http.jar = jar("rotated");
        for (reason, fails) in [
            (bundle::GONE, false),
            (bundle::ACCOUNT_MISMATCH, false),
            (Reason::KeyNotRead, true),
        ] {
            store.1.set(Some(reason));
            assert_eq!(portal.save().is_err(), fails, "{reason:?}");
            let kept = store.load(&slot).unwrap().unwrap().jar;
            assert!(kept == Some(jar("stored")), "{reason:?}");
        }
    }

    /// A message names the profile as it is called when it is printed.
    #[test]
    fn a_command_is_named_for_the_profile_as_it_is_called_now() {
        let dir = std::env::temp_dir().join(format!("kin-called-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = ConfigStore::new("kin")
            .with_override(Some(dir.join("config.json")))
            .with_lock_dir(dir.clone());
        let name = |n| ProfileName::parse(n).unwrap();
        let change = |change: &dyn Fn(&mut Profiles)| {
            crate::config::update(&config, |cfg| {
                change(&mut cfg.profiles);
                Ok(cfg.profiles.clone())
            })
            .unwrap()
        };
        let before = change(&|p| {
            p.add(name("work"));
        });
        let work = before.stored(&name("work")).unwrap();
        assert_eq!(command(&config, &work), "kin --profile work");
        change(&|p| {
            p.rename(&name("work"), &name("office")).unwrap();
            p.add(name("work"));
        });
        assert_eq!(command(&config, &work), "kin --profile office");
        change(&|p| {
            p.remove(&name("office"));
        });
        assert_eq!(command(&config, &work), "kin --profile <NAME>");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_profile_with_no_username_names_the_login_with_its_profile() {
        let name = ProfileName::parse("work").unwrap();
        let e = account(&Settings::default(), &name, None).unwrap_err();
        assert_eq!(e.exit_code(), 3);
        assert!(e
            .to_string()
            .contains("kin --profile work auth login --username"));
    }
}

/// The mailbox of the black-box tests: one file the test's portal writes the code it
/// sends to. In a build with the feature `test-keys` alone.
#[cfg(feature = "test-keys")]
mod test_mailbox {
    use std::path::PathBuf;

    use pk_cli_auth::otp::{MailQuery, Mailbox, OtpCode};
    use pk_cli_core::CliError;

    /// `$KIN_TEST_MAILBOX`, in a tests' run alone.
    pub fn file() -> Result<Option<PathBuf>, CliError> {
        if crate::bundle::test_keys::dir()?.is_none() {
            return Ok(None);
        }
        Ok(std::env::var_os("KIN_TEST_MAILBOX").map(PathBuf::from))
    }

    pub struct File(pub PathBuf);

    impl Mailbox for File {
        fn find_code(&self, _: &MailQuery, _: u64) -> Result<Option<OtpCode>, CliError> {
            match std::fs::read_to_string(&self.0) {
                Ok(code) => {
                    let _ = std::fs::remove_file(&self.0);
                    OtpCode::parse(code.trim()).map(Some)
                }
                Err(_) => Ok(None),
            }
        }
    }
}
