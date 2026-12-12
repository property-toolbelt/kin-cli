//! Signing in, and reading the portal with a stored session.
//!
//! A read replays the stored session. When Kin has let it lapse, the read
//! signs in again once — password from the configured sources, code from
//! the mailbox when one is configured, else a prompt — and retries. Without
//! a terminal or a mailbox that ends in exit 3 with the parked login waiting
//! for `kin --profile <NAME> auth login --code`.

use pk_cli_auth::otp::{CodeShape, GroMailbox, MailQuery, OtpCode, OtpLogin};
use pk_cli_auth::profile::Slot;
use pk_cli_auth::sign_out::{SignOut, SignedOut};
use pk_cli_auth::vault::Held;
use pk_cli_config::profile::{ProfileName, Profiles, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::CliError;
use pk_cli_secrets::{Secret, SecretResolver, SecretSpec, SourceKind};

use crate::bundle::{self, BundleStore, Guarded, ParkedView, PasswordView};
use crate::client::{path_of, Http, KinLogin, Page};
use crate::config::{parse_mailbox, Config, MailboxSetting, Settings};
use crate::jar::Jar;
use crate::parse::{self, Term};

pub const BIN: &str = "kin";

/// The env var a password may come from (SPEC §1.7 precedence).
pub const PASSWORD_ENV: &str = "KIN_PASSWORD";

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

/// The password from the configured sources: `KIN_PASSWORD`, the profile's
/// bundle, then 1Password (`op_ref`), in `secret_sources` order.
pub fn resolve_password(ctx: &Ctx) -> Result<Option<Secret>, CliError> {
    let spec = SecretSpec::new(&ctx.account)
        .env(PASSWORD_ENV)
        .op(ctx.cfg.op_ref.clone());
    let view = PasswordView {
        store: ctx.store,
        slot: &ctx.slot,
    };
    Ok(SecretResolver::new(&view)
        .order(ctx.cfg.secret_sources.clone().unwrap_or_default())
        .resolve(&spec)?
        .map(|r| {
            if ctx.verbose {
                // The resolver calls the stored bundle `keychain`, wherever it is.
                match (r.source, &ctx.slot) {
                    (SourceKind::Keychain, Slot::Vault(_)) => {
                        eprintln!("password from kin's vault")
                    }
                    (source, _) => eprintln!("password from {source}"),
                }
            }
            r.secret
        }))
}

/// The configured mailbox, if any: `gro:<profile>` reads that gro
/// profile's Gmail. Plain `gro` is a usage error: gro has no default
/// profile, so it names no mailbox.
/// `command` is the profile's `kin --profile <NAME>`, for the error's remedy.
pub fn mailbox(cfg: &Settings, command: &str) -> Result<Option<GroMailbox>, CliError> {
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
        MailboxSetting::Gro(p) => Ok(Some(GroMailbox::new().profile(p)?)),
    }
}

/// The one-time-code login: start one (password given) or finish the parked
/// one (`code` given). Returns the signed-in jar.
pub fn login(ctx: &Ctx, password: Option<Secret>, code: Option<&OtpCode>) -> Result<Jar, CliError> {
    let channel = ctx.cfg.channel().to_string();
    let transport = KinLogin {
        email: ctx.account.clone(),
        password,
        channel: channel.clone(),
        verbose: ctx.verbose,
        command: ctx.command(),
    };
    let slot = ParkedView {
        store: ctx.store,
        slot: &ctx.slot,
        account: &ctx.account,
    };
    let gro = mailbox(ctx.cfg, &ctx.command())?;
    // Its messages name `<bin> auth login --code <CODE>`; this profile's.
    let command = ctx.command();
    let mut flow = OtpLogin::new(&command, &transport, &slot)
        .interactive(ctx.interactive)
        .quiet(ctx.quiet);
    if let (Some(gro), "email") = (&gro, channel.as_str()) {
        let query = MailQuery::new(CODE_QUERY)?.code_shape(CodeShape::digits(6, 6));
        flow = flow.mailbox(gro, query);
    }
    flow.login(code)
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
    relogged: bool,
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
        if self.had_session {
            self.ctx.note("the Kin session lapsed; signing in again");
        } else {
            self.ctx.note("no stored Kin session; signing in");
        }
        let password = resolve_password(self.ctx)?.ok_or_else(|| {
            CliError::Auth(format!(
                "not signed in to Kin and no password is stored — run `{} auth login`",
                self.ctx.command()
            ))
        })?;
        self.http.jar = login(self.ctx, Some(password), None)?;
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
            if self.relogged || b.jar.is_some() {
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
        pk_cli_auth::otp::Mailbox::preflight(&gro).unwrap();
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
        portal.relogged = true;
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
