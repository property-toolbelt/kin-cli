//! `kin` — read-only CLI for the Kin Insurance customer portal
//! (conforms to piekstra-cli/1).

use std::cell::Cell;
use std::io::Write;
use std::sync::OnceLock;

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;
use pk_cli_auth::key::{self, KeyArgs};
use pk_cli_auth::otp::CodeArgs;
use pk_cli_auth::password_guard::{RetryArgs, RetryDone, Sender, Why};
use pk_cli_auth::profile::Slot;
use pk_cli_auth::refresh_lock::RefreshLock;
use pk_cli_auth::reset::{Reset, ResetArgs};
use pk_cli_auth::{AuthMethod, AuthStatus, LoginArgs, LogoutArgs, SetCredentialArgs};
use pk_cli_config::profile::command::ProfilesCommand;
use pk_cli_config::profile::{ProfileArg, ProfileName, StoredProfile};
use pk_cli_config::ConfigStore;
use pk_cli_core::info::{AuthInfo, CliInfo};
use pk_cli_core::{output, resolve, CliError, CommonArgs, Paged, RangeArgs, Reason};
use pk_cli_documents::{fs_safe, verify_download, Document, DownloadBatch, SavedDocument};
use pk_cli_secrets::{OnePassword, OpArgs, SecretSourceArgs};
use pk_cli_selfupdate::{SelfUpdateArgs, Updater};

use kin::bundle::{self, BundleStore, Guarded, Store};
use kin::config::{self, Config, Settings};
use kin::parse;
use kin::session::{self, page_for_term, parse_term, Ctx, Portal, TermSel, BIN};
use kin::{dto, jar::Jar, mcp};

const REPO: &str = "property-toolbelt/kin-cli";

/// Read-only CLI for the Kin Insurance customer portal: policies, coverages,
/// documents, and payments (conforms to piekstra-cli/1).
#[derive(Parser, Debug)]
#[command(name = BIN, version, about, long_about = None)]
struct Cli {
    #[command(flatten)]
    common: CommonArgs,

    #[command(flatten)]
    profile: ProfileArg,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// The profiles (one Kin login each) kept here: list, add, rename,
    /// remove, adopt. Needs no --profile.
    #[command(subcommand)]
    Profiles(ProfilesCommand),
    /// Sign in, session status, sign out.
    #[command(subcommand)]
    Auth(AuthCmd),
    /// Non-secret settings.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Policies: list them, or show one's coverages and deductibles.
    #[command(subcommand)]
    Policies(PoliciesCmd),
    /// Policy documents (documents/v1 profile).
    #[command(subcommand)]
    Documents(DocumentsCmd),
    /// Scheduled and past payments.
    #[command(subcommand)]
    Payments(PaymentsCmd),
    /// Serve the read-only tools to Claude over MCP, for the login named by
    /// --profile (listing the tools needs none).
    Mcp(pk_cli_mcp::McpArgs),
    /// Update to the latest release from GitHub.
    SelfUpdate(SelfUpdateArgs),
    /// Print a shell completion script.
    Completions { shell: Shell },
    /// Machine-readable capability discovery (cli-info/v1).
    Info,
}

#[derive(Subcommand, Debug)]
enum AuthCmd {
    /// Sign in with the password and a one-time code; store the session.
    Login(LoginCmd),
    /// Report credential and session state (auth-status/v1).
    Status(StatusArgs),
    /// Sign out; --forget also removes the profile's stored password and
    /// settings, and the `kin mcp --http` bearer token. A running `kin mcp` of
    /// the profile must be started again after it.
    Logout(LogoutArgs),
    /// Store the password without signing in (rotation / headless setup); nothing is
    /// sent, and the next sign-in is its first try.
    SetCredential(SetCredentialArgs),
    /// Send the stored password once more, after a try that did not sign in stopped
    /// every command from doing so (auth-retry/v1). Asks first. Kin then sends a code.
    Retry(RetryArgs),
    /// Read every keychain item this profile's commands can need, and say what the
    /// keychain did (auth-key/v1). Run it at the screen after an update and answer each
    /// dialog with Always Allow, so that none is left for a run nobody watches.
    Key(KeyArgs),
    /// Remove every entry of the vault and its key, of every profile, and the keychain
    /// items of sign-ins from before profiles (auth-reset/v1): for a key that is lost.
    Reset(ResetArgs),
}

#[derive(clap::Args, Debug)]
struct LoginCmd {
    /// The Kin login email (saved as `username`).
    #[arg(long, value_name = "EMAIL")]
    username: Option<String>,
    /// Where Kin sends the code: `email` or `text` (saved as `otp_channel`).
    #[arg(long, value_name = "CHANNEL")]
    channel: Option<String>,
    #[command(flatten)]
    code: CodeArgs,
    #[command(flatten)]
    login: LoginArgs,
    #[command(flatten)]
    op: OpArgs,
}

#[derive(clap::Args, Debug)]
struct StatusArgs {
    /// Check the stored session with one request to Kin (never signs in).
    #[arg(long)]
    verify: bool,
}

#[derive(Subcommand, Debug)]
enum ConfigCmd {
    /// Print the config file path.
    Path,
    /// Show a profile's effective settings (--profile), or the whole file.
    Show,
    /// Set one of the profile's keys (username, policy, otp_channel, mailbox
    /// (`none` or `gro:<gro profile>`), op_ref).
    Set { key: String, value: String },
    /// Remove one of the profile's keys; also `secret_sources`, which releases before
    /// 0.5.0 read and which can now only be removed.
    Unset { key: String },
}

#[derive(clap::Args, Debug, Clone)]
struct PolicyArgs {
    /// Policy number, or part of its address (default: the profile's
    /// `policy`, else the account's only policy).
    #[arg(long, value_name = "POLICY")]
    policy: Option<String>,
    /// Policy term: current, previous, or its start date (YYYY-MM-DD).
    #[arg(long, value_name = "TERM", value_parser = parse_term, default_value = "current")]
    term: TermSel,
}

#[derive(Subcommand, Debug)]
enum PoliciesCmd {
    /// List the account's policies (policy-list/v1).
    #[command(visible_alias = "ls")]
    List,
    /// Coverages, deductibles, premium and lender of one policy (policy/v1).
    Get {
        /// Policy number, or part of its address.
        policy: Option<String>,
        /// Policy term: current, previous, or its start date (YYYY-MM-DD).
        #[arg(long, value_name = "TERM", value_parser = parse_term, default_value = "current")]
        term: TermSel,
    },
}

#[derive(Subcommand, Debug)]
enum DocumentsCmd {
    /// List a policy term's documents (document-list/v1).
    #[command(visible_alias = "ls")]
    List {
        #[command(flatten)]
        policy: PolicyArgs,
        #[command(flatten)]
        range: RangeArgs,
    },
    /// Download one document, or --all into a directory (document-download/v1).
    #[command(visible_alias = "get")]
    Download {
        /// Document id (e.g. `declaration_page`) or part of its name.
        id: Option<String>,
        /// Download every document of the term into the -o directory.
        #[arg(long, conflicts_with = "id")]
        all: bool,
        /// Output file (`-` for stdout), or the directory with --all.
        #[arg(short, long, value_name = "PATH")]
        output: Option<String>,
        #[command(flatten)]
        policy: PolicyArgs,
    },
}

#[derive(Subcommand, Debug)]
enum PaymentsCmd {
    /// Upcoming payments, or past ones with --past (payment-list/v1).
    #[command(visible_alias = "ls")]
    List {
        /// Past (paid, refunded) transactions instead of upcoming ones.
        #[arg(long, conflicts_with = "all")]
        past: bool,
        /// Upcoming and past transactions.
        #[arg(long)]
        all: bool,
        /// Policy number, or part of its address.
        #[arg(long, value_name = "POLICY")]
        policy: Option<String>,
    },
}

fn main() {
    let cli = Cli::parse();
    // A sign-in that can no longer be read names this profile's way out.
    let command = || match ACTIVE.get() {
        Some(profile) => session::command(&ConfigStore::new(BIN), profile),
        None => format!("{BIN} --profile <NAME>"),
    };
    let vault = pk_cli_auth::vault::default_dir(BIN).unwrap_or_default();
    if let Err(e) = run(&cli).map_err(|e| bundle::with_commands(e, &command(), &vault)) {
        std::process::exit(output::fail(&e, cli.common.json));
    }
    if let Some(code) = EXIT_CODE.get() {
        std::process::exit(*code);
    }
}

/// The exit code of a command that printed its own failure (`auth key`), set before
/// `run` returns, so it ends with every lock and guard dropped.
static EXIT_CODE: std::sync::OnceLock<i32> = std::sync::OnceLock::new();

/// A JSON answer as a value, or an error, never `null` in its place.
fn encoded(answer: &impl serde::Serialize) -> Result<serde_json::Value, CliError> {
    serde_json::to_value(answer).map_err(|e| CliError::Other(format!("encoding the answer: {e}")))
}

fn run(cli: &Cli) -> Result<(), CliError> {
    let store = ConfigStore::new(BIN);
    match &cli.command {
        Command::Profiles(cmd) => {
            let creds = Store::for_binary(BIN)?;
            pk_cli_config::profile::command::run(
                cmd,
                &kin::profiles::Host {
                    config: &store,
                    keychain: &*creds.keychain,
                    vault: &creds.vault,
                    lock: &|| RefreshLock::for_binary(BIN),
                    quiet: cli.common.quiet,
                },
                &cli.common,
            )?;
            // A new profile is not the sign-in kept from before profiles.
            if matches!(cmd, ProfilesCommand::Add { .. })
                && !cli.common.quiet
                && config::has_unadopted_login(&store.load()?)
            {
                eprintln!(
                    "note: the sign-in from before profiles is in no profile yet; \
                     `{BIN} profiles adopt <NAME>` names it, under a name not in use"
                );
            }
            Ok(())
        }
        Command::Auth(AuthCmd::Reset(args)) => {
            let creds = Store::for_binary(BIN)?;
            let lock = RefreshLock::for_binary(BIN)?;
            let profiles = || Ok(store.load::<Config>()?.profiles);
            // The keychain items of the sign-ins adopted from before profiles: their
            // record of the last try is in them, and goes with them.
            let items = || -> Result<usize, CliError> {
                let profiles = store.load::<Config>()?.profiles;
                let mut removed = 0;
                for name in profiles.names() {
                    if let Some(account) = profiles.legacy_credential(name) {
                        removed += usize::from(creds.keychain.delete(account)?);
                    }
                }
                Ok(removed)
            };
            Reset::new(BIN, "Kin", &creds.vault, &lock)
                .profiles(&profiles)
                .also(
                    "the keychain items of the sign-ins from before profiles: store each \
                     password again with `kin --profile <NAME> auth login --overwrite`",
                    &items,
                )
                .run(args, &cli.common)
        }
        Command::Auth(cmd) => auth(cli, cmd, &store),
        Command::Config(cmd) => config_cmd(cli, cmd, &store),
        Command::Policies(cmd) => policies(cli, cmd, &store),
        Command::Documents(cmd) => documents(cli, cmd, &store),
        Command::Payments(cmd) => payments(cli, cmd, &store),
        // Listing the tools needs no profile; each call checks it (`mcp::LivePortal`).
        Command::Mcp(args) => {
            pk_cli_mcp::run(args, mcp::tools(cli.profile.profile.clone())?)?;
            if args.new_token && !cli.common.quiet {
                eprintln!(
                    "note: the server acts for one profile: start it as \
                     `{BIN} mcp --http --port <PORT> --profile <NAME>`"
                );
            }
            Ok(())
        }
        Command::SelfUpdate(args) => Updater {
            repo: REPO.into(),
            binary: BIN.into(),
            target: env!("BUILD_TARGET").into(),
            current: env!("CARGO_PKG_VERSION").into(),
        }
        .run_noting(
            args,
            cli.common.json,
            cli.common.quiet,
            &pk_cli_mcp::restart_note(BIN),
        ),
        Command::Completions { shell } => {
            clap_complete::generate(*shell, &mut Cli::command(), BIN, &mut std::io::stdout());
            Ok(())
        }
        Command::Info => {
            let info = CliInfo::new(
                BIN,
                env!("CARGO_PKG_VERSION"),
                &format!("https://github.com/{REPO}"),
                AuthInfo {
                    required: true,
                    method: "password".into(),
                    login_hint: Some(format!("{BIN} --profile <NAME> auth login")),
                },
                &["policies", "documents", "payments", "mcp"],
            )
            .with_profiles(&[pk_cli_documents::PROFILE]);
            output::json(&serde_json::to_value(&info).expect("CliInfo serializes to JSON"));
            Ok(())
        }
    }
}

/// The profile a command acts on (`--profile`, required), read before any
/// keychain or network work: its name, its settings and where its
/// bundle is kept.
struct Profile {
    name: ProfileName,
    settings: Settings,
    slot: Slot,
    stored: StoredProfile,
}

fn profile(cli: &Cli, store: &ConfigStore) -> Result<Profile, CliError> {
    let cfg: Config = store.load()?;
    let name = cli.profile.require(&cfg.profiles, BIN)?;
    let settings = cfg.settings(&name)?;
    let slot = session::slot(&cfg.profiles, &name)?;
    let stored = cfg.profiles.stored(&name)?;
    let _ = ACTIVE.set(stored.clone());
    Ok(Profile {
        name,
        settings,
        slot,
        stored,
    })
}

/// The store, with every write for `p` refused once it is removed or is another
/// login's.
fn guarded<'a>(config: &'a ConfigStore, p: &Profile) -> Result<Guarded<'a>, CliError> {
    Ok(Guarded {
        store: Store::for_binary(BIN)?,
        config,
        lock: RefreshLock::for_binary(BIN)?,
        profile: p.stored.clone(),
        account: p.settings.username.clone(),
        held: Cell::default(),
    })
}

/// The profile this run acts as, for a message at its end.
static ACTIVE: OnceLock<StoredProfile> = OnceLock::new();

fn ctx<'a>(
    cli: &Cli,
    p: &'a Profile,
    config: &'a ConfigStore,
    store: &'a dyn BundleStore,
    account: String,
) -> Ctx<'a> {
    Ctx {
        store,
        cfg: &p.settings,
        account,
        slot: p.slot.clone(),
        profile: p.stored.clone(),
        config,
        verbose: cli.common.verbose,
        quiet: cli.common.quiet,
        interactive: cli.common.interactive(),
    }
}

// ------------------------------------------------------------------- auth

fn auth(cli: &Cli, cmd: &AuthCmd, store: &ConfigStore) -> Result<(), CliError> {
    match cmd {
        AuthCmd::Login(args) => {
            // Everything that can be refused is checked before the keychain.
            let code = args.code.resolve()?;
            check_from_env(&args.login.source)?;
            let username = args
                .username
                .as_deref()
                .map(config::validate_email)
                .transpose()?;
            let channel = args
                .channel
                .as_deref()
                .map(config::validate_channel)
                .transpose()?;
            if code.is_some() && (args.login.source.stdin || args.login.source.from_env.is_some()) {
                return Err(CliError::Usage(
                    "--code finishes a parked login; it takes no password source".into(),
                ));
            }
            let mut p = profile(cli, store)?;
            // A mailbox that cannot be read (plain `gro`) stops the login here,
            // before a password is read or a code is sent.
            session::mailbox(&p.settings, &format!("{BIN} --profile {}", p.name))?;
            let name = p.name.clone();
            // Refused before anything is stored.
            session::account(&p.settings, &name, username.as_deref()).map_err(|_| {
                CliError::Usage(format!(
                    "profile `{name}` has no Kin login yet: pass --username <EMAIL> the first time"
                ))
            })?;
            if username.is_some() || channel.is_some() {
                let cfg =
                    config::store_login(store, &p.stored, username.as_deref(), channel.as_deref())?;
                p.settings = cfg.settings(&cfg.profiles.holder(&p.stored)?)?;
            }
            let account = session::account(&p.settings, &name, None)?;
            let creds = guarded(store, &p)?;
            creds.store.before_signin(&p.slot)?;
            let mut c = ctx(cli, &p, store, &creds, account);
            if args.login.non_interactive {
                c.interactive = false;
            }

            if let Some(code) = code {
                // A person's step: the code goes to the login it was sent for.
                let jar = session::login(&c, Some(&code), Sender::Run, true)?;
                return finish_login(cli, &c, jar);
            }
            // Without a person or a mailbox nobody can read the code Kin would send.
            if args.login.non_interactive && !session::reads_codes(&p.settings) {
                return Err(CliError::Auth(
                    "a sign-in has Kin send a code, which nobody would read here: with \
                     --non-interactive and no mailbox, nothing was sent"
                        .into(),
                )
                .because(Reason::PasswordNeedsPerson)
                .with_remedy(format!(
                    "run `{} auth login` at a terminal, or set a mailbox with `{} config set \
                     mailbox gro:<gro profile>`",
                    c.command(),
                    c.command()
                )));
            }

            // Only this login's: a profile whose username changed does not
            // send the old login's password.
            // A bundle that does not read is replaced.
            let stored = bundle::readable(bundle::load(&creds, &c.slot, &c.account))?
                .and_then(|b| b.password);
            let explicit = args.login.source.stdin
                || args.login.source.from_env.is_some()
                || args.op.op.is_some();
            // A password given again over a stored one would start without the stored
            // one's record: a script that pipes in a refused password on every run
            // would send it every time.
            if explicit && stored.is_some() && !args.login.overwrite {
                return Err(CliError::Usage(
                    "a password is already stored; pass --overwrite to replace it".into(),
                ));
            }
            match stored {
                Some(_) if !explicit && !args.login.overwrite => {}
                _ => {
                    let op = match (&args.op.op, &p.settings.op_ref) {
                        (None, Some(r)) if !explicit => OpArgs::reference(r.clone()),
                        _ => args.op.clone(),
                    };
                    let prompt =
                        (!args.login.non_interactive && c.interactive).then_some("Kin password");
                    let secret =
                        args.login
                            .source
                            .read_with_op(&op, &OnePassword::new(), prompt)?;
                    let keep = secret.expose().to_string();
                    bundle::store_password(&creds, &c.slot, &c.account, keep)?;
                }
            }
            if args.login.no_verify {
                if !cli.common.quiet {
                    eprintln!("password stored; nothing was sent (--no-verify)");
                }
                return Ok(());
            }
            // A password whose last try did not sign in is not sent, unless a person asks
            // for the code that one asked for.
            let record =
                bundle::load(&creds, &c.slot, &c.account)?.and_then(|b| b.guard.record().cloned());
            let sender = match &record {
                Some(block) if block.why == Why::NeedsPerson && !args.login.non_interactive => {
                    Sender::Person(block)
                }
                Some(block) => return Err(session::blocked(&c, block)),
                None => Sender::Run,
            };
            let jar = session::login(&c, None, sender, !args.login.non_interactive)?;
            finish_login(cli, &c, jar)
        }
        AuthCmd::Status(args) => {
            let p = profile(cli, store)?;
            let account = p.settings.username.clone();
            let mut status = AuthStatus::new(true, false, AuthMethod::Password);
            status.username = account.clone();
            let mut record = None;
            if let Some(account) = account {
                let creds = guarded(store, &p)?;
                let b = bundle::load(&creds, &p.slot, &account)?.unwrap_or_default();
                record = b.guard.record().cloned();
                if let (Some(block), false) = (&record, cli.common.quiet) {
                    let c = ctx(cli, &p, store, &creds, account.clone());
                    eprintln!("{}", session::blocked(&c, block));
                }
                status.credential_in_keychain = Some(b.password.is_some());
                status.authenticated = b.has_session();
                if b.parked.is_some() && !cli.common.quiet {
                    eprintln!(
                        "a login is waiting for its code: `{} auth login --code <CODE>`",
                        session::command(store, &p.stored)
                    );
                }
                if args.verify && b.has_session() {
                    let c = ctx(cli, &p, store, &creds, account);
                    let mut http = kin::client::Http::new(b.jar.unwrap_or_default(), c.verbose)?;
                    let page = http.get_following("/kin_portal")?;
                    let valid = page.status == 200 && parse::is_signed_in(&page.body);
                    status.session_valid = Some(valid);
                    status.authenticated = valid;
                    if valid {
                        let jar = http.jar.clone();
                        // Not if an `auth logout` took the session meanwhile.
                        bundle::write_back(&creds, &c.slot, &c.account, |b| {
                            if b.jar.is_some() {
                                b.jar = Some(jar);
                            }
                        })?;
                    }
                }
            }
            match (cli.common.json, &record) {
                (true, Some(block)) => {
                    let mut v = status.to_json();
                    v["password_block"] = serde_json::to_value(block.status())
                        .map_err(|e| CliError::Other(format!("encoding the status: {e}")))?;
                    output::json(&v);
                }
                _ => status.emit(cli.common.json),
            }
            Ok(())
        }
        AuthCmd::Retry(args) => {
            let p = profile(cli, store)?;
            let account = session::account(&p.settings, &p.name, None)?;
            let creds = guarded(store, &p)?;
            let c = ctx(cli, &p, store, &creds, account);
            let stored = bundle::load(&creds, &c.slot, &c.account)?.unwrap_or_default();
            let Some(block) = stored.guard.record().cloned() else {
                let done = RetryDone::nothing(stored.has_session(), None);
                if cli.common.json {
                    output::json(&encoded(&done)?);
                } else if !cli.common.quiet {
                    eprintln!("nothing to retry: no failed try holds back the stored password");
                }
                return Ok(());
            };
            // Only on the path that sends: with nothing on record this asks nothing.
            pk_cli_core::confirm::require_confirmable(
                args.force,
                cli.common.interactive(),
                "send the stored password once more",
            )?;
            pk_cli_core::confirm::confirm(
                args.force,
                &format!(
                    "The password was sent on {} and Kin {}. Send it once more? Kin then sends a \
                     code. Failed sign-ins can lock the account",
                    block.at,
                    block.why.said()
                ),
            )?;
            let jar = session::login(&c, None, Sender::Person(&block), true)?;
            bundle::update(c.store, &c.slot, &c.account, |b| b.signed_in(jar))?;
            if cli.common.json {
                output::json(&encoded(&RetryDone::new(None))?);
            } else if !cli.common.quiet {
                eprintln!("signed in to Kin as {}; session stored", c.account);
            }
            Ok(())
        }
        AuthCmd::Key(args) => {
            let p = profile(cli, store)?;
            let creds = Store::for_binary(BIN)?;
            let command = format!("{BIN} --profile {} auth key", p.name);
            let mut checks = vec![creds.vault.check_key(args)?];
            if let (Slot::Keychain(account), None) = (&p.slot, checks[0].failure()) {
                checks.push(key::check_item(&creds.keychain, account, args, |_| Ok(()))?);
            }
            let checks: Vec<_> = checks.into_iter().map(|c| c.in_command(&command)).collect();
            let failed = checks.iter().find(|c| c.failure().is_some());
            if cli.common.json {
                let mut v = failed.unwrap_or(&checks[0]).to_json();
                v["items"] = serde_json::Value::Array(
                    checks
                        .iter()
                        .map(|c| {
                            let mut item = c.to_json();
                            if let Some(item) = item.as_object_mut() {
                                item.retain(|k, _| {
                                    ["account", "read", "outcome", "dialog_needed", "grant"]
                                        .contains(&k.as_str())
                                });
                            }
                            item
                        })
                        .collect(),
                );
                output::json(&v);
            } else {
                for c in &checks {
                    c.render();
                }
            }
            match failed.and_then(key::KeyCheck::failure) {
                Some(e) => {
                    if !cli.common.json {
                        eprintln!("error: {e}");
                    }
                    // The document is out; an error returned would print another. `main`
                    // exits with this code once every lock and guard here is dropped.
                    let _ = EXIT_CODE.set(e.exit_code());
                    Ok(())
                }
                None => Ok(()),
            }
        }
        AuthCmd::Reset(_) => unreachable!("needs no profile"),
        AuthCmd::Logout(args) => {
            let p = profile(cli, store)?;
            let account = p.settings.username.clone();
            if account.is_none() && !args.forget {
                if !cli.common.quiet {
                    eprintln!("not logged in");
                }
                return Ok(());
            }
            let creds = guarded(store, &p)?;
            let end = |jar: &Jar| {
                kin::client::Http::new(jar.clone(), cli.common.verbose)
                    .is_ok_and(|mut http| session::end(&mut http))
            };
            // Without a login there is no session of it, and `--forget` still
            // removes what is there.
            let account = account.unwrap_or_default();
            // Said at once: a later step can fail, and no later run finds the
            // session again.
            let sign_out = || {
                let done = session::sign_out(&creds, &p.slot, &account, args.forget, &end)?;
                let (said, warning) = session::sign_out_note(&done);
                if let Some(warning) = warning {
                    eprintln!("{warning}");
                }
                Ok::<_, CliError>(said)
            };
            let mut token_removed = None;
            let said = if args.forget {
                // Only while the settings are those this command read: a sign-in
                // another command stored meanwhile is not this command's to
                // delete. This profile's alone: the others are other logins. The
                // profile stays, empty; `kin profiles remove` drops the name.
                let (said, removed) = config::forget_login(store, &p.stored, &p.settings, || {
                    let said = sign_out()?;
                    // So the next server to start cannot reuse it. A running
                    // server read the token at its start and keeps it in
                    // memory, and the variable is beyond this command: the
                    // message says what those take.
                    Ok((
                        said,
                        creds
                            .store
                            .keychain
                            .delete(pk_cli_mcp::HTTP_TOKEN_ACCOUNT)?,
                    ))
                })?;
                token_removed = Some(removed);
                said
            } else {
                sign_out()?
            };
            if !cli.common.quiet {
                eprintln!(
                    "{said}{}",
                    if args.forget {
                        "; this profile's password and settings removed"
                    } else {
                        ""
                    }
                );
                if let Some(removed) = token_removed {
                    eprintln!("{}", pk_cli_mcp::forget_note(BIN, removed));
                    eprintln!(
                        "a running `{BIN} mcp` of this profile, with or without --http, serves it no \
                         more: sign in, then start it again"
                    );
                }
            }
            Ok(())
        }
        AuthCmd::SetCredential(args) => {
            check_from_env(&args.source)?;
            let p = profile(cli, store)?;
            let account = session::account(&p.settings, &p.name, None)?;
            let creds = guarded(store, &p)?;
            creds.store.before_signin(&p.slot)?;
            // Not read with --overwrite, which also replaces one that does not read.
            if !args.overwrite
                && bundle::load(&creds, &p.slot, &account)?
                    .and_then(|b| b.password)
                    .is_some()
            {
                return Err(CliError::Usage(
                    "a password is already stored; pass --overwrite to replace it".into(),
                ));
            }
            let secret = args.source.read(None)?;
            let keep = secret.expose().to_string();
            bundle::store_password(&creds, &p.slot, &account, keep)?;
            if !cli.common.quiet {
                eprintln!("password stored");
            }
            Ok(())
        }
    }
}

/// `--from-env` takes a variable's name. A value that names none may be the
/// password itself, so it is refused before anything else and not repeated.
fn check_from_env(source: &SecretSourceArgs) -> Result<(), CliError> {
    match source.from_env.as_deref() {
        Some(var)
            if var.is_empty() || var.contains(['=', '\0']) || std::env::var_os(var).is_none() =>
        {
            Err(CliError::Usage(
                "--from-env takes the name of an environment variable, and none is set by the \
                 name given (not repeated here, in case it was the password)"
                    .into(),
            ))
        }
        _ => Ok(()),
    }
}

fn finish_login(cli: &Cli, c: &Ctx, jar: Jar) -> Result<(), CliError> {
    bundle::update(c.store, &c.slot, &c.account, |b| b.signed_in(jar))?;
    let mut status = AuthStatus::new(true, true, AuthMethod::Password);
    status.username = Some(c.account.clone());
    status.credential_in_keychain = Some(
        bundle::load(c.store, &c.slot, &c.account)?
            .and_then(|b| b.password)
            .is_some(),
    );
    status.session_valid = Some(true);
    if cli.common.json {
        status.emit(true);
    } else if !cli.common.quiet {
        eprintln!("signed in to Kin as {}; session stored", c.account);
    }
    Ok(())
}

// ----------------------------------------------------------------- config

fn config_cmd(cli: &Cli, cmd: &ConfigCmd, store: &ConfigStore) -> Result<(), CliError> {
    match cmd {
        ConfigCmd::Path => {
            println!("{}", store.path()?.display());
            Ok(())
        }
        ConfigCmd::Show => {
            // With --profile, that login's effective settings
            // (`profile-settings/v1`: `profile`, `settings`); without, the file
            // as it is (`config-file/v1`: `profiles`, and any top-level settings
            // from before profiles). No secret is in either.
            let (schema, v) = if cli.profile.profile.is_some() {
                let p = profile(cli, store)?;
                (
                    "profile-settings",
                    serde_json::json!({
                        "profile": p.name.as_str(),
                        "settings": serde_json::to_value(&p.settings).unwrap_or_default(),
                    }),
                )
            } else {
                (
                    "config-file",
                    serde_json::to_value(store.load::<Config>()?).unwrap_or_default(),
                )
            };
            output::emit(cli.common.json, schema, v, output::render);
            Ok(())
        }
        ConfigCmd::Set { key, value } => {
            // The key and value are checked first, so a bad one (plain `gro`
            // as the mailbox) is refused whatever the profile.
            Settings::default().set(key, value)?;
            let p = profile(cli, store)?;
            config::change(store, &p.stored, |cfg, name| {
                cfg.update_settings(name, |s| s.set(key, value))
            })
        }
        ConfigCmd::Unset { key } => {
            Settings::default().unset(key)?;
            let p = profile(cli, store)?;
            config::change(store, &p.stored, |cfg, name| {
                cfg.update_settings(name, |s| s.unset(key))
            })
        }
    }
}

// --------------------------------------------------------------- policies

/// The policy a command acts on.
fn pick_policy(
    portal: &mut Portal,
    p: &Profile,
    explicit: Option<&str>,
) -> Result<String, CliError> {
    let cfg = &p.settings;
    let wanted = explicit.map(str::to_string).or_else(|| cfg.policy.clone());
    if let Some(q) = &wanted {
        if q.to_ascii_uppercase().starts_with("KIN-") && !q.contains(' ') {
            return Ok(q.to_ascii_uppercase());
        }
    }
    let all = parse::policies(&portal.page("/kin_portal")?);
    if all.is_empty() {
        return Err(CliError::Upstream(
            "the Kin portal listed no policies (page changed?)".into(),
        ));
    }
    if let Some(q) = wanted {
        return resolve::pick(
            &all,
            &q,
            |p| vec![p.number.clone()],
            |p| &p.address,
            "policy",
        )
        .map(|p| p.number.clone());
    }
    let active: Vec<_> = all
        .iter()
        .filter(|p| p.status.as_deref() == Some("Active"))
        .collect();
    match (all.len(), active.len()) {
        (1, _) => Ok(all[0].number.clone()),
        (_, 1) => Ok(active[0].number.clone()),
        _ => Err(CliError::Usage(format!(
            "this account has {} policies ({}) — pass --policy, or \
             `{BIN} --profile {} config set policy <NUMBER>`",
            all.len(),
            all.iter()
                .map(|p| p.number.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            p.name
        ))),
    }
}

fn policies(cli: &Cli, cmd: &PoliciesCmd, store: &ConfigStore) -> Result<(), CliError> {
    let p = profile(cli, store)?;
    let account = session::account(&p.settings, &p.name, None)?;
    let creds = guarded(store, &p)?;
    let c = ctx(cli, &p, store, &creds, account);
    let mut portal = Portal::open(&c)?;
    let result = (|| match cmd {
        PoliciesCmd::List => {
            let html = portal.page("/kin_portal")?;
            let items: Vec<_> = parse::policies(&html)
                .iter()
                .map(dto::policy_summary)
                .collect();
            if items.is_empty() {
                return Err(CliError::Upstream(
                    "the Kin portal listed no policies (page changed?)".into(),
                ));
            }
            output::emit_list(
                cli.common.json,
                "policy",
                items,
                &["number", "status", "kind", "address", "flood_endorsement"],
            );
            Ok(())
        }
        PoliciesCmd::Get { policy, term } => {
            let number = pick_policy(&mut portal, &p, policy.as_deref())?;
            let path = format!("/kin_portal/policies/{number}/details");
            let (html, selected) = page_for_term(|p| portal.page(p), &path, term)?;
            let detail = parse::policy_detail(&html).ok_or_else(|| {
                CliError::Upstream(format!("could not read {number}'s details (page changed?)"))
            })?;
            let v = dto::policy_detail(&detail, selected.as_ref());
            output::emit(cli.common.json, "policy", v, dto::render_policy);
            Ok(())
        }
    })();
    portal.save()?;
    result
}

// -------------------------------------------------------------- documents

fn documents(cli: &Cli, cmd: &DocumentsCmd, store: &ConfigStore) -> Result<(), CliError> {
    // Argument checks first: none of these may reach the keychain.
    match cmd {
        DocumentsCmd::List { range, .. } => range.validate()?,
        DocumentsCmd::Download {
            id, all, output, ..
        } => {
            if id.is_none() && !all {
                return Err(CliError::Usage(
                    "name a document id, or pass --all -o <DIR>".into(),
                ));
            }
            if *all && output.is_none() {
                return Err(CliError::Usage("--all needs -o <DIR>".into()));
            }
            if *all && output.as_deref() == Some("-") {
                return Err(CliError::Usage(
                    "--all writes files; -o must be a directory".into(),
                ));
            }
        }
    }
    let p = profile(cli, store)?;
    let account = session::account(&p.settings, &p.name, None)?;
    let creds = guarded(store, &p)?;
    let c = ctx(cli, &p, store, &creds, account);
    let mut portal = Portal::open(&c)?;
    let result = (|| {
        let policy = match cmd {
            DocumentsCmd::List { policy, .. } | DocumentsCmd::Download { policy, .. } => policy,
        };
        let number = pick_policy(&mut portal, &p, policy.policy.as_deref())?;
        let path = format!("/kin_portal/policies/{number}/documents");
        let (html, term) = page_for_term(|p| portal.page(p), &path, &policy.term)?;
        let items = parse::documents(&html);
        let date = term.as_ref().and_then(|t| t.start.clone());
        let docs: Vec<(Document, String)> = items
            .iter()
            .map(|d| {
                let mut doc = Document::new(&d.label, &d.name);
                doc.date = date.clone();
                doc.category = Some("policy".into());
                doc.file = d.file.clone();
                (doc, d.url.clone())
            })
            .collect();
        match cmd {
            DocumentsCmd::List { range, .. } => {
                let mut list: Vec<Document> = docs
                    .into_iter()
                    .map(|(d, _)| d)
                    .filter(|d| match (&range.since, &d.date) {
                        (Some(s), Some(dt)) => dt.as_str() >= s.as_str(),
                        _ => true,
                    })
                    .filter(|d| match (&range.until, &d.date) {
                        (Some(u), Some(dt)) => dt.as_str() <= u.as_str(),
                        _ => true,
                    })
                    .collect();
                if let Some(n) = range.limit {
                    list.truncate(n as usize);
                }
                Paged::new("document", list).emit(cli.common.json);
                Ok(())
            }
            DocumentsCmd::Download {
                id, all, output, ..
            } => {
                if docs.is_empty() {
                    return Err(CliError::NotFound(format!(
                        "{number} lists no documents for this term"
                    )));
                }
                if *all {
                    let dir = std::path::PathBuf::from(output.as_deref().unwrap_or("."));
                    std::fs::create_dir_all(&dir)
                        .map_err(|e| CliError::Other(format!("creating {}: {e}", dir.display())))?;
                    let mut saved = Vec::new();
                    let mut skipped = Vec::new();
                    for (doc, url) in &docs {
                        match portal.download(url).and_then(|bytes| {
                            verify_download(&bytes, Some("pdf"))?;
                            Ok(bytes)
                        }) {
                            Ok(bytes) => {
                                let path = dir.join(file_name(doc));
                                write_private(&path, &bytes)?;
                                saved.push(SavedDocument::from_document(
                                    doc,
                                    path.display().to_string(),
                                    bytes.len() as u64,
                                ));
                            }
                            Err(e) => skipped.push(
                                pk_cli_documents::SkippedDocument::new(&doc.id, e.to_string())
                                    .with_code(match e {
                                        CliError::Upstream(_) => pk_cli_documents::SKIP_UPSTREAM,
                                        _ => pk_cli_documents::SKIP_VERIFY_FAILED,
                                    }),
                            ),
                        }
                    }
                    let batch =
                        DownloadBatch::new(dir.display().to_string(), saved).with_skipped(skipped);
                    pk_cli_documents::emit(&batch, cli.common.json);
                    return Ok(());
                }
                let q = id.as_deref().unwrap_or_default();
                let (doc, url) = resolve::pick(
                    &docs,
                    q,
                    |d| vec![d.0.id.clone()],
                    |d| &d.0.name,
                    "document",
                )?;
                let bytes = portal.download(url)?;
                verify_download(&bytes, Some("pdf"))?;
                let target = output.clone().unwrap_or_else(|| file_name(doc));
                if target == "-" {
                    return match std::io::stdout().write_all(&bytes) {
                        // The reader stopped early (`| head`): its choice, not
                        // a failure.
                        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
                        other => other.map_err(|e| CliError::Other(format!("writing stdout: {e}"))),
                    };
                }
                let path = std::path::PathBuf::from(&target);
                write_private(&path, &bytes)?;
                let saved = SavedDocument::from_document(
                    doc,
                    path.display().to_string(),
                    bytes.len() as u64,
                );
                pk_cli_documents::emit(&saved, cli.common.json);
                Ok(())
            }
        }
    })();
    portal.save()?;
    result
}

/// The portal's filename, made safe to join to a path. `fs_safe` rewrites
/// dots too, so the extension is split off first.
fn file_name(doc: &Document) -> String {
    let raw = doc
        .file
        .clone()
        .unwrap_or_else(|| format!("{}.pdf", doc.id));
    let stem = match raw.rsplit_once('.') {
        Some((stem, ext)) if ext.eq_ignore_ascii_case("pdf") => stem.to_string(),
        _ => raw,
    };
    format!("{}.pdf", fs_safe(&stem))
}

/// Policy documents carry names, addresses and loan numbers: owner-only.
fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::fs::OpenOptions;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| CliError::Other(format!("writing {}: {e}", path.display())))?;
    f.write_all(bytes)
        .map_err(|e| CliError::Other(format!("writing {}: {e}", path.display())))
}

// --------------------------------------------------------------- payments

fn payments(cli: &Cli, cmd: &PaymentsCmd, store: &ConfigStore) -> Result<(), CliError> {
    let PaymentsCmd::List { past, all, policy } = cmd;
    let p = profile(cli, store)?;
    let account = session::account(&p.settings, &p.name, None)?;
    let creds = guarded(store, &p)?;
    let c = ctx(cli, &p, store, &creds, account);
    let mut portal = Portal::open(&c)?;
    let result = (|| {
        let number = pick_policy(&mut portal, &p, policy.as_deref())?;
        let base = format!("/kin_portal/policies/{number}/payments");
        let mut views = Vec::new();
        if !past || *all {
            views.push("upcoming");
        }
        if *past || *all {
            views.push("approved");
        }
        let mut items = Vec::new();
        for view in views {
            let html = portal.page(&format!("{base}?billing_status={view}"))?;
            items.extend(parse::payments(&html).iter().map(dto::payment));
        }
        if cli.common.json {
            output::emit_list(true, "payment", items, &[]);
        } else {
            let rows: Vec<_> = items.iter().map(dto::payment_row).collect();
            output::table(&output::table_view(
                &rows,
                &["date", "description", "amount", "status", "card_last4"],
            ));
        }
        Ok(())
    })();
    portal.save()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_keep_one_pdf_extension() {
        let mut doc = Document::new("declaration_page", "Declaration page");
        doc.file = Some("declaration_page.pdf".into());
        assert_eq!(file_name(&doc), "declaration_page.pdf");
        doc.file = Some("KIN-DP-FL-000000001 Renewal Packet.pdf".into());
        let name = file_name(&doc);
        assert!(name.ends_with("Renewal_Packet.pdf"), "{name}");
        assert!(!name.contains('/') && !name.contains(' '));
        doc.file = Some("../../etc/passwd".into());
        assert!(!file_name(&doc).contains('/'));
        doc.file = None;
        assert_eq!(file_name(&doc), "declaration_page.pdf");
    }

    #[test]
    fn terms_parse_their_three_forms() {
        assert_eq!(parse_term("current").unwrap(), TermSel::Current);
        assert_eq!(parse_term("previous").unwrap(), TermSel::Previous);
        assert_eq!(
            parse_term("2025-04-17").unwrap(),
            TermSel::Starting("2025-04-17".into())
        );
        assert!(parse_term("last").is_err());
    }
}
