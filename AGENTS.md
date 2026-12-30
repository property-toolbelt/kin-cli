# AGENTS.md — kin-cli

`kin` is a read-only CLI for the Kin Insurance customer portal
(`app.kin.com`): policies, coverages and deductibles, documents, payments.
It conforms to the piekstra-cli/1 spec and is built on the `pk-cli-*` crates
from [cli-common](https://github.com/piekstra/cli-common), pinned to **v0.60.0**.

## Layout

| File | Owns |
|---|---|
| `src/main.rs` | the clap tree, argument checks, dispatch, exit codes |
| `src/client.rs` | HTTP to `app.kin.com` with hand-followed redirects (`Http::at` takes the portal base, so a test can stand a stub in); the login (`KinLogin`, an `OtpTransport`) |
| `src/session.rs` | the shared one-time-code flow wired to Kin; `Portal`: a read that signs in again once when the session lapsed; and the read helpers `kin mcp` shares with it (`signed_in_body`, `TermSel`, `page_for_term`) |
| `src/parse.rs` | total parsers over the server-rendered pages |
| `src/dto.rs` | the JSON shapes and the `policies get` text view |
| `src/bundle.rs` | a profile's one bundle (password, session, parked login), where its `Slot` keeps it, and its two views (password source, parking slot) |
| `src/jar.rs` | the cookie jar that survives between runs |
| `src/config.rs` | non-secret settings, per profile (`Config::settings`) |
| `src/profiles.rs` | `kin profiles …`: the `ProfileHost` that removes what is kept under a profile's storage name, and lists and removes leftovers |
| `src/mcp.rs` | `kin mcp`: read-only tools over a read path that never signs in and never writes the keychain; its module doc says why |
| `docs/api.md` | every request, hook and trap — read it before touching a parser |

## Profiles

Every command that touches a Kin login takes `--profile <NAME>`, and it is
required: no default, no environment variable, a lone profile never picked
(cli-common DESIGN.md §2.5). Run without it, such a command exits 2 listing
the profiles, before the keychain or the network. `--help`, `--version`,
`info`, `profiles …`, `completions`, `self-update`, `config path`,
`config show` (without `--profile`: the whole file) and `mcp`'s tool list
need none. `kin mcp --profile <NAME>` serves one login; a call on a server
started without one is a usage error naming the flag and the profiles.

- Settings live under `profiles.<name>` in the config. The top-level keys
  are what kin kept before profiles; only the profile that adopted that
  sign-in reads them, for a key its own settings leave unset, and the first
  change to its settings (`config set`/`unset`, or `auth login --username`/
  `--channel`) moves them under it (`Config::update_settings`).
- A profile's bundle is `Slot::of(&profiles, &name, "bundle")`: the vault
  entry `<storage name>/bundle` (`~/.config/kin/vault/`, one keychain key for
  every profile), or, for the adopted profile, the keychain item it always
  used. The storage name is drawn when the profile is added and stays through
  `profiles rename`, which is one config write. One from kin 0.3 is stored
  under its name. Never build a key from a profile's name.
- A command keeps the `StoredProfile` it read at its start and finds its
  profile again by that (`Profiles::holder`), never by name: it can be renamed
  meanwhile and another can get the name. `kin mcp` pins it as it starts (below).
- Every write of a bundle goes through `bundle::Guarded`: under the refresh
  lock, and only while the profile is there and still for the login the command
  started for (`GONE`, `ACCOUNT_MISMATCH`). `auth logout` ends at Kin every
  session it deletes, through cli-common's `SignOut` (`session::sign_out`),
  with `--forget` another login's too, and says when Kin did not confirm one.
- `kin mcp` looks its profile up as it starts (`LivePortal::new`) and stays
  with it. `auth logout --forget` gives the profile a new storage name, so a
  server from before it must be started again, and says so.
- Only `bundle::is_lost` (a key that is gone, a bundle that does not read)
  counts as a lost sign-in. A key that was not given, with the dialog denied or
  not answered (`Reason::KeyNotRead`), stops the command with nothing changed.
  `auth login` and `auth set-credential` ask first whether the result could be
  stored (`Store::before_signin`).
- A bundle names the login email it belongs to (`Bundle::account`; one
  from before profiles belongs to the email its keychain item is named
  after). A profile whose username changed never reads, sends or removes the
  old login's bundle (`bundle::load`, `bundle::update`); its first write
  replaces it.
- `config.json.pre-profiles` is the file as 0.2 last wrote it, the way back
  to 0.2, which reads only the top-level keys. The write that gives a file
  with no `profiles` its first one replaces the copy (`config::update`), so a
  second upgrade after a rollback keeps the newer state; a file this version
  wrote never replaces one. Forgetting or removing the adopted profile
  deletes the copy: it names the same login.
- `auth logout --forget` on the adopted profile also ends the adoption: the
  item is deleted and `legacy_credential` (the old login's email) dropped, so
  its next sign-in is kept in the vault (`config::forget_login`).
- `auth logout --forget` and `profiles remove` delete the profile's vault
  entry, one that does not decrypt too, then the vault's key when no entry is
  left (`Store::forget`, `Vault::clear_if_empty`).
- Every command a message prints carries `--profile`: the profile's name
  where it is known, as it is called now (`Ctx::command`), else `<NAME>`.
- Every config write is a locked read-modify-write: `config::update` (the
  forgetting ones in `config.rs` call `ConfigStore::update` themselves),
  which the `profiles` command uses too (`ProfileHost::update`). Never
  `load`, then a keychain or network call, then `save`. Do that work first,
  then update, re-checking in the closure what it relied on
  (`config::forget_settings`). The lock is in `~/.config/kin/`, from `HOME`,
  so a test sets `HOME` as well as `XDG_CONFIG_HOME`, or `with_lock_dir`.
- `kin profiles adopt <NAME>` names the pre-profiles item (service
  `piekstra.kin`, account = the top-level `username`), found with a quiet
  keychain read; the item is never renamed, so its Always Allow carries over.

## The auth model

Login is password plus a one-time code (email or text). The flow is
`pk_cli_auth::otp::OtpLogin`; `KinLogin` supplies the two provider steps.

- **One place sends the password:** `session::GuardedLogin::request_code`, under
  the refresh lock, through `pk_cli_auth::password_guard::send_password`, with the
  record in the bundle beside the password (`Bundle::guard`). `KinLogin::request`
  judges the answer (the form again: refused, or locked; no answer after the
  post or a 5xx but 502-504: unknown; no connection, no form, 400, 403, 404, 429,
  502-504: untried) and posts the password once. It takes a `GuardPermit`, which only
  `session.rs` can build (its `Sealed` field is private there), so no other path
  compiles; `KinLogin`'s own `request_code` refuses. The table is in `docs/api.md`.
- The password is the bundle's alone. `auth login` and `auth set-credential`
  fetch it (prompt, `--stdin`, `--from-env`, `--op`, `op_ref`) and store it;
  no sign-in reads `$KIN_PASSWORD` or 1Password.
- With `mailbox` set to `gro:<gro profile>` (and the email channel), the emailed
  code is read through `gro --profile <gro profile>` and a run without a
  terminal signs in by itself. Without a mailbox such a run sends nothing (exit
  3), nor does `auth login --non-interactive`. At a terminal the code is
  prompted for; else the login is parked and the command exits 3 naming `kin
  --profile <NAME> auth login --code <CODE>`.
- A run without a person requests no new code while a parked one is fresh
  (`code_waiting`). With a mailbox it first waits, up to two minutes, for the run
  that asked for that code to sign in, and takes that session. A code it asked for
  that the mailbox did not give counts in `Bundle::codes_missed`; the second records
  `password_needs_person`. A sign-in clears the count in the write that stores its
  session (`Bundle::signed_in`).
- Tests: the feature `test-keys` gives `tests/sign_in.rs` a keychain in files
  (`KIN_TEST_KEYS`), a Kin on 127.0.0.1 (`KIN_TEST_PORTAL`, and no other host),
  a mailbox file (`KIN_TEST_MAILBOX`) and a clock (`KIN_TEST_NOW`). A release has
  none of them; `make smoke` and the release job check.
- Plain `gro` is a usage error, at `config set` and at login (before the
  keychain): gro has no default profile, so it names no mailbox. The error
  names `gro:<profile>` and `gro profiles list`. `session::mailbox` builds
  `GroMailbox::new().profile(<gro profile>)`.
- Every read replays the stored session. A redirect to sign-in triggers one
  re-login and one retry (`Portal::page`). `kin mcp` does not use `Portal`: a
  lapsed session is an auth error there (`mcp::LivePortal`).

## One bundle per profile

One JSON value per profile holds the password, the session jar and any
parked login (`Bundle`): the vault entry `<storage name>/bundle` under the vault's
one keychain key (`piekstra.kin`, account `vault-key`), or, for the profile
that adopted the sign-in from before profiles, the keychain item it always
used (service `piekstra.kin`, account = the login email). One value because
every item a freshly built binary reads is its own macOS prompt; the vault
keeps that to one item however many profiles there are. Every
`make` target that produces a binary signs it with an Apple Development
identity when the keychain has one, else the self-signed `pk-cli-codesign`
identity, so a rebuild keeps the "Always Allow" grant.

## Non-negotiable conventions

- `--json` on every command, one schema-tagged DTO on stdout, diagnostics on
  stderr. Exit codes: 0 ok, 1 other, 2 usage, 3 auth, 4 not
  found, 5 upstream, or the config or token-refresh lock held too long
  (`deleted_lock_held`: already deleted, run again), 6 unconfirmed.
- Arguments are validated before the keychain or the network is touched.
- A stored bundle that does not read is `bundle::UNREADABLE`: a sign-in
  replaces it (`bundle::store_password`), `auth logout --forget` removes it,
  nothing else writes over it, and `bundle::with_commands` names the way out.
- `kin mcp` opens its bundles with `Store::for_server`, whose keychain reads
  are bounded; every other command with `Store::for_binary`.
- A flag that takes a variable's name never prints a value that names none
  (`check_from_env`): it may be the secret.
- Secrets never go on argv, into a log, or into an error. Errors and
  `--verbose` lines carry URL paths only (`client::path_of`): a document
  link's query is a pre-signed credential.
- Read-only. The payments page embeds a live payment form; nothing in `kin`
  posts to it. The first write would need SPEC §1.3's confirmation gate and
  a change to this paragraph in the same commit. No MCP tool may reach one
  at all: `mcp::Reads` offers page reads alone, and `tests/mcp_readonly.rs`
  fails on anything but a GET to a listed page.

## Success is never a status code

A page counts only when it renders signed in (`parse::is_signed_in`). A code
counts only when the portal then loads signed in. A download counts only
after `verify_download` sees a PDF. A parser that finds nothing is exit 5
("page changed?"), never an empty success.

## Tests are offline, always

`cargo test` never touches the keychain or the network (`tests/cli_surface.rs`
also points `HOME`, where the vault lives, at its temp dir):

- `tests/cli_surface.rs` runs the binary with `XDG_CONFIG_HOME` pointed at a
  per-test directory (unique by counter, not clock), so no test inherits a
  configured login.
- `tests/fixture_shapes.rs` runs the parsers over scrubbed captures in
  `tests/fixtures/` (scrubbing policy in its README).
- `tests/no_personal_data.rs` scans every tracked file for personal-data
  shapes.
- `tests/mcp_readonly.rs` runs the tools over the real read path against a stub
  portal on 127.0.0.1, with an in-memory vault (`Http::at` takes the host as an
  argument, and only there). `tests/mcp_stdio.rs` and `tests/mcp_http.rs` drive
  the binary only down paths that stop before the keychain.

Every live login spends a code and Kin may rate-limit or lock the account.
Never log in to "check something"; use the fixtures.

## Definition of done

`make verify` green, the change exercised through the **installed** binary
(`make install`, then every affected command with and without `--json`),
`docs/api.md` matching reality, and no personal data in the diff.
