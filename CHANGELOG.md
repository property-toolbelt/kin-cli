# Changelog

All notable changes to `kin` are documented here. Newest first. The project follows
[SemVer](https://semver.org/); until 1.0, minors carry the breaking-change signal.

## 0.5.2 — unreleased

- Built on cli-common v0.60.0: `self-update` re-signs with the Apple Development identity when
  the keychain has one, else `pk-cli-codesign`, and keeps the code identifier `kin`. It used to
  put every update back on `pk-cli-codesign`, so each update raised the keychain dialog again.

## 0.5.1 — 2026-12-14

- Kin's message on the sign-in form counts as a lock only for one of the words lock, locks,
  locked, locking or lockout on its own. "Blocked", "unlocked" or "clock" in it was read as a lock, and the remedy said to unlock the
  account; it is a refusal now. Both stop later sends, so no extra password went out.

## 0.5.0 — 2026-12-13

A stored password Kin did not take is not sent again until a person acts, and a run nobody
watches has Kin send a code only when a mailbox reads it. Up to now every command whose
session had lapsed sent the stored password again, refused or not, and asked Kin for a code.

**Breaking**

- **Without a terminal and with no `mailbox`, a lapsed session sends nothing**: exit 3,
  reason `password_needs_person`, naming `auth login` and `config set mailbox`. So does `auth
  login --non-interactive` with no mailbox. Up to now it sent the password and had a code
  sent nobody would read. With a mailbox (`gro:<gro profile>`, email channel), kin signs in by
  itself as before; `config unset mailbox` stops that.
- **A sign-in sends the stored password alone.** `$KIN_PASSWORD` is no longer read, and no
  sign-in reads 1Password: `auth login` and `auth set-credential` fetch the password (`--op`,
  `op_ref`, `--stdin`, `--from-env`, the prompt) and store it. `secret_sources` is no longer
  read; `config set secret_sources` is refused, `config unset` removes it.
- `auth login` with a password given over a stored one needs `--overwrite`; without it, exit 2
  and nothing is sent. With a try on record that did not sign in it sends nothing either.
- Callers that pass no `--profile` stop with exit 2 as in 0.4.0: the kin-cli plugin's `kin mcp`
  and cli-mcp's `kin_cli` when the model gives no profile.

**The stored password**

- What came of each try is kept in the bundle beside it. A refused password
  (`password_refused`) or a locked account (`account_locked`) stops every later command before it
  sends anything. A try with no answer (`password_outcome_unknown`) allows one more after 15
  minutes, then none. The sign-in form is posted once, never retried. `auth status` shows
  `password_block`.
- A run without a person asks Kin for no new code while one it asked for is still waiting (exit
  3, `code_waiting`); with a mailbox it first waits up to two minutes for the run that asked for
  the code to sign in, and uses that sign-in. When the mailbox gives no code twice, sign-ins without a person stop
  (`password_needs_person`) until `auth retry` or a new password.
- Two commands that find the session lapsed at once send the password once.

**New**

- `auth retry` (`auth-retry/v1`) sends the stored password once more after a try that did not
  sign in, after asking. With nothing on record it says so and asks nothing.
- `auth key` (`auth-key/v1`) reads every keychain item the profile needs.
- `auth reset` (`auth-reset/v1`) removes every entry of the vault and its key, and the keychain
  items of the sign-ins adopted from before profiles, for a key that is lost.
- **A command that nobody watches no longer waits for ever for the keychain.** Without a
  terminal it ends after 60 seconds with exit 3 (`key_not_read`). Do not run it again at once,
  since each run raises another dialog: answer the dialog, or run `kin --profile <NAME> auth
  key` at the screen. `KIN_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none.
- A missing, unknown or malformed `--profile` has a reason in the JSON error:
  `profile_required`, `profile_unknown`, `profile_invalid`. Exit 2.
- cli-common v0.57.0, up from v0.56.0.

### Rolling back to 0.4.0

1. With this release, run `kin --profile <NAME> auth status`. If it shows a `password_block`,
   store the right password first (`auth login --overwrite`): 0.4.0 keeps no record, and would
   send the refused one on every lapsed session.
2. Install 0.4.0 (its release tarball, or `cargo install --locked --git
   https://github.com/property-toolbelt/kin-cli --tag v0.4.0`). It reads the bundles and the
   config as they are; the record in a bundle is dropped the first time 0.4.0 writes it.
3. A `secret_sources` that 0.5.0 refused to set is as 0.4.0 left it.

**Way back to 0.5.0**: install it. A bundle 0.4.0 wrote has no record, so the next sign-in is
its first try.

## 0.4.0 — 2026-12-12

A renamed profile keeps its sign-in where it is. No new sign-in is needed, and no keychain
item is renamed.

- `kin profiles rename` moves nothing: a profile's password and session are kept in the vault
  under a storage name (`<NAME>.<16 hex digits>`) that it gets when it is added or adopted and
  keeps. Before, a rename that was cut off halfway could leave the sign-in under the other
  name. A profile made by 0.3.0 stays stored under the name it had.
- A profile removed and added again starts signed out, and a command that was running for the
  removed one stores nothing.
- New: `kin profiles leftovers` (`profile-leftovers/v1`) lists sign-ins kept under a storage name
  no profile has, as after a lost config. `--remove <STORAGE_NAME>` deletes one for good
  (`profile-leftover-removed/v1`); it asks first unless `--force`.
- `kin profiles remove` needs no vault key, so a lost one does not stop it.
- A command stores a password or session only while its profile is still for the Kin login it
  started for. With another one set meanwhile, `auth login` and `auth set-credential` exit 3
  (reason `account_mismatch`) with nothing stored, and a read prints what it read and stores
  nothing. Before, it replaced the other login's password.
- Fixed: `auth logout --forget` could delete a session without signing it out at Kin: one that
  another command stored while the first was being signed out. It was then live at Kin with
  nothing left here to end it. Every version before this has the fault. `auth logout` now signs out
  each session it deletes, also when it cannot have the lock in time (exit 5, reason
  `deleted_lock_held`; run it again), and with `--forget` another login's session that is still
  stored for the profile. When Kin does not confirm a sign-out, it says so: that session may work
  there until it lapses.
- After `auth logout --forget`, start a running `kin mcp` of the profile again, with or without
  `--http`: it serves the profile no more, and says so. The logout says it too.
- `auth login` and `auth set-credential` check that the sign-in could be stored before they read a
  password or send a code. A keychain dialog that is denied or not answered stops them there.
- The reason of a keychain that did not give the key is `key_not_read`, also in `auth login`. It was
  missing for a denied dialog and `credential_unreadable` for one nobody answered.
- `kin profiles leftovers` with the vault's key lost names the commands that mend it. That error also
  says where the vault's files are: entries no profile has can then only be deleted there.
- `kin mcp` acts for the profile it was started for, also after a rename, and never for another
  profile that gets its name. The commands it gives name the profile as it is called now. After a
  rename, put the new name where the server is started (the MCP registration, the extension's
  setting, the launchd plist): its next start fails on the old one, or serves another profile that
  has it by then.
- Messages name the profile as it is called when they are printed.
- `profiles add`, `adopt` and `rename` refuse the name `drive` (exit 2).
- cli-common v0.56.0, up from v0.51.0.

### Going back to 0.3.0

0.3.0 reads a config that 0.4.0 only used. Once 0.4.0 has added, adopted or renamed a profile,
or run `auth logout --forget`, 0.3.0 refuses the file (exit 1, unchanged), since it would look
for the sign-ins under other names. So keep a copy before the first of those:

```sh
cp -n ~/.config/kin/config.json ~/.config/kin/config.json.0.3
```

To go back, install 0.3.0 and put the copy back over `config.json`. A profile added since is
not in it and needs a new sign-in, and one removed since is listed with no sign-in. Without a
copy, use 0.4.0 to remove each profile added since, and each one `auth logout --forget` was run on
(add that one again in 0.3.0), and rename the others to the names they had. Do not remove the
adopted profile: that deletes the sign-in from before profiles. If it was adopted with 0.4.0,
renaming does not help either, so edit `~/.config/kin/config.json` by hand, last and with no `kin`
running. In `profiles`:

1. Delete the `storage_name` line of the adopted profile, and keep its `legacy_credential`. When
   `storage_name` was the last line of its entry, also delete the comma that then ends the line
   before it: JSON allows none before a `}`.
2. When no entry has a `storage_name` any more, delete the first entry, whose key is `this file was
   written by a newer version of this program; …`. 0.3.0 refuses the file until then.

To go back to 0.2.x, follow "Rolling back" under 0.3.0, which holds for 0.4.0 too.

## 0.3.0 — 2026-12-12

Breaking: every command that touches a Kin login now needs `--profile <NAME>`.

- Profiles: each Kin login is a named profile, and `--profile <NAME>` is required on
  `auth login|status|logout|set-credential`, `policies`, `documents`, `payments`,
  `config set|unset` and every `kin mcp` tool call. There is no default profile, no
  environment variable and no config value that picks one, and a lone profile is never
  picked. Without the flag a command exits 2 listing the profiles (or naming
  `kin profiles add <NAME>` when there are none), before the keychain or Kin is reached.
  `--help`, `--version`, `info`, `profiles …`, `completions`, `self-update`,
  `config path`, `config show` and `kin mcp --list-tools` need none.
- `kin profiles list|add|rename|remove|adopt` (`profile-list/v1`, `profile-change/v1`).
- Upgrading: run `kin profiles adopt <NAME>` once. The sign-in kept before profiles (the
  keychain item `piekstra.kin` / your login email) becomes profile `<NAME>` and stays where
  it is, so its Always Allow grant carries over and nothing asks again. It keeps reading the
  top-level settings until you change one, with `kin --profile <NAME> config set|unset` or
  `kin --profile <NAME> auth login --username|--channel`, which moves them under the
  profile. Then pass `--profile <NAME>` everywhere `kin` is
  called: scripts, launchd agents, `claude mcp add kin -- kin mcp --profile <NAME>`.
- Upgrading a `kin mcp --http` launchd agent: without `--profile` it still starts, and
  answers every call with a usage error. In
  `~/Library/LaunchAgents/com.piekstra.kin-mcp-http.plist`, add `<string>--profile</string>`
  and `<string><NAME></string>` to the end of `ProgramArguments`, then load the edited file
  (`launchctl kickstart` alone restarts the old arguments):

  ```sh
  launchctl bootout gui/$(id -u)/com.piekstra.kin-mcp-http
  launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.piekstra.kin-mcp-http.plist
  ```
- A profile added since keeps its password and session in kin's vault
  (`~/.config/kin/vault/`, `<profile>/bundle`, one keychain key for every profile), so a
  second login adds no keychain item.
- Settings are per profile (`profiles.<name>` in the config). `config show` now carries a
  schema: with `--profile <NAME>` it is `profile-settings/v1` (`profile`, and that profile's
  `settings`); without, `config-file/v1` (the whole file). Its `--json` was untagged and
  flat before, so a script reading `.username` reads `.settings.username` with `--profile`.
- Login emails are kept and compared trimmed and lowercased, so a `username` that differs
  only in case is the same login; a bundle stored in mixed case still matches.
- A password and session belong to the login email they were stored for. Changing a
  profile's `username` (`auth login --username`, `config set username`) no longer sends
  the old login's password or replays its session: the next sign-in asks for the new
  login's password and replaces the old bundle.
- `auth logout --forget` removes that profile's password, session and settings (no longer
  the whole config) and the `mcp --http` token; `profiles remove` drops the name.
- `mailbox` must name a gro profile: `gro:<gro profile>` (`gro profiles list`). Plain `gro`
  is a usage error at `config set` and at login, since gro has no default profile; a config
  that still has it gets that error from `auth login` before any password is read. The code
  is read with `gro --profile <gro profile>`.
- `kin mcp` serves the profile named by `kin mcp --profile <NAME>`. A server started
  without one still lists its tools, and answers every call with a usage error naming the
  flag and the profiles. The Claude Desktop extension asks for the profile's name and passes
  it on.
- A `kin mcp` server waits at most 20 seconds for the keychain. A call made while a keychain
  dialog is open fails, saying to answer it, and raises no second one.
- `auth login` and `auth set-credential --overwrite` replace a stored sign-in that is damaged
  (a vault entry that does not decrypt), and `auth logout --forget` removes one. Before, each
  stopped on reading it. The error for one names the command that mends it.
- `--from-env` refuses a value that names no environment variable without printing it, in case
  it was the password.
- Messages that name a command (`auth login --code`, sign in again) name it with the
  profile: `kin --profile <NAME> auth login …`.
- Two `kin` commands that change the config at once both take effect: each change is a locked
  read-modify-write (`config.json.lock` in `~/.config/kin/`, empty and never removed). Before,
  one of them could be lost. A command that finds the lock held for 10 seconds exits 5 having
  changed nothing. A `kin` from before 0.3.0 does not take the lock.
- `auth logout --forget` and `profiles rename|remove` refuse (exit 1) to overwrite a change
  another command made to the same profile while they ran. Run them again to finish.
- `auth logout --forget` clears a profile with no `username` too. On the adopted profile, it
  and `profiles remove` also delete `config.json.pre-profiles`, which names the same login.
  After a forget, no trace of that login is left in the config, and the profile's next
  sign-in is kept in the vault.
- A `kin` command or `auth status --verify` that finishes after an `auth logout` no longer puts
  the session back.
- `profiles add` says so when a sign-in from before profiles is still in no profile.
- `auth logout --forget` and `profiles remove` also remove the vault's keychain key once no
  profile's entry is left.
- With no profile yet, the error for a missing `--profile` names `kin profiles adopt <NAME>`
  beside `kin profiles add <NAME>`.
- cli-common v0.51.0, up from v0.29.0.

### Rolling back

0.2.x reads only the top-level settings, and drops the `profiles` section the next time it
writes the config. 0.3.0 moves the adopted profile's settings out of the top level on their
first change (`config set|unset`, or `auth login --username|--channel`). So the first
`profiles adopt` or `profiles add` keeps the file as 0.2.x left it, as
`config.json.pre-profiles`. To go back, save the 0.3.0 config first, since it holds the
settings of every profile added since, then restore that copy. To leave 0.3.0 for good, read
the last part of this section first.

0.2.x does not know `--profile` and exits 2 on it, so take it out of every caller: scripts, MCP
client settings, and the `kin mcp --http` launchd agent, which launchd would otherwise keep
restarting. Stop the agent first, and remove `<string>--profile</string>` and the name after it
from `ProgramArguments` in its plist:

```console
$ launchctl bootout gui/$(id -u)/com.piekstra.kin-mcp-http
```

```sh
test ! -e ~/.config/kin/config.json.profiles &&
  cp ~/.config/kin/config.json ~/.config/kin/config.json.profiles &&
  cp ~/.config/kin/config.json.pre-profiles ~/.config/kin/config.json
```

Then install 0.2.x. The commands here use the default folder; with `XDG_CONFIG_HOME` set, use
the one `kin config path` names. Each block stops before it would overwrite a saved file, so
running one twice changes nothing more.

If the adopted profile's login email changed while you used 0.3.0, sign in again before any
other `kin` command, and before starting a `kin mcp` server:

```console
$ kin auth login --username <EMAIL> --overwrite    # with 0.2.x
```

0.2.x and the adopted profile share one keychain item, named after the old email. It now holds
the new login's password and session, while the restored config names the old login, and 0.2.x
does not compare the two: it would show the new login's policies as the old one's, and send
Kin the old email with the new login's password. `--overwrite` asks for the password instead
of using the stored one. `auth status --verify` cannot tell: it checks that the session works,
not whose it is. If `op_ref` is set, the password comes from there, so for another login than
the restored one run `kin config unset op_ref` first.

Then start the agent again:

```console
$ launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.piekstra.kin-mcp-http.plist
```

- There is no `config.json.pre-profiles` when 0.3.0 wrote the first config, or once the
  adopted profile was forgotten or removed. The last line then fails with the config saved:
  go on, and sign in again with 0.2.x.
- Otherwise 0.2.x finds its sign-in, because the keychain item never moved. What 0.3.0
  changed since (`config set|unset`, `auth login --username|--channel`) is not in the
  restored file: set it again, the login first, as above.
- 0.2.x cannot reach the sign-ins of profiles added since. They stay in
  `~/.config/kin/vault/`.
- `config.json.profiles` names your logins, and no `kin` command removes it.

To get the profiles back, stop the agent with the same `bootout`, install 0.3.0 again and,
before any other `kin` command:

```sh
test -e ~/.config/kin/config.json.profiles &&
  { grep -q '"profiles" *:' ~/.config/kin/config.json ||
    cp ~/.config/kin/config.json ~/.config/kin/config.json.pre-profiles; } &&
  mv ~/.config/kin/config.json.profiles ~/.config/kin/config.json
```

The copy keeps 0.2.x's newest settings for another way back. A `config.json` that still has
`profiles` is 0.3.0's own, not written by 0.2.x since, and is not copied. If 0.2.x's
`auth logout --forget` deleted `config.json`, that copy fails and nothing changes. Run this
instead, which also removes the old copy, since it names the forgotten login:

```sh
test ! -e ~/.config/kin/config.json && test -e ~/.config/kin/config.json.profiles &&
  rm -f ~/.config/kin/config.json.pre-profiles &&
  mv ~/.config/kin/config.json.profiles ~/.config/kin/config.json
```

If you signed in to another login with either version in between, sign in to the adopted
profile again before any other command, with the email the profile is for:

```console
$ kin --profile <NAME> auth login --username <EMAIL> --overwrite
```

The reason is the same: the config that came back may not name the login whose password and
session the shared keychain item now holds. 0.2.x does not record whose they are, so 0.3.0
takes them for the login the item is named after. The other profiles are in the vault, which
0.2.x never touches. `op_ref` needs the same care as above
(`kin --profile <NAME> config unset op_ref`).

Every profile then has the settings it had, and its sign-in unless 0.2.x signed out of it,
with no `profiles adopt` to run. What 0.2.x changed in between is not in the file:

- `config set|unset`: make the change again with `kin --profile <NAME> config set|unset`.
- `auth login --username|--channel`: run `kin --profile <NAME> auth login` with the same
  flags, and for another login with `--overwrite`, first, as above.
- `auth logout`: run `kin --profile <NAME> auth login`.

Last, put `--profile` and the name back in every caller and in the agent's plist, and start the
agent with the same `bootstrap`.

To leave 0.3.0 for good, remove every profile whose sign-in is in the vault while 0.3.0 is still
installed (if you went back already, get the profiles back first). 0.2.x cannot reach or remove
those sign-ins:

```console
$ kin config show                 # a still-adopted profile has `legacy_credential`
$ kin profiles remove <NAME>      # every profile without it
```

Keep a still-adopted profile: removing it deletes the sign-in 0.2.x uses. If you ran
`auth logout --forget` on the profile made by `kin profiles adopt`, it is no longer adopted:
remove it too, since anything it signed in to later is in the vault. Then go back as above,
and when 0.2.x works, delete the two copies, which name your logins:

```sh
rm -f ~/.config/kin/config.json.profiles ~/.config/kin/config.json.pre-profiles
```

What stays is what 0.2.x uses: `config.json`, and in the keychain (service `piekstra.kin`) the
adopted sign-in, if it was not forgotten, and the `mcp --http` token. The vault's keychain key
goes with the last entry, so once no keychain item `vault-key` is left in that service,
`~/.config/kin/vault/` holds no sign-in. It and `config.json.lock` can then be deleted. While
that item is there, the vault still holds a sign-in: of a profile not removed yet, or in a file
that `profiles remove` said did not decrypt.

## 0.2.1 — 2026-11-04

- `auth logout --forget` says what the connector token's state leaves true, and claims a removal only when there was an item: a running `kin mcp --http` keeps the token it started with, and one on `$KIN_MCP_TOKEN` never had an item to remove.
- cli-common v0.29.0, up from v0.22.0, which brings the Windows config and self-update fixes.

## 0.2.0 — 2026-11-03

- `kin mcp`: four read-only tools for Claude: `kin_policies`, `kin_policy`, `kin_documents`
  and `kin_payments`. They run over stdio for Claude Code and Claude Desktop, and with
  `--http` on 127.0.0.1 behind a bearer token for Claude on the web and mobile through your
  own Cloudflare Worker and tunnel. No tool can pay a bill, change a policy or its coverage,
  file a claim or change anything at Kin.
- `kin mcp` never signs in, sends the password, asks for a one-time code, reads the mailbox
  or writes the keychain, and reads the config and the session on each call. A lapsed session
  is an error naming `kin auth login`. A changed page is an error rather than an empty list.
  Every other command is unchanged.
- `kin auth logout --forget` also removes the `mcp --http` token, and says what a running
  server and `$KIN_MCP_TOKEN` still need.
- Releases attach `kin-<version>.mcpb`, a Claude Desktop extension, and a Windows x86_64
  tarball.
- `self-update` says to restart a running `kin mcp --http` and to install the new `.mcpb`.
- cli-common v0.22.0, up from v0.15.1. Rust 1.89 or later.
