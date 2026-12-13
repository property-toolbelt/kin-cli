# kin-cli

Read-only command-line access to the [Kin Insurance](https://www.kin.com)
customer portal: your policies, their coverage limits and deductibles
(including Kin's flood endorsement), policy documents, and payments. It can
also serve them to Claude, read-only, over MCP.

Unofficial; not affiliated with Kin Insurance. Conforms to piekstra-cli spec v1.

```console
$ kin --profile home policies list
NUMBER | STATUS | KIND | ADDRESS | FLOOD_ENDORSEMENT
KIN-DP-FL-000000001 | Active | Homeowner | 100 Example St, Exampleton, FL 00000-0000 | true

$ kin --profile home policies get --term previous
$ kin --profile home documents download declaration_page -o declarations.pdf
$ kin --profile home payments list --all
```

## Install

```sh
cargo install --git https://github.com/property-toolbelt/kin-cli --locked
# or, from a checkout (also signs the binary on macOS):
make install
```

## Profiles

Each Kin login is a named profile, and every command that touches a login
takes `--profile <NAME>`. It is required: there is no default profile, and a
command run without it exits 2 listing the profiles there are.

```sh
kin profiles add home                               # one per Kin login
kin profiles list
kin profiles rename home house
kin profiles remove house                           # with its password and session; asks first
kin profiles leftovers                              # what is kept for no profile, after a lost config, say
```

A rename moves nothing: a profile's sign-in is kept under a storage name it
gets when it is added. A profile removed and added again starts signed out.
With a config that was lost or made anew, add the profile again and sign in;
`kin profiles leftovers --remove <STORAGE_NAME>` deletes the earlier sign-in
for good. It asks first unless `--force`. The vault is one for every settings
folder (`XDG_CONFIG_HOME`), so look first whether a profile in another one is
kept there.

Upgrading from 0.2: the sign-in you already have becomes a profile with one
command, and its keychain item stays where it is, so nothing asks for keychain
access again:

```sh
kin profiles adopt home                             # the pre-profiles sign-in is now profile `home`
kin --profile home config set mailbox gro:home      # if `mailbox` was plain `gro` (no longer accepted)
```

## Sign in

Kin signs in with your password and a one-time code sent by email or text.

```sh
kin profiles add home
kin --profile home auth login --username you@example.com   # prompts for the password, then the code
```

`auth login` stores the password it used and the session for the profile:
in kin's vault (`~/.config/kin/vault/`, its key in the OS keychain, service
`piekstra.kin`), or, for an adopted profile, in the keychain item it always
used. `--op op://…`, or `op_ref`, has `auth login` and `auth set-credential`
fetch the password from 1Password and store it; no later sign-in reads
1Password.

**Every sign-in has Kin send a code, so a run without a terminal signs in by
itself only with a mailbox.** With `mailbox` set, a command whose session
lapsed signs in again by itself: it sends the stored password, and reads the
emailed code from that Gmail through gro. Without a mailbox, at a terminal it
asks for the code; without a terminal it sends nothing and exits 3 (reason
`password_needs_person`), and so does `auth login --non-interactive`:

```sh
kin --profile home config set mailbox gro:home      # kin signs in by itself from now on
kin --profile home config unset mailbox             # and no longer
```

`mailbox` is `gro:<gro profile>` (`gro profiles list` names them) or `none`,
and works with the `email` channel. Plain `gro` is refused: gro has no
default profile, so it names no mailbox.

**A password Kin did not take is not sent again.** What came of each try is
kept beside the password. After Kin refuses it or says the account is locked,
every later command stops before it sends anything (exit 3, `password_refused`
or `account_locked`), since each failed sign-in counts toward the account's
lock. A try with no answer allows one more after 15 minutes. A run without a
person asks Kin for no new code while one it asked for is still waiting (exit
3, `code_waiting`); with a mailbox it first waits up to two minutes for the run
that asked for the code to sign in, and uses that sign-in. When the mailbox
gives no code twice, sign-ins without a person stop (`password_needs_person`) until you act:

```sh
kin --profile home auth status                  # shows password_block
kin --profile home auth retry                   # send the password once more (asks first)
kin --profile home auth login --overwrite       # store another password
kin --profile home auth login --code 123456     # finish a parked login
```

A keychain read without a terminal ends after 60 seconds with exit 3
(`key_not_read`): answer the dialog, or run `kin --profile <NAME> auth key` at
the screen; do not run the command again at once, since each run raises another
dialog.

## Commands

| Command | Output |
|---|---|
| `profiles list\|add\|rename\|remove\|adopt` | `profile-list/v1` / `profile-change/v1`; needs no `--profile` |
| `profiles leftovers [--remove STORAGE_NAME]` | `profile-leftovers/v1` / `profile-leftover-removed/v1`; needs no `--profile` |
| `auth login` / `status [--verify]` / `logout [--forget]` / `set-credential` | `auth-status/v1` (with `password_block` while a try that did not sign in is on record) |
| `auth retry [--force]` | `auth-retry/v1`: send the stored password once more after a try that did not sign in |
| `auth key` | `auth-key/v1`: read every keychain item the profile needs, at the screen |
| `auth reset [--force]` | `auth-reset/v1`: for a lost vault key; removes every profile's sign-in and the adopted items; needs no `--profile` |
| `policies list` | `policy-list/v1` |
| `policies get [POLICY] [--term current\|previous\|YYYY-MM-DD]` | `policy/v1`: coverage limits, deductibles, flood endorsement and its premium, other features, discounts, lender |
| `documents list [--policy P] [--term T]` | `document-list/v1` (documents/v1 profile) |
| `documents download <ID> [-o PATH\|-]` / `--all -o DIR` | `document-download/v1` / `document-download-batch/v1` |
| `payments list [--past\|--all] [--policy P]` | `payment-list/v1` |
| `config path\|show\|set\|unset` | the profile's settings: `username`, `policy`, `otp_channel`, `mailbox`, `op_ref`; `secret_sources`, which releases before 0.5.0 read, can only be unset. `show --profile N` is `profile-settings/v1`; `path` and `show` without it (`config-file/v1`, the whole file) need no `--profile` |
| `mcp [--list-tools] [--new-token \| --http --port N]` | serves the read-only tools to Claude ([below](#use-with-claude)) |
| `info`, `completions <shell>`, `self-update` | the standard family commands |

Every command takes `--json` (one schema-tagged document on stdout), `-v`,
`-q`. Every command in the table but `profiles`, `config path|show`, `mcp`'s
tool list, `auth reset`, `info`, `completions` and `self-update` needs
`--profile <NAME>`.

Exit codes: 0 ok, 1 another failure (such as a profile another command changed
meanwhile), 2 usage, 3 sign-in needed, or the profile was set to another Kin
login while the command ran (reason `account_mismatch`; nothing was stored), 4
not found, 5 Kin answered unexpectedly, or another `kin` held a lock too long
(try again; with reason `deleted_lock_held`, what was stored has already been
deleted: run the same command again), 6 a confirmation that could not be asked.

`POLICY` is a policy number or a unique part of its address; the
default is the profile's `policy`, else the account's only (or only active)
policy.

## Use with Claude

`kin mcp` serves four read-only tools to Claude over MCP: `kin_policies`, `kin_policy`,
`kin_documents` and `kin_payments`. Nothing can pay a bill, change a policy or its
coverage, file a claim or change anything at Kin. Document results name documents and
carry no link and no contents; you save one with `kin --profile <NAME> documents
download`. A server acts for one profile, named when it starts; one started without
`--profile` lists its tools but answers every call by naming the flag. It stays with that
profile when it is renamed; put the new name where the server is started, since the next start
uses that. After `profiles remove` or `auth logout --forget`, start the server again (after
signing in).

**Claude Code.** After `kin --profile home auth login`:

```sh
claude mcp add kin -- kin mcp --profile home
```

Or install the `kin-cli` plugin from
[claude-plugins](https://github.com/piekstra/claude-plugins), which runs the same
command with the profile you give it.

**Claude Desktop.** Download `kin-<version>.mcpb` from the
[latest release](https://github.com/property-toolbelt/kin-cli/releases/latest) and open it. It
asks for one thing, the profile's name: the bundled `kin` reads the session your installed
`kin` stored for it. On
macOS the bundled binary is a different program to the keychain, so its first call
raises a keychain prompt for the `piekstra.kin` item (the vault's key, or an adopted
profile's sign-in); choose **Always Allow**, or it will ask again. A call waits 20 seconds for
the answer, then says the prompt is open.

Any other MCP client that launches a local server can run `kin mcp --profile <NAME>`.

Unlike the commands above, the tools never sign in, never send your password and never
ask for a one-time code, since each sign-in spends one. When Kin lets the session lapse
they say so, and you run `kin --profile <NAME> auth login` again. Plan on that: the server keeps Kin's
rotated session cookie in memory only, Claude starts a new server for each launch or
session, and each new one starts from the session last stored, which only `kin` commands
advance. How long Kin lets an idle session live has not been measured. `kin --profile
<NAME> auth status --verify` advances the stored session without signing in, as long as it still works.

**Claude on the web and mobile.** claude.ai reaches tools through a remote connector,
and your Kin session stays on your computer, so `kin` serves the same tools from your
computer to a connector you deploy into your own Cloudflare account:

```console
$ kin mcp --new-token            # once: a bearer token, saved in the keychain and printed for the Worker
$ kin mcp --http --port 8753 --profile home   # serve profile `home` on 127.0.0.1 only
```

`--http` takes the token from `$KIN_MCP_TOKEN` if it is set, then from the keychain.

The connector, [cli-common's `connector/`](https://github.com/piekstra/cli-common/tree/main/connector#tools-from-your-computer-home-modules),
reaches that port through a Cloudflare Tunnel in your account; its README walks through
the tunnel, the VPC service, a launchd agent that keeps the server running, and the
`HOME_KIN_TOKEN` secret, with the threat model. `--http` binds 127.0.0.1 only, refuses to
start without the token, refuses any request whose `Host` is not loopback or that carries
an `Origin`, and serves the read-only tools only. Your Kin password and session never
leave your computer, but tool results do: policy numbers, the property address, coverage,
premiums, your lender's name, document names and payments pass through Cloudflare and
reach Claude, and detailed results add applicants' names and the loan number
([`SECURITY.md`](SECURITY.md)). While the computer sleeps, the tools answer that it is
offline.

An agent set up before 0.3.0 starts `kin` without `--profile`, and answers every call with a
usage error. Add `<string>--profile</string>` and `<string>home</string>` (your profile's name)
to the end of `ProgramArguments` in its plist, then load the edited file, which
`launchctl kickstart` does not do:

```console
$ launchctl bootout gui/$(id -u)/com.piekstra.kin-mcp-http
$ launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.piekstra.kin-mcp-http.plist
```

After `kin self-update`, restart the server: a running one keeps the old code, and its
launchd agent restarts it only when it exits. Its start line names the version.

```console
$ launchctl kickstart -k gui/$(id -u)/com.piekstra.kin-mcp-http
```

`self-update` does not reach a Claude Desktop extension, which runs its own copy.
Install the new release's `.mcpb` too.

## How it works

The portal has no API; `kin` reads its server-rendered pages over plain
HTTPS. [docs/api.md](docs/api.md) records every request, the hooks the
parsers rely on, and the traps.

## License

Copyright (C) 2026 Caleb Piekstra. Licensed under the GNU Affero General Public
License, version 3 only (AGPL-3.0-only); see [LICENSE](LICENSE). Releases up to
and including v0.2.1 were published under MIT OR Apache-2.0.
