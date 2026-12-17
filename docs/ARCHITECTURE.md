# Architecture

VaultOS is a Rust workspace. Every program uses `crates/vaultos-core` and vault format v4.

```text
Human → window / Quick Access (renderer/, system web view)
            │ two Tauri commands, checked per window and page
            ▼
        VaultOS (vaultos-desktop) ─┐            ┌─▶ vault.enc (v4), audit-v4.log
                                   │ owns,      │
Human → vaultos (CLI) ─────────────┤ one at a   ├─▶ vaultos-core
                                   │ time       │
        VaultOS --service ─────────┤            └─▶ vaultos-sync ─▶ age + signed Git sync
        vaultosd ──────────────────┘
            ▲  HTTP over a Unix socket (daemon.json token, same-user peers only)
            │
Coding client → vaultos-mcp      Shell agent → vaultos-agent      Browser extension → vaultos-browser
```

| Crate | Role |
| --- | --- |
| `vaultos-core` | Format v4, the store, the audit chain, the v3 upgrade, file safety, process hardening. `sites.rs` matches pages to saved logins by registrable domain (the vendored Public Suffix List), `store/browser.rs` keeps browser pairings and finds, fills and saves logins, and `native_host.rs` registers the browser helper |
| `vaultos-daemon` (`vaultosd`) | The owner's server. `server.rs` serves HTTP/1.1 (hyper, tokio) on `vaultosd.sock`, accepts only peers with this user's id, and requires the session token from `daemon.json` on every route but `/status`. `api.rs` authorizes each agent request independently for scopes, project and folder grants, just-in-time grants and approvals; both `POST /run` and `POST /jobs/start` use the same command checks and environment plan. `jobs.rs` owns the supervised processes, masked logs and access checks for `POST /jobs`. The human can inspect or stop them through `/human/admin`. `human.rs` serves `POST /human/values` to `vaultos read`, `render`, `run` and `scan`, confirmed per request with the password or the app's Touch ID. `access.rs` keeps just-in-time grants in memory, `ssh_agent.rs` is the opt-in SSH agent on `ssh-agent.sock`, and `browser.rs` serves the browser extension's `/browser/*` routes (pairing confirmed by the human; every other route needs the pairing key from the paired extension's origin; agent tokens refused). A guard loop restores `daemon.json`, reloads `vault.enc` when another writer replaced it and applies the idle lock. `autosync.rs` runs sync rounds, holding the store only for their local steps. `run_embedded` lets the desktop and service mode run the same server in-process |
| `vaultos-client` | Finds the owner through `daemon.json` and a trusted socket path, discovers the agent token and maps errors to exit codes. It never starts an owner. `run.rs` starts commands with masked output, and `ssh.rs` talks to an SSH agent's socket |
| `vaultos-mcp` | The stdio MCP bridge (rmcp) with the tool names and schemas in `tools.json`. It keeps no vault state; each tool call is one owner request |
| `vaultos-cli` (`vaultos`, `vaultos-agent`, `vaultos-ssh-sign`, `vaultos-browser`) | The human CLI handles interactive sessions in `session.rs`, checks reviewed plans in `batch.rs`, resolves authorization in `authorization.rs` and guides Linux server enrollment in `setup.rs`. It shares project, item, agent and pending commands in `vaultos-core/src/admin.rs` with the unlocked owner via `/human/admin`, opens the vault itself under the owner lock offline or for exclusive operations, and talks to the owner for `start`, `unlock`, `lock`, `stop`, `status`, `sync now` and, while it runs, `read`, `render`, `run` and `scan`; the agent shell client; Git's SSH signing program; and the browser extension's native messaging host, which relays length-prefixed JSON from the browser to the owner and keeps nothing |
| `vaultos-sync` | Sync format 4. `authority.rs` verifies owner-signed history, `pairing.rs` handles enrollment and roles, `scope.rs` rotates ciphertext and migrates groups, `nudge.rs` discovers Tailscale peers from verified heartbeats, `lib.rs` encrypts, signs, verifies and merges, and `git.rs` runs Git with disabled hooks and known paths only |
| `vaultos-desktop` (`VaultOS`) | The Tauri v2 app (below) |

The owner gives each [supervised job](AGENTS.md#supervised-jobs) a worker
that reads masked output and checks the deadline independently of client
connections. It never needs the store mutex. Worker exits wake the owner
to sign the outcome. The owner schedules the next grant expiry and rechecks
access on saves, reloads, temporary access changes and job queries. A pre-lock hook
stops and joins the workers while their exits can still be signed. The
registry lives only in memory.

For local `vaultos-agent exec`, `POST /inject/exec` checks the agent's inject
scope, project and key approvals. `server/exec.rs` returns metadata and sends
the values on a one-use Unix socket beside the owner socket. Only the original
user and process can collect them, and a lock cancels a pending handoff.
`vaultos-cli/src/exec.rs` launches the command and masks its output. Only
`--file` creates secret files. Both ends guard that directory so a dropped
connection also releases it.

The admin editor in `terminal.rs` reads a controlling terminal with echo off.
It checks the idle deadline and the pinned unlock generation between reads.
Interactive access reviews in `confirmation.rs` discard queued input before
displaying a fresh code or prompting for the password in a multiplexer.
Signal handlers and a panic hook restore terminal settings even when
the CLI cannot unwind. Ctrl-C during a command interrupts owner I/O
without keeping a background copy of the credentials.

After authentication, `store/admin_review.rs` projects commands in order
on a disposable copy of the store. Writes stay in memory and no audit
entries, tokens or configuration files are installed. The owner binds
resolved targets, effective grants, current credentials and keyed import
proofs with a domain-separated HMAC. The CLI compares the reviewed digest
before execution or confirms the whole plan interactively. Live requests
carry the revision returned by the previous step. The owner checks it
and the unlock generation under the same lock as execution.

The [headless Linux service](LINUX-SERVER.md) runs `vaultosd` directly. It starts
locked by default. With unattended unlock enabled, `unlock.rs` checks for
manual locks before reading the startup credential. The owner verifies the
master password and any Secret Key on each `POST /human/admin`. Direct desktop
enrollment uses a separate review route. `vaultos sync now` asks the owner
for one round. Other CLI sync commands, including device scoping and migration,
take the owner lock and open the vault directly. For password rotation, the
CLI derives the new wrapping keys before staging a managed credential, using
the startup reader's file checks. It defers termination signals while it saves
the vault and installs the credential. The configuration lock also protects
cleanup of staged files abandoned by a previous process. Guided setup
collects pairing input while a running service is online and verifies the
sponsor before installing credentials. The CLI defers termination from
stop through restart and unlock, including recovery on errors. It waits
for the owner's approval only after the service is available again.

`vaultos connect` validates the installed helpers and plans user config edits
in `vaultos-cli/src/bin/vaultos/connection_config.rs`. The CLI alone handles
local paths, private credentials and backups. `vaultos-core/src/agents/connection.rs`
stores pending project IDs on the encrypted local agent record. With a desktop
owner the token hash of a new enrollment stays pending as well. The CLI and
the main window submit the selected reviews to the same store operation.
It compares them against current requests before saving any decision.

`vaultos-core/src/env.rs` parses a bounded env import and separates key names
from values. The CLI reads the file once. The owner returns a preview with
an HMAC over the file bytes, project identity, key lists and item revisions,
using a key derived from the Vault Key for this purpose. On confirmation the
CLI submits the same bytes and digest. The owner recomputes the digest and
saves under one store lock. The desktop holds a single parsed import in Rust
between the native picker and confirmation. `renderer/reviews.js` receives an
opaque ID and key lists. A changed target, a new preview or a lock invalidates
the old review.

`vaultos-core/src/store/reviews.rs` creates owner-only key IDs bound to the
displayed metadata, exact revision and sealed value. The CLI and desktop
submit selected IDs. The store checks them again, skips stale rows and
saves the rest together. The agent API retains its scoped pending list,
without review IDs. The separately authenticated [approval relay](AGENTS.md#approval-relay)
receives a limited view of the same pending keys. Each relay decision
uses one version ID and the same store operation as a desktop decision.

`vaultos-sync/src/conflicts.rs` uses the same verified merge as an ordinary
pull. Local keyed IDs let the owner carry over unchanged selections across
a refresh. A separate digest binds the whole decision to the vault snapshot
and verified checkout. A confirmed resolution goes through the normal
encrypted store, signed manifest, counter and Git delivery paths. Push
staging reuses the verified three-way comparison, including before an
access change can publish records. A fast-forward of the checkout alone
cannot settle concurrent edits.

## Remote approvals

`vaultos-daemon/src/remote.rs` holds the operation, a private result claim
and a fresh digest key in memory. `remote/operation.rs` constructs a typed
review and binds the command and target state. The sync engine carries
opaque batches in the sender's existing signed manifest. A verified pull at
the advertised remote tip feeds `vaultos-sync/src/approvals.rs`. The daemon
checks the current authority and revalidates the operation under the store
lock before applying a decision. `agents/remote.rs` enforces credential and
per-project deadlines in encrypted local state. `access.rs` keeps one-use
project credits in memory.

`renderer/remote-approvals.js` displays text-only reviews.
`vaultos-desktop/src/app/remote.rs` requires a fresh human check for each
decision and rechecks the unlock generation. The owner CLI uses the
password-authenticated admin route. The server CLIs share their wait and
cancellation logic in `vaultos-cli/src/remote.rs`. See
[Remote approvals](REMOTE-APPROVALS.md) for the user flow.

## Desktop

`main.rs` builds the Tauri app; `commands.rs` holds the two commands the pages call, `vault` for the main window and `quick` for Quick Access. `from_page` accepts a call only from its own window label at its own page (`index.html` or `quick.html` on the app's origin), so Quick Access cannot reach settings, agents or sync, and every non-public call needs the human's unlock and resets the idle timer. `renderer/tauri-bridge.js` gives the pages the `window.vault` / `window.quick` objects they use, over those commands. The pages never receive a value unless the human reveals or edits it; copies go through `platform.rs`, which on macOS writes concealed, transient, current-host-only pasteboard data and clears it only if unchanged.

`app.rs` keeps the state and lock rules. Unlocking claims `owner.lock` by starting the daemon's server in-process (`run_embedded`), so enrolled agents are served while the window is unlocked; the window's own calls reach the store through the server's handle, never the socket. Every lock bumps a generation, so an unlock still waiting (for its turn, for Touch ID, for another process to hand over the vault) cannot finish after a later Lock. A full Lock stops the server, clears the window, Quick Access and the clipboard, and, for Lock and the hard lock policy's screen lock, sleep and idle, writes the `locked` block and removes the remembered password. Closing the window locks without the block. A soft lock only locks the window. Human-only actions pass `gate`, which requires a recent Touch ID or master-password confirmation when `touchId.humanActions` is on.

The main window's `review-center.js` hosts separate review sections for keys
and agent access. `conflicts.js` presents both sides of sync conflicts.
`commands/reviews.rs` gates reveals and requires fresh confirmation for each
key batch or complete conflict decision. Quick Access has no review commands.

`ui.rs` owns the windows, the menu bar item, the application menu, the Quick Access shortcut, notifications and the watch loop (every 2 seconds: idle, screen lock, a gap in its own clock after sleep, and a server that stopped underneath). `platform.rs` adds the macOS will-sleep and session-resign observers, Touch ID through LocalAuthentication, `enclave.rs` the Touch ID unlock's password copy sealed to a Secure Enclave key, and logind's `LockedHint` on Linux. `keyring.rs` stores the remembered password and the Secret Key in the macOS Keychain (Security framework) or the Secret Service (`secret-tool`), in the preview's namespace, with no plaintext fallback. `prefs.rs` validates the plaintext `desktop-prefs.json`, `login.rs` writes the opt-in LaunchAgent or XDG autostart entry, `search.rs` ranks metadata without values, `export.rs` writes the encrypted PDF export, `items.rs` handles the Trash, generator, one-time code, attachment, version, Watchtower, breach-check and import calls (with `renderer/items.js` on the page side), and `settings.rs` validates the vault's encrypted settings.

`service.rs` is `VaultOS --service`: the same program without Tauri, for the LaunchAgent or systemd unit. It waits while another process holds `owner.lock` or the `locked` block exists, reads the remembered password in a blocking task, runs the embedded server and unlocks it, and returns to waiting when the window asks it to stop (standing back 10 seconds so the window can claim the vault) or when the vault locks underneath it. Conditions a restart cannot fix exit 0.

## Activity

The unlocked main window's `renderer/activity.js` and the human
`vaultos audit` command use the same paged reader in
[`vaultos-sync/src/activity`](../crates/vaultos-sync/src/activity.rs).
The CLI can use a running owner after password and Secret Key verification.
The agent API and Quick Access have no activity command. Reading does not
write the log, change sync state or contact the network.

[`vaultos-core/src/activity.rs`](../crates/vaultos-core/src/activity.rs)
defines the only event shape used for display and publication. For new actions
use `Store::audit_event(action, actor, &Fields { … })` with a stable action
code and metadata names only. Add a plain-language description there. Existing
v4 readers still see a signed entry with a string detail. Unrecognized legacy
details are omitted. Injection, resolution and run entries keep their original
local evidence after a separator. The projection reads only the typed header.
The local chain stays complete. Publication and receipt
are separate from record delivery and have their own [signed checkpoints and
encrypted archive](audit/CRYPTO.md#owner-activity-receipts).

## Browser extension

`extension/` is a Manifest V3 extension with no build step. `background.js`, the service worker, is the only part that talks to VaultOS: through `chrome.runtime.sendNativeMessage` (or a port while a pairing waits for the human) to `vaultos-browser`, which the browser starts with the extension's origin. It keeps the pairing key in the extension's IndexedDB, takes each page's address from the message sender, and accepts the popup's operations only from the popup and page operations only from content scripts. `content.js` runs in every frame of HTTPS and localhost pages: it shows the fill button and menu in a closed shadow root, types the chosen login with input events, and reports submitted logins for the save offer, which the worker keeps in session storage. `shared.js` holds its DOM-free helpers. The extension's ID is fixed by the public key in `manifest.json`, which the helper's manifest names as its only allowed origin. `safari/` holds the Safari app extension: `SafariWebExtensionHandler.swift` receives the extension's native messages and runs the bundled `vaultos-browser` with Safari's fixed origin, under the sandbox in `extension.entitlements`; `scripts/package-mac.mjs` builds it with `swiftc` into `Contents/PlugIns/VaultOS Safari.appex`, with the extension and a Safari manifest in its resources. In Safari `content.js` shows no in-page controls, since it cannot check they are uncovered. For passkeys, `passkeys.js` runs in the page's own world at document start, in top frames, and replaces `navigator.credentials.create` and `get` with calls that `content.js` relays to the service worker. The worker opens `passkey.html`, the extension's window, and after the human's choice asks the owner, whose `/browser/passkey*` routes ask for Touch ID when the site wants the human verified and call `vaultos-core`'s `webauthn` module (ES256 keys, "none" attestation, client data from the page's origin) and `store/passkeys.rs` (passkeys as fields of login items). `scripts/package-mac.mjs` leaves the passkey files out of Safari's copy.

## Project values and render watches

`vaultos-core/src/store/values.rs` selects a value and its origin from
metadata before opening a secret. `store/links.rs` checks a single hop by
matching the opaque alias with an approval bound to the exact source and
destination. `store/versions.rs` rechecks a value-specific review.
`store/remove_environment.rs` saves removed overrides in local history, retires
identities and cleans up grants. `vaultos-sync/src/project_values.rs` merges
catalogs and per-environment changes against encrypted local fingerprints.
A linked or named selection returns only the value. `agents/environments.rs` binds named grants
to the project's environment IDs. Owner API requests intersect that selection
with existing scopes. The desktop uses `project_values.rs` for privileged
operations and `renderer/environments.js` for controls and review.

`vaultos-daemon/src/server/watch.rs` holds bounded, expiring authorizations in
memory. Polls do not extend idle time. The owner remembers the references and
rechecks their identities under the store lock. The CLI freezes its template,
debounces changes, stages a private file in the original directory and checks
the owner again before rename. Reloads use the existing masked process
supervisor. [The user guide](PROJECT-VALUES.md) covers stopping and recovery.

## Vault format v4

```text
master password ─Argon2id─┐
Secret Key (optional) ────┴─HKDF─▶ Account Unlock Key ─unwraps─▶ Vault Key
                                                                  ├─▶ per-project keys ─▶ item metadata, item secrets
                                                                  ├─▶ vault metadata, history, audit signing seed
                                                                  └─HKDF─▶ file MAC key
```

`format.rs` defines the file and key derivation; every box is XChaCha20-Poly1305 with associated data naming its purpose and the vault, project and item ids, so a box moved elsewhere in the file fails to open. `store.rs` holds projects, items, ownership, delegation, injection approval, history with Undo, tombstones and settings. While unlocked it holds decrypted metadata, and item secrets stay sealed until `reveal`. Each change is applied to a copy of the state and kept only once the file is saved; saving takes `write.lock`, refuses a file that changed since it was read (device, inode, size, modification and change times, or the contents where the file system keeps whole-second times), and replaces the file atomically, flushing the file and its directory. Lock files are pid files that VaultOS 0.2 also understood, and Rust processes also hold a `flock` on a companion file (`.write.lock.flock`, `.owner.lock.flock`), which the kernel releases when a process dies, so two of them can never both take over a stale pid file. A stale pid file is taken over by renaming it aside and deleting it only if it still names the dead process; a lock created in the meantime is put back with a hard link, which never replaces a file (if that fails, it is left beside the lock as `*.stale-*` and the claim fails). Delegating, adopting and approving change item metadata only (history action `update_meta`), without opening the sealed secret. `store/items.rs` adds the Trash, attachments, per-item versions, Watchtower, one-time codes and imports on top of it: items carry a type, tags, a favorite and archived flag, a Trash date and custom fields, all left out of a record when empty so earlier records keep their hashes, and secret custom fields travel inside the sealed secret. Attachments are separate sealed files under `attachments/`, named in the item's metadata. `refs.rs` parses `vault://` references and fills templates, `mask.rs` masks values in a program's output streams, `leak.rs` builds and scans the keyed-hash leak index, and `ssh.rs` reads and writes OpenSSH Ed25519 keys and speaks the agent protocol and SSHSIG; `store/run.rs`, `store/leak.rs` and `store/ssh.rs` give them values from the store. `totp.rs` computes RFC 6238 codes, `generator.rs` makes passwords, passphrases and PINs and estimates strength, and `import.rs` turns 1Password, Bitwarden and CSV exports into items without touching the vault. `audit.rs` writes the signed, hash-chained `audit-v4.log`. `upgrade.rs` is the explicit v3-to-v4 upgrade, and `v3.rs` reads format v3 only for it; `tests/fixtures/v3-vault.json` is a vault written by VaultOS 0.2 with synthetic values, which the upgrade tests read. `canon.rs` keeps 0.2's record hash (`tests/fixtures/record-hash.txt`).

Sync format 4 keeps the device's age and Ed25519 keys, group root and enrollment pin in encrypted `VaultMeta.sync_keys`. The signed device history authorizes owners to change membership, roles and project recipients. Agent servers can write data for their projects. New projects go to all paired devices. Local agent permissions are independent. The authenticated index pins history progress, project policies and counters and holds only keyed record hashes. `Store::apply_sync` applies a pull in one save. The opt-in autosync loop listens on a Tailscale address while unlocked. A UDP hint schedules only the verified pull path. Timer rounds continue to pull and push. See [the sync guide](SYNC.md).

See [SECURITY.md](../SECURITY.md) for trust boundaries and limitations. Tests cover persistence and the upgrade (`vaultos-core`), socket authorization and the agent API (`vaultos-daemon`), the MCP transport (`vaultos-mcp`), the CLIs, encrypted sync, and the desktop flow and service mode (`npm run test:desktop`), rather than trying to establish security through UI tests alone. `fuzz/` holds the fuzz targets (its own workspace, built against the main lockfile by `scripts/fuzz.sh`), and `tests/vectors.rs` in `vaultos-core` the format's known-answer vectors, described in [docs/audit/CRYPTO.md](audit/CRYPTO.md).
