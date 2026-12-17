# Run VaultOS on a Linux server

Use a dedicated, unprivileged account with a systemd user manager. The owner and its
agents run as that same user and communicate over a private Unix socket. No desktop,
Secret Service, TPM or listening network port is required. Only the build needs Rust
and Node.js. Git is optional for [sync](SYNC.md), and alerts use curl.

**Keep only agent-project secrets here.** With unattended unlock and no TPM,
anyone with root access, including the hosting provider, can unlock this vault.
Software running as the service user can also use the credential. Read the
[security model](../SECURITY.md#linux-server-unlock) before opting in.

**Pair this machine as an agent server.** The owner device can
[restrict private projects](SYNC.md#limit-a-server-to-one-project) such as
Logins during pairing. All new projects go to all devices by default. Set a
private project's list before its first push. Local agent grants are separate.
Narrowing a list later cannot erase copies or Git history.

## Install and enroll

Build on the target architecture (x64 or arm64) using the pinned Rust toolchain
and Node.js 22+. In a checkout, run the following commands.

```sh
npm run dist:linux-headless
cd dist
pkg="vaultos-headless-$(node -p "require('../package.json').version")-linux-$(node -p process.arch)"
sha256sum -c "$pkg.tar.gz.sha256"
tar -xzf "$pkg.tar.gz"
cd "$pkg"
./install.sh
export PATH="$HOME/.local/bin:$PATH"
vaultos server setup
```

The unsigned archive contains six tools, the installer and license notices.
The checksum detects corruption. Install from a trusted build. The installer
puts the tools in `~/.local/bin` (or the absolute binary directory given to
`--prefix`) and writes units to `$XDG_CONFIG_HOME/systemd/user` (normally
`~/.config/systemd/user`). No service, timer or lingering starts by default.
If using a new absolute `VAULTOS_DATA_DIR`, export it **before** installing and
keep it set for all clients. The installer records that path in both services.
Use the same config home as the user manager. Avoid running the desktop service
and this unit against the same vault.

Run `vaultos server setup` as that account. Use `vaultos server setup --dry-run`
first to check the prerequisites and choices without a password, file changes
or Git network access. Setup checks the user manager, credential encryption,
linger, Git and the local Tailscale address. Run it again after an interruption.
It uses the vault, service state, signed sync history and tool configs to
recognize finished steps.

1. Choose whether to enable unattended unlock and linger. Both are optional.
   Enter the master password at the hidden prompt. Creating a new password-only
   vault also asks for confirmation. An existing vault keeps its password and
   any Secret Key. To create a new vault with a Secret Key, use
   `vaultos init --new-secret-key-file PATH` first.
2. To pair, start the group on a trusted owner computer first. Give the server
   Git access to that private repo. Enter the repo address, a public label and
   the code from `vaultos sync identity` on the owner. Keep credentials out of
   the address. Use an SSH key or Git credential helper. An empty remote is
   refused. Choose `--no-sync` for a local vault or to leave sync unchanged.
   Review the proposed access changes and type the new confirmation code
   shown locally. In tmux, screen or Zellij, enter the master password again. The
   local confirmation is separate from comparing device codes.
3. On the owner run `vaultos sync pair`. Compare the displayed server code
   directly with this terminal, choose **agent server**, and restrict private
   projects before approving. Check for `delivered: true` before continuing.
   Setup verifies the role before pulling and offers automatic sync. If you
   finish later, the service is usable locally. Rerun setup to finish pairing.
4. Review any proposed Codex or Claude Code edits. Setup uses
   [the normal connector](AGENTS.md#connect-claude-code-or-codex) and grants
   no projects. It enables, starts and unlocks the user service and checks its
   health. Restart connected tools and verify with `whoami`. Open
   [`vaultos admin`](AGENTS.md#one-password-for-an-admin-session) to add keys,
   review requests and grant only the projects and folders each agent needs.

If setup needs exclusive access, check `vaultos job list` first. Stopping
the owner ends supervised jobs and clears their logs. Setup collects the
owner's code before stopping a running service and verifies it before
installing a new credential. It starts and unlocks the service before
waiting for owner approval. Finishing pairing can require a second restart.
Setup asks before each interruption unless you passed `--stop-backend`.
It defers Ctrl-C, hangup and termination during the restart. On a failure
it tries to reload, start and unlock the original service and reports the
result. Check `vaultos status --json` if the terminal disconnected.

### Noninteractive setup

Have a trusted password prompt pass one password line directly into stdin.
Keep it out of chat, arguments, shell history and environment variables.
For example, on a host with `systemd-ask-password`, set `REPO` and `OWNER_CODE`
to the private Git address and the pairing code read on the owner's device.

```sh
systemd-ask-password "Server vault password" |
  vaultos server setup --non-interactive --password-stdin \
    --repo "$REPO" --label VPS --code "$OWNER_CODE" --connect codex
```

Supply `--owner-id ID` when several owners can sponsor the server and
`--secret-key-file PATH` for a vault that needs it. A published request awaiting
approval prints the comparison code and exits 2. After approval rerun the same
command, adding `--stop-backend` if you consent to a service interruption.
Use `--no-sync` instead of the pairing flags for local setup. Optional flags
are `--auto-sync`, `--auto-unlock`, `--enable-linger` and repeatable
`--connect codex` or `--connect claude`. Review `--dry-run` before adding
`--update-config` for changes to existing tool settings. An encrypted
credential left without its drop-in requires an explicit
`--auto-unlock --replace-credential`. Setup never replaces a configured
credential or repoints a checkout.

## Choose how to unlock

By default use `vaultos unlock` after each service start. Unattended unlock
requires a password-only vault and [systemd 256 or later](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html#--user)
with working user credential encryption. The helper passes the verified
password through stdin to `systemd-creds encrypt --user`. The managed
`vaultosd.service.d/50-vaultos-auto-unlock.conf` uses
`LoadCredentialEncrypted=` with
`$XDG_CONFIG_HOME/vaultos-headless/vaultos-password.cred`. Linger keeps
**all** enabled user services running after logout and starts them at boot.
Host policy may require administrator approval.

To inspect the configured method, run `vaultos server auto-unlock status`.
If startup fails, check `journalctl --user -u vaultosd.service` locally,
correct the configuration and use `systemctl --user reset-failed vaultosd.service`
if the start limit was reached. See [rotation and recovery](#lock-rotate-or-remove).

### Alternatives when user credentials are unavailable

- Keep manual unlock, or ask an administrator to provision a **system** service
  under the vault account with `User=`, explicit home and data paths, and a
  root-managed unit and executable. The administrator can pipe
  `systemd-ask-password -n` into `systemd-creds encrypt --name=vaultos-password - /etc/credstore.encrypted/vaultos-password`
  and set `LoadCredentialEncrypted=vaultos-password:/etc/credstore.encrypted/vaultos-password`
  and `ExecStart=/usr/local/bin/vaultosd --unlock-credential vaultos-password`.
  Use the system manager for that credential and leave the user unit disabled.
  The installer only manages user services.
- If you explicitly accept a plaintext master password on disk, run
  `vaultos server auto-unlock enable --plaintext-file` while stopped. It writes
  `$XDG_CONFIG_HOME/vaultos-headless/vaultos-password` in a private folder.
  The daemon's `--unlock-password-file /absolute/path` requires a regular file
  owned by the service user with exactly mode 0600 and refuses symbolic and hard
  links. Both sources take a single UTF-8 line, at most 8192 bytes including
  any newline. There is no automatic fallback.

## Sync with a running service

`vaultos sync now` asks the unlocked service for a full round. All other
CLI sync commands need the vault to themselves. For an existing format 2
or 3 group, [migrate and confirm the code](SYNC.md#upgrade-from-sync-format-2-or-3)
before resuming sync.

For `CONFLICTS_PENDING`, stop the service with `systemctl --user stop vaultosd.service` and have the
human [review both versions](SYNC.md#review-conflicts) with `vaultos sync
conflicts` and `vaultos sync resolve`. Check delivery and restart the
service. A server can only settle items it can verify and write.

Use [server setup](#install-and-enroll) to join a group. For a custom checkout,
set `VAULTOS_SYNC_REPO` to the same absolute path in the CLI and the service.
See [guided pairing](SYNC.md#non-interactive-pairing) for the individual sync
commands and project review options.

While unlocked with autosync enabled, the service polls every **30 seconds**
by default. A verified push also sends a one-byte hint to peers discovered
through their signed heartbeats. The listener uses **UDP 41739** on the
Tailscale IPv4 address only. There is no need to expose a public port or
configure a peer list. Missing Tailscale, a busy port or dropped packets
leave polling in place. An unauthenticated hint only prompts a rate-limited
fetch and verified pull. See [automatic sync](SYNC.md#automatic-sync) for
the timing, metadata and opt-out. Agent servers cannot approve peers, change
roles or alter any project list. Grant local agents access separately.

## Review server changes on a Mac

With automatic sync running on both sides, use `vaultos add PROJECT KEY` or
another supported change in a server terminal. Review the request on the
owner desktop with Touch ID or the master password. Press Enter on the
server to cancel the wait and use local password authorization instead.
`vaultos approvals list` shows waiting requests on an unlocked owner device.

For unattended calls, use `--remote` and a bounded `--wait SECONDS`.
[Remote approvals](REMOTE-APPROVALS.md) covers eligible commands, agent
access choices, exit codes and recovery after sleep or a missed decision.

## Lock, rotate or remove

With unattended unlock configured, `vaultos lock` blocks future startup unlocks
until the human runs `vaultos unlock` against the running service. A desktop
lock marker is also respected and only the desktop clears it. The headless
owner has no screen lock or default idle timeout.

For password rotation use the same account, config home and vault directory
as the installed user service. Stop the service and run the following commands
one at a time, checking the result before continuing.

```sh
systemctl --user stop vaultosd.service
vaultos rotate-password
systemctl --user start vaultosd.service
vaultos status --json
```

With managed auto-unlock enabled, `rotate-password` finishes deriving the new
keys in memory before staging a systemd credential or the explicitly chosen
0600 password file. It checks ownership, permissions and links, flushes the
replacement, saves the vault and atomically replaces the credential. The
drop-in stays the same. A failed preparation leaves the old password in use.
Credentials for a different vault and administrator-managed units are untouched.

The CLI defers Ctrl-C, SIGTERM and SIGHUP from staging through replacement.
A queued signal can end the command after the new password takes effect.
A crash, power loss or SIGKILL can still leave a temporary credential, which
contains the password in plaintext when using `--plaintext-file`. The next
`auto-unlock enable`, `auto-unlock disable` or rotation for this vault removes
abandoned credential files under the configuration lock.

The vault and credential are separate files. If the command is interrupted
between replacements or reports that it could not confirm the credential,
keep the unit stopped and verify which password opens the vault with
`vaultos projects`. Run `vaultos server auto-unlock status` to check the
configured method. Use the working password with
`vaultos server auto-unlock enable` for a systemd credential or
`vaultos server auto-unlock enable --plaintext-file` for an existing plaintext
setup. Then run `systemctl --user daemon-reload` and
`systemctl --user restart vaultosd.service`.

`auto-unlock status` describes the files on disk. Apply changes with
`systemctl --user daemon-reload` and a service restart. To remove the saved
credential and return to a locked service, run all three commands.

```sh
vaultos server auto-unlock disable
systemctl --user daemon-reload
systemctl --user restart vaultosd.service
```

For updates rerun the new installer with the same prefix and data directory,
reload the manager and restart the service. To uninstall, run
`./install.sh --uninstall` with the original `--prefix` if customized. This
stops and disables the units and removes the tools and managed credentials.
It leaves vault data, agent tokens, your alert configuration, custom drop-ins
and account-wide lingering intact. Disable lingering separately only if no
other service needs it.

## Health and alerts

Plain `vaultos status` retains the detailed local report. `vaultos status --json`
always emits the following fields. The version is the owner's, or the CLI's
when unreachable. Sync times and errors come from the current owner session.
`autoSyncEnabled` is false when the setting is unavailable. Treat error text
as private diagnostic information.

```json
{
  "running": true,
  "unlocked": true,
  "autoSyncEnabled": false,
  "lastSyncAt": null,
  "lastSyncError": null,
  "version": "0.3.0-preview.5"
}
```

`vaultos status --check` uses the first matching condition below. On exit 5
it prints `VaultOS sync is off` on stderr. Add `--json` for the summary
above and the same exit status. The timer uses `--alert` for quiet checks.

| Exit | Condition |
| --- | --- |
| 3 | Owner stopped or unreachable |
| 4 | Owner running but locked |
| 6 | Sync halted or the last sync reported an error, even with automatic sync off |
| 5 | Unlocked with automatic sync off and no reported failure |
| 0 | Unlocked with automatic sync enabled and no reported failure |

Turning off automatic sync clears a previous retryable error. A halt still
requires attention. If `vaultos sync now` fails while automatic sync is off,
the check changes from 5 to 6 and the timer can send a new alert.

The optional timer runs `vaultos status --check --alert` every five minutes.
The health service accepts codes 3 through 6 as reported states. Rerun the
installer and reload the user manager to update an older unit for exit 5.
For notifications, set `VAULTOS_ALERT_URL` in the health service's environment
or add a single `VAULTOS_ALERT_URL=https://notify.example.org/private-topic`
line to `~/.config/vaultos-headless/health.env` (use your XDG config home).
Use a private directory and a mode-0600 file. Avoid entering sensitive URLs
in shell history. Configure a trusted HTTPS endpoint that accepts plain-text
POSTs. Shell exports alone do not configure systemd.

```sh
systemctl --user daemon-reload
systemctl --user enable --now vaultos-health.timer
systemctl --user list-timers vaultos-health.timer
```

The installer also accepts `--enable-health`. Without a URL no request is made.
The first observation with a URL establishes a silent baseline in
`health-state` in the data directory. Only changes, including turning
sync off or recovering, send a fixed message. A failed delivery exits 1 and retries next check if the
change still applies. The endpoint receives no item names, error details,
hostnames or credentials in the body. Disable checks with
`systemctl --user disable --now vaultos-health.timer`.
