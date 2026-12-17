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

For a new vault, run `vaultos init` before starting the service.

## Choose how to unlock

For a manual unlock on each boot, run `./install.sh --enable-service`, then
`vaultos unlock` once the owner has started. To use the second factor of a vault
that requires a Secret Key, supply `--secret-key-file` as in [CLI setup](AGENTS.md#without-the-desktop).

For an unattended **password-only** vault, opt in while the owner is stopped.
Use `systemctl --user stop vaultosd.service` first if already installed and running.

```sh
vaultos server auto-unlock enable
vaultos server auto-unlock status
./install.sh --enable-service --enable-linger
```

The helper verifies the password at a hidden prompt (or takes one line on piped
stdin) and pipes it to `systemd-creds encrypt --user`. The user-scoped option
requires [systemd 256 or later](https://www.freedesktop.org/software/systemd/man/latest/systemd-creds.html#--user)
and working credential encryption on the host. The encrypted file is
`$XDG_CONFIG_HOME/vaultos-headless/vaultos-password.cred`. The managed
`vaultosd.service.d/50-vaultos-auto-unlock.conf` drop-in uses
`LoadCredentialEncrypted=` and runs `vaultosd --unlock-credential vaultos-password`.
The daemon reads that name from `$CREDENTIALS_DIRECTORY` once at startup. It
performs the normal authenticated unlock before advertising the session. A bad
source or password fails startup. Check `journalctl --user -u vaultosd.service`
locally, fix the configuration and use `systemctl --user reset-failed vaultosd.service`
if the start limit was reached.

`--enable-service` enables and starts the unit. `--enable-linger` separately calls
`loginctl enable-linger` for your account so the manager starts at boot and stays
up after logout. Host policy may require administrator approval. Neither option
remembers a password.

Once the service is unlocked, the human can add a test key and connect Codex
or Claude Code. Before pairing, supply the master password and any required
Secret Key. The prompts hide the password and test value. Run `connect`
under the account that runs the coding tool.

```sh
vaultos add "Example App" EXAMPLE_API_KEY
vaultos connect codex --project "Example App"   # or connect claude
vaultos requests
vaultos approve --all                           # review the agents and projects
```

`connect` configures MCP and the shell client with a private token file. Use
`--dry-run` to preview the edits. For a subset of agents, use `vaultos approve ID1 ID2`.
`approve --all` needs a terminal. With `--password-stdin`, give explicit IDs.

Use explicit project grants. Add a separate folder grant for project files
or for commands the owner will run in that folder. You can change these grants
while the service runs.

To grant another existing project, run
`vaultos agents grant codex --add-project "Another App"`.
Repeat `--add-project` or `--remove-project` for more changes.
`--projects` replaces the whole list. Each change prints the resulting projects
and takes effect on the agent's next request. Verify the owner and agent without
printing a value. This example accepts sync being off on a new server.

```sh
vaultos status --json
vaultos status --check || test "$?" -eq 5
export VAULTOS_AGENT=codex
vaultos-agent whoami
vaultos-agent exec "Example App" --keys EXAMPLE_API_KEY -- sh -c 'test -n "$EXAMPLE_API_KEY"'
```

Restart the coding tool after connection. For a client you configure manually,
run `vaultos agents enroll worker --projects "Example App" --scopes read,inject`.
Use the absolute path to `~/.local/bin/vaultos-mcp` and set
`VAULTOS_AGENT=worker` in that client's environment.

To import an existing env file while the owner runs,
use `vaultos import "Example App" /absolute/project/.env`
and confirm the displayed key names on the terminal. For
[noninteractive imports](AGENTS.md#import-a-env-file), pass the digest from
a reviewed dry run or list the exact replacements. Follow
[agent setup](AGENTS.md) for other clients, grants and `exec --file`.

For [supervised builds and deploys](AGENTS.md#supervised-jobs), the human
must also grant `run`, approve a folder and allow the command. Jobs survive the
client logging out while the owner stays unlocked. The human can check
`vaultos job list` before restarting the service. Locking, stopping or
restarting the service ends all jobs and clears their logs.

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

For `CONFLICTS_PENDING`, stop the service as shown below and have the
human [review both versions](SYNC.md#review-conflicts) with `vaultos sync
conflicts` and `vaultos sync resolve`. Check delivery and restart the
service. A server can only settle items it can verify and write.

Start the group on a trusted owner computer. Give the server its own new
vault and Git access to the same private repository. On the server run

```sh
systemctl --user stop vaultosd.service
vaultos sync pair --repo "$REPO" --label VPS
```

Enter the code displayed by `vaultos sync identity` on the owner. On the
owner, run `vaultos sync pair`, choose **agent server**, compare the server's
code and select private projects to restrict before admission. Pressing Enter
skips the optional restrictions. Check for `delivered: true`. Then on the
server run

```sh
vaultos sync pull
vaultos sync devices
vaultos sync scope list
vaultos sync auto on
systemctl --user start vaultosd.service
vaultos unlock
```

Omit `sync auto on` to keep manual sync, or `vaultos unlock` when you have
already configured unattended unlock. If a custom checkout is needed, set
`VAULTOS_SYNC_REPO` to the same absolute path in the CLI and service. The
[guided pairing instructions](SYNC.md#non-interactive-pairing) cover flags
for scripts.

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
