# Backups, recovery, migration, and removal

The preview uses `~/Library/Application Support/VaultOS-Preview` on macOS and `~/.config/VaultOS-Preview` (or `$XDG_CONFIG_HOME/VaultOS-Preview`) on Linux. It never searches or migrates older app data automatically. The directory is private (0700); sensitive files are 0600. Keep backups on encrypted storage with appropriate access controls.

The `vaultos` command below ships inside the app: `VaultOS.app/Contents/Helpers/vaultos` on macOS, `vaultos` in the install folder on Linux.

## Back up

Finish any [interrupted sync or scope rotation](SYNC.md#an-interrupted-push)
before taking a portable backup. The staging directory for a rotation is not
part of the backup. You can back up while the owner serves agents. To pause
writes during backup, quit VaultOS and stop any background service or
headless unit for this vault.

```sh
vaultos backup /absolute/new/dated-backup-directory
```

This copies `vault.enc`, the signed audit log (`audit-v4.log`), the sync index, and any encrypted activity receipts (`activity-state.enc`) and segments (`activity-segments/`). It excludes tokens and machine credentials. Keep the receipts and segments together. The current Git tree alone cannot restore a removed device's history or a range that has expired. Restoring old receipts also rolls back what the owner can detect. Check [Activity](SYNC.md#activity-across-devices) after reconnecting the verified checkout.

A restored or restarted device log can continue sharing. Check the restart
time and earlier receipts on another owner before relying on the new chain.
The warning stays until you acknowledge that signed restart on this owner.
Use **Acknowledge restart** in Activity after checking it. Other issues,
including any later restart, still need review.
Keep the old local log if available. Reference fields, commands, target
paths and diagnostics may be sensitive.

Before a Git pull, VaultOS sets aside local changes to any device’s
`audit/` files under `activity-interrupted-*` and restores the checkout.
A sender can recover a lost window from its pinned local Git commit while
that object remains available. Folder sync sets aside a segment left
without its checkpoint and regenerates it from the local log.
The sync index remembers when a private archive should exist. Restore
missing receipts from a trusted backup. If backup skips an unreadable or
altered encrypted segment, it warns and still saves the other segments.

A new sync identity in the same data directory moves the earlier sealed receipts and encrypted segments
to `activity-before-enrolment-*`. Keep them with the original vault backup.
The replacement identity cannot open that archive.

Choose a new dated directory for each snapshot. Keep the master password and any Secret Key separately from the backup. The Emergency Kit (Settings → Secret Key → Save Emergency Kit, or `vaultos secret-key kit FILE`) is a printable page with the key. Do not send backups in bug reports or commit them to the public source repository.

A pull that changes the vault, and the upgrade from an 0.2 vault, keep their own copies of `vault.enc` in `backups/` inside the data directory. Only the newest 20 pull copies, plus any from the last 30 days, are kept, so they do not replace your own dated backups. Other files you place in `backups/` are never deleted.

A device's sync keys are inside the encrypted vault, so a backup carries them. Avoid restoring the same vault on two simultaneously active devices in one sync group; enrol a new device for a new installation.

## Test recovery without touching a working vault

Create a new private directory outside any existing installation. Copy your backed-up files there, set their mode to 0600, and run `VAULTOS_DATA_DIR=/absolute/new/recovery-directory vaultos projects`. It prompts for the password without echo (add `--secret-key-file PATH` if the vault has a Secret Key). Confirm the expected project names. The CLI does not print values; `vaultos inject PROJECT /absolute/protected/test/.env` can deliberately export to a protected test folder when needed.

For actual replacement, quit all processes owning that **preview** directory, preserve the current files elsewhere, then place the verified backup there. Unlock and review agent access. A restored vault may restore previously revoked agent tokens; reissue or revoke them before restarting integrations. Never replace a file while the vault is open.

## Recovering a sync group

Keep the vault and its matching sync index together. The index remembers
verified project policies, tracked prepared access changes and abandoned history
heads from canceled or dismissed access changes, and the latest counters seen
from peers. A restored vault can still contain records from projects the device
can no longer sync. Check local grants before giving agents access to those
records. Any remaining owner can [remove a lost or compromised device](SYNC.md#remove-a-device)
and change project lists. When removing a compromised server or device, revoke
its Git access at the repository host first so it cannot keep pushing and block
delivery of the signed removal. Canceling or dismissing a prepared access change
requires reaching the Git remote so VaultOS can publish a signed abandonment
(`void` entry), and the entry remains tracked until either that replacement or
the entry itself is verified and pinned. A peer that has not received the `void`
yet can still accept a withheld entry if the host serves it first; when a
withheld change lands on the remote, `vaultos sync pull` pins the history
(preserving peer data) and stops with `CONTROL_DELIVERED` naming the normal undo
command (`vaultos sync untrust`, `vaultos sync role`, `vaultos sync scope set`,
or initializing and pairing a new device identity if a removed device must be
replaced—retired device IDs and keys are refused) until you undo it or
acknowledge it with `vaultos sync cancel` or `vaultos sync dismiss`. Confirming
another owner's removal with `vaultos sync untrust ID` clears the matching
`CONTROL_DELIVERED` notice too; if the remote has since hidden that pinned
entry, `vaultos sync cancel` and `vaultos sync dismiss` publish a signed `void`
rooted at the pre-change remote commit instead of acknowledging it so `push`
never republishes an unwanted access change. VaultOS verifies fetched remote
commits in a temporary detached worktree before moving the local checkout (and
rewinds an interrupted unverified pull), so when a host serves and later
withdraws an unverified commit—or when a device's unpushed data commit races an
honest owner's access change—ordinary VaultOS commands (`pull`, `cancel`,
`dismiss`, `push`) recover back to `IN_SYNC` without manual Git commands. A
project awaiting re-encryption still needs a previous recipient
with a readable copy. Preserve that vault until the rotation completes. If you
lose the last owner, restore a trusted backup or start a fresh group. An agent
server cannot make itself an owner.

### Recovering from a host-manufactured fork or stale sync index

VaultOS refuses to merge cryptographic forks of `devices.json` or rollbacks of
pinned history. That refusal is intentional when:

- A hostile Git host serves a withheld access change to one device and its
  signed `void` replacement to another.
- A host withdraws an already-confirmed `void` or approval and another peer
  pushes on top of the older base.
- An older backup of `sync-index.json` (captured while an access change was
  `CONTROL_PENDING`, without its `sync-control-*` staging folder) is restored
  after that change was already delivered to the remote.

To recover without losing secrets or weakening verification:

1. Stop VaultOS and `vaultosd` on every device in the sync group and take a
   backup on each device (`vaultos backup /absolute/new/backup-directory`).
2. For a **host-manufactured fork**, create a new, empty Git repository on a
   trusted host. On the **authoritative owner** (the owner whose verified
   checkout holds the history you want to keep, such as the `void` or the
   confirmed access state), repoint its sync checkout to the new remote and
   push its verified branch:
   ```sh
   git -C /path/to/data-dir/sync-repo remote set-url origin NEW_REMOTE_URL
   git -C /path/to/data-dir/sync-repo push -u origin main
   ```
   Confirm `vaultos sync status` reports `IN_SYNC` on that owner.
3. On each **forked peer** (still listed as a member in `vaultos sync devices`
   on the authoritative owner), or on a device recovering from a **stale restored
   `sync-index.json`** after verifying the trusted remote on an owner:
   - Keep the backup from step 1.
   - Move aside `<data-dir>/sync-repo`, `<data-dir>/sync-index.json`, and any
     leftover `sync-control-*`, `sync-push.journal`, or `sync-rotation` files.
   - Clone the trusted remote freshly into `<data-dir>/sync-repo`:
     ```sh
     git clone TRUSTED_REMOTE_URL /path/to/data-dir/sync-repo
     ```
   - Run `vaultos sync pull` (if another device was removed earlier in the
     group's history, confirm it first with `vaultos sync untrust ID`, then run
     `vaultos sync pull`; pass `--accept-conflicts` only after reviewing any
     listed record conflicts), followed by `vaultos sync push`.
   - `vault.enc` still pins the group's genesis root and anchor, so `pull`
     cryptographically verifies the full remote history from genesis, rebuilds
     `sync-index.json` cleanly, keeps every local record created while forked,
     and `push` re-encrypts them for the authoritative recipients.
4. If a forked device was **removed** on the authoritative branch, retired IDs
   and keys are refused: export any unique local secrets into a private `0700`
   folder with `vaultos inject PROJECT /absolute/private/PROJECT.env`, create a
   fresh `VAULTOS_DATA_DIR`, import them, and pair it as a new device.

Never delete `sync-index.json` routinely or against an untrusted remote; it is
what enforces rollback, counter monotonicity, and abandoned-head replay
protection. Only reset it after stopping VaultOS, moving to a trusted host,
and auditing `devices.json` on the authoritative owner.

For an existing **sync format 2 or 3** group, [upgrade all clients, migrate
on one trusted computer and confirm the migration code on every peer](SYNC.md#upgrade-from-sync-format-2-or-3).
This preserves vault format v4, explicit lists and the all-devices default.
Restrict private projects before pairing a server.

## Upgrading from 0.2

VaultOS 0.3 stores vaults in format v4. It opens a vault from 0.2 or an earlier preview (format v3) only to upgrade it, and only when you ask: the app shows **Upgrade this vault** on the unlock screen, and `vaultos upgrade` does the same from a terminal. The upgrade checks the new file against the old one before replacing anything and keeps the old file as `backups/vault-v3-<time>-<hash>.enc`. It is one-way: 0.2 cannot open the upgraded vault. Test it on a copy in a new `VAULTOS_DATA_DIR` first.

Projects, agents and their grants, approvals, settings and history carry over; agent tokens keep working. Sync does not: this build uses sync format 4, so set up a new, empty sync repository afterwards ([sync guide](SYNC.md)). A password 0.2 remembered in the Keychain was stored by a different program, so macOS may ask once before 0.3 reads it. An always-on service installed for 0.2 runs the old Node backend: uninstall it and install the 0.3 one ([agent setup](AGENTS.md#background-access)).

After upgrading:

- Point each MCP client at the bridge inside the app and restart agent sessions that were already running. A session started before the upgrade keeps the 0.2 bridge, which can only report that VaultOS is not running.
- If 0.2 ran as a service, finish with `scripts/install-service-macos.sh` or `scripts/install-linux.sh --enable-service`; a `vaultosd` started by hand does not come back after a restart.
- Anything that read `session.json` and a localhost port must change: 0.3 writes `daemon.json` and listens on a Unix socket that accepts only the vault's user. A helper that runs as another account, root included, is refused.
- `/status` reports both `locked` and `unlocked`.

The one-time import from the earlier `vault-os` fork (`import-legacy`) is not part of 0.3. To import such a vault, use the 0.2 release's `cli.cjs import-legacy` into a new data directory, then upgrade that vault with 0.3.

## Password rotation

For the [headless Linux service](LINUX-SERVER.md#lock-rotate-or-remove), stop
the unit first. `vaultos rotate-password` updates the managed startup credential
using the existing method. If interrupted between the two file replacements,
[verify the working password and refresh that credential](LINUX-SERVER.md#lock-rotate-or-remove)
before restarting. Refresh any separately managed credentials yourself.

Settings → Change master password (or `vaultos rotate-password`) verifies the current password and re-encrypts the live vault. It then attempts to update optional Keychain storage and each decryptable file in the local `backups` directory. Review the returned outcomes. Keep both old and new passwords until you have verified every file: failure partway through can leave files using different passwords. External backups and sync history do not change. Rotate leaked credentials at their issuing services as well.

There is no password reset, escrow key, or server recovery. Losing your password (or the Secret Key of a vault that has one) and any accessible remembered Keychain item means losing access to that encrypted vault.

## Concurrent process or disk errors

Only one process can own the vault at a time. [Project, key, agent and pending approval commands](AGENTS.md#human-cli-vaultos) can run through an unlocked owner. For exclusive commands such as `rotate-password` or `sync scope set`, stop the owner first. A check of the file before each save prevents stale writers from overwriting a changed vault. If a writer reports a stale vault, reopen the correct **preview** vault before retrying. Dead-process locks recover automatically; an invalid or empty lock may require inspection and manual removal after confirming no preview process is running. Do not remove locks just to force a concurrent write. On I/O failure, preserve the directory and check disk space and permissions before retrying.

## Uninstall

For a headless Linux installation, run the package's `./install.sh --uninstall`
with the same prefix. See [what is preserved](LINUX-SERVER.md#lock-rotate-or-remove).

Quit **VaultOS** (menu bar → **Quit VaultOS**; closing the window leaves it in the menu bar), remove its MCP client entry, and delete the app. Preserve an encrypted backup if needed. To forget background access, turn it off in Settings or click Lock before quitting. Its Keychain service begins with `org.vaultos.preview.`; delete only the matching preview entry if manual cleanup is necessary. If you installed the background service, run `scripts/install-service-macos.sh --uninstall` from a source checkout (or `launchctl bootout gui/$(id -u)/org.vaultos.preview.backend` and remove `~/Library/LaunchAgents/org.vaultos.preview.backend.plist`). Then remove only the preview data directory and your preview agent token file. The app creates a login item only if you turned on **Open at login**: turn it off in Settings first, or remove `~/Library/LaunchAgents/org.vaultos.preview.desktop.plist` (Linux: `~/.config/autostart/org.vaultos.preview.desktop.desktop`). It creates no automatic updater.

On Linux, the remembered password is a Secret Service item whose `service` attribute begins with `org.vaultos.preview.`; turning off background access removes it, or delete only that item in a keyring manager such as Seahorse. If you installed the background unit, run `systemctl --user disable --now vaultos-preview-backend.service` and remove `~/.config/systemd/user/vaultos-preview-backend.service`. Then remove the install folder (default `~/.local/opt/vaultos-preview`) and `~/.local/share/applications/org.vaultos.preview.desktop`.
