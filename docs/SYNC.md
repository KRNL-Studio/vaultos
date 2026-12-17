# Optional encrypted Git sync

VaultOS syncs your devices through a dedicated **private Git repository**. Use
a new, empty repository for a new group. Each device needs its own vault, its
own keys and normal Git access. Keep passwords and tokens out of the address.
VaultOS uses the age library directly and needs no separate age executable.

**Every new project goes to every paired device by default.** An agent server
can read and change all data sent to it, including logins, passkeys, SSH keys,
archived items and Trash. Review the projects before approving a server.
[Limit a server to one project](#limit-a-server-to-one-project) explains what
to do when you create another private project later.

This build uses **sync format 4** with vault format v4. For an existing group,
[upgrade from sync format 2 or 3](#upgrade-from-sync-format-2-or-3) before pairing
or resuming sync. There is no automatic upgrade.

## Device roles

| Role | What the device can do |
| --- | --- |
| **Owner device** (`owner`) | Approve requests, remove devices, change roles, and set the device list for any project, including a project restricted by another owner |
| **Agent server** (`agent-server`) | Sync records and deletion markers for projects that include it. It cannot administer devices, roles or project lists |

Both roles use the same encryption rules. An owner outside a project's list
can change that list without receiving the contents in the process. An owner
can also grant itself future access, so reserve this role for computers you
trust to administer the whole group. Device roles are independent of a
[local agent's grants](AGENTS.md#human-cli-vaultos). The process that owns
an unlocked vault, such as `vaultosd`, can run on either kind of device.

Use `vaultos sync devices` to see ids, roles and which device you are using.
On an owner, `vaultos sync role DEVICE_ID owner` promotes a trusted computer
and `vaultos sync role DEVICE_ID agent-server` demotes one. Keep at least
one owner. Check for `delivered: true` and have peers pull. Changing a
role leaves all existing project lists intact. Review them separately.

## Before you start

The checkout is `sync-repository` in the data directory unless you set
`VAULTOS_SYNC_REPO` to an absolute path. Use the same setting for the app,
CLI and daemon. `vaultos start` inherits the shell environment. A systemd
service needs its own setting.

Only `vaultos sync now` uses a running vault process. For other CLI sync
commands, quit the app, stop a manual daemon or pass `--stop-backend`.
On a [Linux server](LINUX-SERVER.md#sync-with-a-running-service), stop the
user unit and restart it afterwards. The CLI asks for the master password and
any Secret Key. Start with disposable vaults and back up before changing an
existing group.

## Pair devices

1. **First owner.** On your trusted computer, run
   `vaultos sync pair --repo git@example.com:you/private-vault.git --label Mac`.
   An empty repository makes this the first owner and publishes its initial
   snapshot. Check `delivered`. Use `vaultos sync identity` to see its code again.
2. **Joining device.** Create a separate vault with `vaultos init` if needed.
   Run `vaultos sync pair`, enter the same repository address and a public label,
   then select an existing owner. Enter the code displayed **on that owner**.
   The new device publishes a signed public request and shows its own code.
   A pending request grants no access and uploads no records.
3. **Approving owner.** Run `vaultos sync pair`. Select the request, choose
   `a` for agent server (the default) or `o` for owner, then enter the code
   displayed **on the joining device**. Compare codes directly or through
   an independent trusted channel. A code copied from Git or `sync pending`
   alone cannot authenticate a device.
4. **Review a new server.** The owner shows all currently open projects,
   including local ones waiting for a push. A project with only deletion
   markers may appear as an opaque tag. Enter comma-separated numbers
   to limit selected projects to the **current owners**, or press **Enter**
   once to skip. This is a fixed list, so it can also exclude already paired
   servers. Use explicit scopes first if you need a different list.
   VaultOS delivers each chosen restriction before admitting the server.
   A failed step stops pairing. Restrictions already delivered stay in effect.
   If the list changes, review it again. When the CLI asks you to confirm
   adding a device, promoting it to owner or changing project sharing,
   check the target and type the fresh local code. In tmux, screen or Zellij it asks for your master
   password again. Always compare the two devices' pairing codes separately.
5. **Finish.** Check the owner's result for `delivered: true`, then run
   `vaultos sync pull` on the new device. Use `vaultos sync devices` and
   `vaultos sync scope list` to check its role and projects. A successful
   delivery confirms the remote commit. It cannot confirm a peer applied it.

In **Settings → Sync**, use **Set up sync** on each device. On the joining
one, verify the owner and request pairing. On an owner, choose **Look for new
devices**, pick the role and check any projects to keep private before
verifying the code. Use **Sync now** on the new device. Owners can also
change a peer's role here. Use the CLI for migration and general scope changes.

### Non-interactive pairing

`--non-interactive` suppresses pairing questions. Password entry remains
separate. For unattended invocation use `--password-stdin` with a protected
input stream, never a password argument. The examples use variables for the
public ids and codes obtained from the two displays.

```sh
# On the new server, verify an existing owner and submit a request.
vaultos sync pair "$OWNER_ID" --repo "$REPO" --label VPS --code "$OWNER_CODE" --non-interactive

# On an owner, review and approve the request.
vaultos sync pending
vaultos sync scope list
vaultos sync pair "$SERVER_ID" --role agent-server --code "$SERVER_CODE" --restrict Logins --restrict Personal --non-interactive

# On the server, after approval has been delivered.
vaultos sync pull
```

Specify the id when several devices are waiting. Omit `--repo` and `--label`
on an already configured device. Use `--skip-restrictions` to keep the
current lists or omit `--restrict` in non-interactive mode. For another
trusted computer use `--role owner` without restriction flags. The owner
must explicitly choose a role in non-interactive mode.

### Manual setup

For a managed checkout, use `vaultos sync setup URL LABEL`. For a checkout
you prepared yourself, set `VAULTOS_SYNC_REPO` and run `vaultos sync init LABEL`.
Use a clone for an existing group, or an empty Git checkout with a branch,
author and private remote for the first owner. Publish the first owner with
`vaultos sync push`. Use `sync pair` on the other devices as above.

The lower-level `vaultos sync approve DEVICE_ID CODE [--role ROLE]` and
`vaultos sync trust FILE --code CODE [--role ROLE]` verify a pending request
or an existing sponsor. The file can contain `sync identity` output or the
corresponding `machines/<id>.json`. On the joining device this pins an
existing owner. On an owner these commands default to agent server and
**skip the project review**. Restrict private projects first. Run
`vaultos sync push` after each step to submit the request or deliver the
approval. Only an owner can admit someone.

The owner fetches and checks the signed request again immediately before
approval. If a project newly opens to all devices while you are deciding,
review the projects again. The manual commands and **Trust** leave a signed
change pending until the next push. Check for `delivered: true` before
relying on it.

## Limit a server to one project

For a server that should receive only `Work`, restrict every other project
before admission. The browser stores new logins in `Logins` by default.
Project names such as `Personal` have no special protection. Pause automatic
sync and finish pending pulls before changing lists.

```sh
vaultos sync devices
vaultos sync scope list
vaultos sync scope set Logins --devices Mac
vaultos sync scope set Personal --devices Mac,PC
vaultos sync scope show Logins
```

Once the server is paired, you can fix the membership of `Work` too.
`vaultos sync scope set Work --devices Mac,PC,VPS` excludes future devices.
`vaultos sync scope set Work --devices all` deliberately includes all current
and future devices. Use exact labels or ids, quote lists containing spaces
and use ids for ambiguous labels. Identify a project by local name, id or
`tag:TAG` from `scope list`. The tag also works for a project the owner
cannot decrypt or one with only deletion markers left.

`scope show` and `scope list` verify the local checkout. `scope set` fetches,
signs the new policy, rotates readable synced records and deletion markers
with fresh age file keys, and pushes without publishing unrelated local edits.
Check **both** `delivered: true` and `pendingRotation: 0`.

If the author cannot open an old file, the new policy takes effect while the
exact old ciphertext waits for a previous recipient. When the old and new
lists overlap, have a device in both pull and push. With disjoint lists, have
a previous recipient pull and push. It may re-encrypt the specified files
once at its next counter. It cannot publish local edits to that project.
Until this finishes, previous recipients can still open those old bytes
and new recipients may have to wait. `sync status` reports `ROTATION_PENDING`.
Check `scope show` again after pulling. Keep an old recipient available until
the transfer is done.

**New projects still default to all.** Pause autosync and set a private
project's list before its first push, even if it reuses a deleted project's
name. Moving an item into a broader project shares it with that project's
members. Excluded devices carry opaque files and can keep earlier local
copies. Changing a list cannot recall prior plaintext, backups or Git history.
Rotate the actual credentials after narrowing access.

## Upgrade from sync format 2 or 3

1. With the old clients, finish pushes and pulls, resolve conflicts and
   removals, and verify the same trusted device set everywhere. Pause autosync,
   back up each vault and its matching index, and update **all** apps, CLIs
   and services. Keep old executables and restored stale checkouts offline.
2. On one fully synced trusted computer run `vaultos sync migrate`. For
   format 3 with project controllers, choose one of those controllers.
   **Every existing controller becomes an owner.** If there were no controllers
   (including format 2), the computer you choose becomes the only owner.
   **All other role-less devices become agent servers.** A format 2 migrator
   must open every file to establish its project tag. Format 3 already has
   signed tags, so restricted projects can stay opaque.
3. Verify `delivered: true` and note `migrationCode`. The initiating device
   can show it again with `vaultos sync identity`. On each other updated
   device run `vaultos sync migrate --code "$MIGRATION_CODE"` with the code
   from that trusted computer, then `vaultos sync pull` and `vaultos sync push`.
   A code from the remote alone is insufficient. Each peer checks the legacy
   device identities and the original controller of every pinned project,
   even when a project has a newer epoch. After verifying the code it shows
   the proposed owners, agent servers and counts of open and restricted
   projects and requires an explicit terminal confirmation (`y`) before
   pinning the group. In non-interactive use (`--non-interactive` or
   `--password-stdin`), supply `--owners ID,...` naming the exact reviewed
   owners. Investigate any unexpected roles before confirming or resuming sync.
4. Check `vaultos sync devices`, `vaultos sync scope list` and
   `vaultos sync status`. An owner can promote another trusted computer with
   `vaultos sync role DEVICE_ID owner`. Resume autosync when ready.

Migration verifies the old signatures, counters, scopes and ciphertext digests.
It preserves the vault format, file contents, explicit lists, push history
and the all-devices default. The initial signed record freezes the exact
legacy manifests until each device replaces its own on a verified push.
New or modified legacy manifests are refused. Never edit the marker to force
compatibility. Sync format 1 from VaultOS 0.2 is retired. [Upgrade the vault](RECOVERY.md#upgrading-from-02)
on each device and use a new, empty private repository.

## Automatic sync

Autosync is **off by default**. Enable **Sync automatically** in Settings or
run `vaultos sync auto on` and restart and unlock the vault process.
`vaultos sync auto on --interval 60` selects a custom interval between 30 and
86400 seconds. Existing explicit intervals are preserved. The default is
**30 seconds**, including on servers. An unlocked device also syncs about
1.5 seconds after unlocking and 5 seconds after local changes.

An idle poll creates no data commit. VaultOS refreshes the signed heartbeat
on the next push after its contents change, including a new or lost Tailscale
address, or on the first round after **15 minutes**. A peer's last report
can therefore be older than its most recent poll. Reports older than 48 hours
still flag a stalled peer.

After Git confirms delivery, VaultOS sends a **one-byte UDP nudge on port
41739** to addresses learned from verified, paired devices' signed heartbeats.
An unlocked device with autosync enabled listens only on its local Tailscale
IPv4 address. Peers learn the address on its next push. No peer list, public
port, DNS lookup or port forwarding is required. The optional loopback test
override accepts only `127.0.0.1` on a non-privileged port. With no recognized
interface, a busy port, a blocked or lost packet, or no advertised address,
the timer still runs. To use only polling, set `VAULTOS_SYNC_NUDGE=off` in
the vault process's environment.

A nudge contains no names, values, identities, repository address or commit.
It carries no authority. Anyone able to reach that tailnet socket can request
a check and observe timing. The receiver coalesces requests, allows at most one
nudge-triggered pull per five seconds and never replies. It fetches from the
configured remote and verifies normally. It cannot unlock the vault, approve
a device, accept conflicts, or trigger a reply push. The next scheduled round
still runs. A successful nudge pull updates received counts while preserving
the last full sync time and any undelivered push warning.
See the [threat model](../SECURITY.md#sync-format-4).

## Server approval delivery

A paired **agent server** can request [remote approval](REMOTE-APPROVALS.md)
from an **owner**. Enable automatic sync on both devices. Each sender batches
age-encrypted messages in an optional `approvals` array in its signed manifest.
Only current owners eligible for every affected project can open the
request. The signed decision goes to those owners and the requesting
server. If the eligible set is empty, use the server password. Peers drop completed messages
from the current tree in their next full rounds. Unchanged batches reuse their
ciphertext. The one-byte Tailscale signal carries no approval data.

A locked vault, halted sync, missing verified history or pending history
transition cannot authorize an operation. Local password authorization remains
available for eligible commands. For the limits of Git delivery, see
[remote approval security](../SECURITY.md#remote-approvals).

## Activity across devices

Open **Projects → Activity** on an owner device, or run
[`vaultos audit`](AGENTS.md#read-activity). Each device keeps its full
signed log locally. It shares new entries by default when paired. Existing
installations start at their first push with this version. There is no upload
of the earlier log. Each encrypted segment goes only to the owners in the
verified device list, independently of project access. An agent server can
read its own local activity. It cannot open another device's activity.

To pause, turn off **Share this device’s activity** on the sending device or
run `vaultos audit --sharing off` there. Resume with `--sharing on`.
The next push sends entries that were queued before the pause. Entries
recorded during the pause stay local. Owners see the pause and any
resulting gap. Both count as incomplete coverage for `--verify`. This setting
does not turn on automatic sync or background access. Ranges recorded
before this device became an owner count as excluded. Removing or demoting a device cannot revoke earlier copies.
Owners keep already received history with removed devices marked **removed**.

Automatic rounds attach new activity to signed heartbeat commits, usually
on a 15-minute schedule while devices are online and polling. Frequent
secret pushes report the latest local sequence without cutting a small
segment on each push. Idle activity adds no commits. A manual push or
`sync now` can send waiting entries sooner.
The Git tree keeps up to 384 segments per sender. That covers four days
at one segment per 15 minutes. Frequent manual pushes or enough events to
fill multiple segments per round can shorten that period. Each segment holds
at most 256 entries and at most 128 KiB before encryption. One round sends at most eight segments.
Git history can retain old ciphertext indefinitely. The repository
reveals device ids, sequence ranges, sharing status, upload times and
approximate sizes. The heartbeat includes the latest local sequence even
during a pause. Project names, key names and actions are encrypted.

Order follows each device's sequence even if its clock runs backwards. The
display uses recorded times to merge devices. It flags times more than
15 minutes in the future and backwards jumps over 15 minutes. A delayed
delivery alone says little about the clock. Times on different machines
cannot prove the order of simultaneous events.

If verification fails, expand the status or run `vaultos audit --verify`.
Compare each affected device, sequence and trusted time with the sending
device’s local log. Preserve a [backup](RECOVERY.md) before making changes.
Verification lists failures first. An intentional pause and missed retention
window appear as separate gaps. A gap cannot hide a later failure.

A device that loses its log or restores an older copy signs a restart
checkpoint. Activity shows the restart time and keeps the earlier receipts.
New entries follow them in the device timeline even when the local file
started again at entry one. When the numbers differ, each row also shows
the entry number in the local log (`localSeq` in JSON).
After checking the restart against the device and a backup, choose
**Acknowledge restart** or run
`vaultos audit --device DEVICE_ID --acknowledge-restart ENTRY` with the
first entry shown in the warning. Each owner records this decision locally.
It applies only to that signed restart. Other problems remain visible.

The signed heartbeat reports the checkpoint revision, latest local sequence
and whether sharing failed. An unsent tail or a device awaiting its first
report means coverage is incomplete. A failure, a report ahead of the
checkpoint, or an unexplained newer secret manifest raises a warning.
Secret records still sync and undergo their own checks.

The owner's private receipts pin the device's certified audit key, ranges and
accepted ciphertext. A compromised server can conceal events or lie about
future entries, but it cannot replace received history on an intact owner.
The owner cannot detect a withheld tail if even the signed report is
withheld. The sync index warns when an expected archive is missing. Restoring
or losing the owner's local receipts also loses their protection against replay. See the
[signature and storage details](audit/CRYPTO.md#audit-log).

## Routine use

| Command | What it does |
| --- | --- |
| `vaultos sync status` | Checks the local snapshot and fetches the remote ref. Exits 2 unless `IN_SYNC` |
| `vaultos sync push` | Checks for unresolved conflicts, encrypts local changes, signs, commits known paths, pushes and verifies the remote ref. Exits 2 unless delivered |
| `vaultos sync pull` | Fetches, verifies and merges, stopping on concurrent edits |
| `vaultos sync plan` | Previews the local checkout by project and key name without values |
| `vaultos sync conflicts [--json]` | Fetches and verifies both versions for each conflict, with values hidden |
| `vaultos sync resolve` | Reviews the whole set, saves the confirmed choices together and pushes |
| `vaultos sync accept-conflicts` | Keeps the automatic winners from the latest pull. Follow with `vaultos sync push` |
| `vaultos sync now` | Asks the running unlocked process for a full round, retrying a halt |
| `vaultos sync auto off` | Turns off automatic rounds and the nudge listener |

A one-sided edit normally merges automatically. Concurrent edits require
[review](#review-conflicts). The older `accept-conflicts` shortcut uses
the higher revision, then the later edit time, with deterministic tie
breaking. Once accepted, the winners become the basis of the next push,
including when both versions had the same revision. A project or key name
already used by another ID can stop the merge. If both devices independently
created the same key, review offers the same three choices as for edits.
Before applying
changes in a single save, a pull backs up `vault.enc` under `backups/`,
keeping the latest 20 copies and any from the last 30 days.

Remote errors and a busy vault are retried. Three consecutive failed local
commits, a verification failure, a conflict or diverged history halt automatic
rounds and write `sync_halted` to the audit log. Fix the cause before running
`sync now` or restarting and unlocking the owner. Agent tokens cannot request
a round. `vault_status` and `vaultos-agent status` show public sync health.
Use `vaultos status` for errors and peer labels. A heartbeat older than
48 hours or reporting uncommitted files can flag a stalled peer.

Git commands use no hooks or interactive prompts. Over SSH, VaultOS can reuse
a connection for five minutes using a private control socket. An existing
`GIT_SSH_COMMAND`, `GIT_SSH` or `core.sshCommand` takes precedence. Network
waits in automatic rounds leave the vault available to agents.

## Review conflicts

When sync stops with `CONFLICTS_PENDING`, open **Settings → Sync → Review
conflicts**, or run `vaultos sync conflicts` and then `vaultos sync resolve`
in a terminal. Each side shows the project, key, device and change time.
The device on the other side is the verified writer of the sync file.
The comparison names changed fields. Values, passwords and concealed fields
show only whether they match. **Reveal** uses the desktop's usual check.
In the terminal, `show local` and `show remote` display values on the
controlling terminal only. Each reveal is audited.

- **Keep this device’s version** (`local`) or **Keep the other version**
  (`remote`) keeps that side's edits, rename or deletion.
- **Keep both** (`both`) leaves the local edit at the original ID and saves
  the other edit at the displayed name, such as `API_KEY_COPY` or
  `API_KEY_COPY_2`. For a deletion versus an edit, it keeps the deletion
  at the original ID and saves the edit under the new name. The copy is
  human-owned and has no delegated editors. A pending value stays pending.
  Attachment files are bound to their original item and do not travel
  with a copy.
- If two devices created **separate items with the same name**, the review
  shows both and proposes a free name. **Keep both** renames the second
  item. Keeping just one moves the other to Trash under that proposed name.
  Both items keep their own IDs and attachment references.
- **Use the newer version for all** (`n`) uses the edit or deletion time
  on each item. Check the selections if the clocks differ. Equal times
  use the automatic winner.

Confirm the complete set to save it. Until then the vault is unchanged.
A review fetches the checkout and advances verified rollback protection.
Viewing a conflict or stopping a pull leaves both edits in place. Manual
and automatic pushes check again and stop with `CONFLICTS_PENDING` until
the owner decides, even when Git is already up to date.
Confirmation fetches again and checks the vault, both versions, the proposed
names, device membership and project permissions. A changed review saves
nothing. The desktop and terminal keep selections for unchanged comparisons.
Review the changed ones, then confirm the full set again.
If `CONTROL_PENDING` blocks these choices, use `vaultos sync cancel` to
cancel the undelivered access change. Check the cancellation result,
resolve the conflicts, then review the access change again. A push that
would deliver an access change also stops for unresolved conflicts.
Saving conflict choices cannot approve an access change.

If a project is still being re-encrypted, use a current device that held
the previous key and can read both versions. It can resolve the conflict
and finish re-encryption on push. A device that can only pass along the
old files cannot choose a version.

A confirmed merge saves once, including ordinary incoming changes, then
uses the normal signed push. Look for `delivered: true`. If delivery fails
after a save, check `vaultos sync status` and retry delivery with
`vaultos sync push`. Avoid replaying a decision. Other devices still need
to pull. On the deciding device, use the item's **Versions** to recover
the other edit or **Trash** to recover an item moved there. Permanent
deletions remove the item and its history. Use **Keep both** if you also
want the edited value, or retain the pre-merge backup.

For an explicit decision, copy the digest and **every** item ID from one
`vaultos sync conflicts --json` result on this device. For example, for
two conflicts use the following command with your reviewed IDs.

```sh
vaultos sync resolve --non-interactive --digest "$DIGEST" \
  --choice "$ID1=local" --choice "$ID2=both"
```

The digest and complete set of choices are the confirmation. With
`--password-stdin`, both are required. Duplicate, missing or unknown IDs
cannot apply a partial decision. A stale digest returns `status: changed`
and a new `review` with a nonzero exit. Match unchanged IDs and review
the other rows before using the new digest. Agent tokens cannot list
these comparisons, reveal a side or resolve conflicts. An agent server
can only resolve records it can verify and write.

## Remove a device

If you are removing a compromised server or device, **revoke its Git access at
the repository host first** (for example, remove its SSH key, deploy key or
token). VaultOS delivers signed access changes only against the latest remote
commit, so a compromised server that pushes continuously can repeatedly win the
push race and keep a removal from being delivered.

On a remaining owner, take the departing device off every explicit list and
finish any pending transfer that needs it. If it wrote the last copy of a
project this owner cannot read, have a current recipient pull and push first.
That preserves a verifiable copy after the writer leaves.
Use `vaultos sync devices` and
`vaultos sync untrust DEVICE_ID`, or **Settings → Sync → Remove a device**.
The signed removal retires its counter, drops its identity, heartbeat and
manifest from the current checkout, and refreshes all-devices ciphertext.
Unless Git confirms delivery, `untrust` reports `removed: false` and
`pending: true` and exits 2; complete delivery with `vaultos sync push` before
relying on the removal. Keep at least one owner. A device cannot remove itself.

Other enrolled devices stop until a human confirms the signed removal with
the same command locally. An agent server may confirm, never initiate, a
removal. Verify unexpected requests independently. If a trusted owner is
compromised, stop syncing, preserve evidence and recover from a known-good
backup or start a new group with new vaults. Losing the last owner requires
a trusted backup or a new group. Change exposed credentials. Git history
and existing copies remain readable to their old recipients.

## Environments and links

**Device sharing is per project.** Every recipient of a project can decrypt
its environments and all its values. A protected environment enforces strict
lookup and explicit agent grants. To keep production values off a device, put
them in a separate project and restrict its recipients before sharing it.

Linking from App to Shared leaves both device lists alone. App receives one
opaque approval. It contains no source project or item ID that could identify
Shared's files. Shared approves the specific alias and its matching
environments. Historical 4.1 preview snapshots can still contain the old
source pointers inside encrypted aliases. Upgrading leaves Git history intact.
A device needs both projects to resolve the value. A fresh device with only
App sees an unavailable link. Once a pull applies an
exclusion, a previous local copy of Shared no longer supplies the alias.
Scope changes still cannot recall previously decrypted data.

Update every participant before enabling [environments or links](PROJECT-VALUES.md).
Existing format 4 vaults and ordinary records stay compatible. The first use
adds authenticated `requiresProjectValuesV1` and `requiresProjectValuesV2`
fields to the local vault and requires a signed `syncVersion` of `"4.2"` on
manifests carrying the extension. This version reads the first preview's
4.1 data, converting aliases on save. The preview cannot open a vault with
the V2 requirement or publish over the newer signed manifest.
The repository marker remains 4. Older clients refuse that vault or report
`Unsupported sync manifest version` before applying or publishing changes.
Upgrade the client and retry. Do not edit the marker, manifests or vault.

An environment catalog uses its own encrypted record. Overrides travel with
their key. Each half of a link travels with the key in its own project. The
existing signatures, counters, encryption and conflict rules cover all of
them. Independent changes to Normal and each override merge separately.
A competing change to the same value needs review and names the environment.
Removing an environment while a peer edits one of its overrides needs review
too. Accepting that resolution retires the environment. Keep the automatic
encrypted backup if you need the other edit.

Concurrent environment additions combine by name. If protection differs,
the stricter setting wins. When two devices independently create the same
name, their values share a fresh identity. Review agent grants and approve
the matching links again on both devices. VaultOS checks that names are
unique after the whole merge, so renames, swaps and reusing a former name
can arrive in one pull. A real
duplicate still stops the entire operation. A link without a matching
approval fails closed. Review and replace it from a device with both projects.

## What it stores

Private age X25519 and Ed25519 keys and the group pin live in the encrypted
vault. The checkout contains the following files.

| Path | Contents |
| --- | --- |
| `vaultos-sync.json` | `VaultOS-Preview`, sync version 4 and a generation after a control change |
| `devices.json` | Owner-signed history of devices, roles, removals, project policies and signed abandonments (`void`) |
| `machines/<id>.json` | A public identity and, for new devices, a signed request bound to this group |
| `recipients.txt` | Public age keys, checked against the signed device set |
| `records/<hash>.age`, `tombstones/<hash>.age` | Project-encrypted records and deletions named by the SHA-256 of their references |
| `manifests/<id>.json` | Signed counters, observed pushes, history references, scope snapshots, ciphertext digests, tags and originating writers |
| `peers/<id>.json` | Signed heartbeat with time, counts, activity progress and an optional nudge address |

Project tags link files in the same project without publishing project or
item names. Signatures cover ciphertext digests. The authenticated local
`sync-index.json` remembers the history head, abandoned history heads, scopes
and manifest counters, and keys local record hashes so a copy cannot be used to
guess values.
Back it up with the vault. Losing the index loses rollback protection for
changes since enrollment. See the [cryptographic specification](audit/CRYPTO.md#sync-format-4).

## Stop conditions

Finish the initial push and any outstanding Git commits before changing
access. In a non-Git sync folder, access changes apply immediately, report as
completed and write their audit entries right away. Over Git, every signed
access entry prepared for pushing stays tracked in `sync-index.json` until a
verified pull or confirmed delivery pins either that entry itself or a
different entry at the same history position (a `void` replacement, a retry, or
another owner's change). Merely observing an entry on the remote never clears
tracking, and `sync status` never reports `IN_SYNC` while any entry remains
tracked. If a peer pushes first, VaultOS discards the unpublished access
change, records `sync_discard` in the audit log, and reports `REMOTE_CHANGED`.
Discarded changes remain visible as `CONTROL_DISCARDED` in `sync status`,
autosync and the desktop app across later regular sync rounds until you retry
and deliver the change or dismiss it with `vaultos sync dismiss TARGET`. If the
discarded change had already been prepared for pushing, `vaultos sync dismiss`
checks the remote (refusing while offline) and publishes an owner-signed `void`
replacement at the same history position. Until Git confirms delivery of that
replacement, `dismiss` reports `dismissed: false` and `dismissPending: true`,
exits nonzero, and keeps the notice visible. Once the `void` replacement is
delivered and pinned, VaultOS audits `sync_dismiss` and records the abandoned
history head in `sync-index.json` so this device—and every peer that has pulled
the `void`—refuses any future history containing the withheld entry.

A peer that has **not** yet received the `void` replacement can still accept a
withheld entry if the Git host serves it first, because the withheld entry
carries a valid owner signature for that history position. If a withheld entry
appears on the remote before the `void` is delivered (whether served transiently
by the host or built on by a peer that accepted it), `cancel` and `dismiss`
report `seenOnRemote: true` without claiming cancellation and keep the entry
tracked; if the host then hides the entry again, `pull` stays clean and
retrying `cancel` or `dismiss` returns to publishing the `void` replacement. If
the withheld entry remains on the remote and is verified by `vaultos sync pull`,
VaultOS pins the remote history (preserving any peer records pushed on top of
it), audits the delivery, and stops with `CONTROL_DELIVERED` naming the normal
undo command (`vaultos sync untrust ID`, `vaultos sync role ID ROLE`—or asking
another owner to run it if your own device was demoted to `agent-server`,
`vaultos sync scope set tag:TAG --devices all|ID,...` restoring the previous
device set, or initializing and pairing a new device identity if a removed
device must be replaced, because retired IDs and keys are refused). Status stays
`CONTROL_DELIVERED` and new data pushes are held until you undo the change
(including confirming another owner's removal with `vaultos sync untrust ID`) or
acknowledge the notice with `vaultos sync dismiss TARGET` / `vaultos sync cancel`
(which reports `acknowledged: true`, `deliveredOnRemote: true`, `pinned: true`,
and `undoCommand`, exits 0, and resumes autosync). If the host has since hidden
that pinned entry back to its pre-change commit, `vaultos sync cancel` and
`vaultos sync dismiss` refuse to acknowledge it (so `push` never republishes an
unwanted change) and instead publish an owner-signed `void` rooted at the
pre-change remote commit. Run `vaultos sync pull`, review the current devices
and projects, then undo or repeat the change as needed. Any restrictions already
delivered during pairing remain in force. A normal sync can continue once no
tracked access notice remains. Keep `sync-index.json` intact so rollback and
replay detection still work.

VaultOS verifies fetched remote commits in a temporary detached worktree before
moving the local checkout. A failed verification or locked vault leaves `HEAD`
and `sync-index.json` untouched; `sync pending` only fetches refs and inspects
remote objects without advancing `HEAD`. When a manual push races a newer remote
commit, push refuses (`REMOTE_CHANGED`) instead of blindly rebasing—pull first.
If this device has unpushed data commits that raced an honest owner's access
change, `pull` verifies the remote history first, advances the checkout in one
recorded step, drops only this device's unpushed data commits, and lets the next
push re-encrypt local vault edits for the current recipients without publishing
stale ciphertext or discarding another device's records. Git still refuses
automatic rebases across local unpushed control changes or cryptographic forks;
see [recovering from a host-manufactured fork or stale sync index](RECOVERY.md#recovering-from-a-host-manufactured-fork-or-stale-sync-index)
if histories diverge.

Unexpected signatures, changed keys, unauthorized writes, damaged ciphertext,
missing signed files and rollbacks stop sync. Sync refuses tracked Git control
files, unexpected committed files in `records/`, `tombstones/` or `manifests/`,
and Git filters, ignore rules or line-ending conversions that would alter or
omit its output. A local stray file such as `.DS_Store` stays untouched.
Investigate integrity failures or restore trusted copies.

## An interrupted push

Keep the vault, its private data directory and the checkout together. If a
write failed because the disk filled up, free space first. Retry the command
or open **Review conflicts**. Leave `sync-push.journal`, `sync-push/` and
`sync-index.json` in place. Recovery can resume even if it stops again.

Before changing files, a push records their names and the next signed
counter in an authenticated journal. If the push stopped before signing,
VaultOS restores the previous signed files from the current Git commit.
For a folder without Git or changes awaiting a commit, it saves the
previous encrypted files privately under `sync-push/`. It removes unfinished
new files that had no signed predecessor. In a shared folder, VaultOS ignores
unfinished temporary writes for known record, tombstone and manifest names,
and can remove stale temporary files after one hour. If the new signature is
already in place, VaultOS keeps it and finishes updating the local index.

Recovery leaves vault edits intact and checks the complete signed snapshot
before comparing versions. If two devices edited the same item, [review
the conflicts](#review-conflicts) before pushing. An invalid journal gives
no permission to repair files. If verification fails, preserve the files
and investigate the integrity error.

If Git stopped while staging files or making the commit, retry
`vaultos sync push`. VaultOS recognizes deletions that Git already staged
and keeps a commit that Git finished. It checks for a writer before clearing
an abandoned index or branch lock. If Git may still be working, let it
finish and retry. Git can update this checkout from another directory,
so a long-running Git command elsewhere can also delay recovery. Leave
Git's lock files in place and avoid resetting the checkout.

For rotations, VaultOS stages encrypted bytes under `sync-rotation/` in
the private data directory. An authenticated transition binds the old
digests, replacement manifest, history and marker.

VaultOS prepares device and project access changes in a private detached Git
checkout under `sync-control-*/`, refusing symlinks or paths outside its own
staging folder. Each state transition (including replacing a pending entry with
a planned `void`) is persisted in a single atomic authenticated write to
`sync-index.json`. The live branch, history pin, counters and merge state
advance only after Git confirms the exact commit reached the remote; read-only
`sync status` never mutates `HEAD` or accepts pending changes. If a push stops
or its response is lost, keep the private data directory, index and Git
checkout together. If there are no conflicts, run `vaultos sync push` to finish a
`CONTROL_PENDING` change. Use `vaultos sync cancel` to abandon an undelivered
change. With unresolved conflicts, finish cancellation or a pending
`vaultos sync dismiss TARGET` before [reviewing the edits](#review-conflicts).
Those commands can publish the signed withdrawal without sending either edit.
An unprepared local staging step can be canceled offline. Once an entry has been
prepared for pushing, `vaultos sync cancel` refuses while the remote is
unreachable, checks whether the remote already received the entry, and
publishes an owner-signed `void` replacement at the same history position
through the same pending-until-delivered path. Until Git confirms delivery of
the `void` replacement, `cancel` reports `canceled: false` and
`cancelPending: true`, exits nonzero, and keeps the notice visible. If a
withheld entry is observed on the remote before the `void` is delivered (for
example, if the host exposes it or a peer that has not received the `void`
accepts it first), `cancel` reports `seenOnRemote: true` without clearing
tracking; once verified and pinned by `vaultos sync pull`, sync stops with
`CONTROL_DELIVERED` and `cancel` reports `deliveredOnRemote: true`,
`pinned: true`, and the normal `undoCommand` to reverse it. Pulls verify the
fetched remote commit in a temporary detached worktree before moving the local
checkout, and record their base commit across the checkout advance so even an
interrupted pull whose remote commit is later withdrawn rewinds cleanly on the
next ordinary `vaultos sync pull` without manual Git.
VaultOS clears any stale staging worktree it created without touching unrelated
worktrees. If interrupted during migration, retry `sync migrate`.
Finish outstanding access changes and rotations before a portable backup.
