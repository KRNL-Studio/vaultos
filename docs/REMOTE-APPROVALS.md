# Approve work on a paired server

Use a Mac or another **owner** device to review a change on an **agent server**.
[Pair both devices](SYNC.md#non-interactive-pairing) in the same format 4 group,
update both clients, enable automatic sync on both and unlock their vaults.
Keep the server daemon running. The desktop can catch up after sleep if it
unlocks and syncs while the request is still live. This feature does not
enable background access or unattended unlock.

## On the server

Run the usual command in a terminal, for example `vaultos project create Demo`
or `vaultos add Demo API_KEY`. Enter the value at the hidden prompt or pipe
it on stdin. Keep secrets out of names, notes to the reviewer, reasons and
command arguments. The terminal waits for approval on your Mac for up to ten
minutes. **Press Enter** to cancel the outstanding operation and type the
server vault password instead. Supply the server's Secret Key as usual if
required. If approval already won the race, the CLI collects the result
without repeating the command.

Ctrl-C, termination or a terminal hangup asks the daemon to cancel the
waiting request. Check the outcome before retrying if the connection broke
or approval may already have arrived. A new request from the same caller
for the same target replaces the older review. An answer to that earlier
review cannot authorize the replacement.

Remote review covers the following operations.

- `add`, `edit`, `import` of an env file, and `remove`
- `project create`, `project rename`, and `project delete --yes`
- `agents enroll`, `agents grant`, `agents revoke`, and `connect`
- `approve ID...` or `approve --all` for local access requests, and
  `pending approve` for agent-created keys

A grant edit or a bulk approval is **one administrative command**. Its
changes persist. A bulk access approval grants exactly the displayed set
until revoked. Select a single request for a temporary grant instead.
A key approval releases that key for future injection under the existing
agent permissions. Denying remote approval leaves an already stored key
pending. It does not erase it.

If sync is off, halted, unconfigured or missing a verified owner, the
terminal explains why and offers local password authorization. For a
restricted project, the owner must also be on its device list. A combined
review needs one owner eligible for every affected project. An owner
must already be unlocked to serve commands. The `--password-stdin` option
chooses local password authorization directly. Read operations, exports,
secret reveals, sync administration and password changes keep their usual
authorization rules.

## On the owner device

Open **Projects → Remote approvals** or **Settings → Agents**. Notifications
show a count. The popup opens the request that triggered the alert. Check
the time, server, agent, projects and highlighted permissions. The summary
stays visible while you scroll through the details. Read to the end before
approving. Check full names, device ID, caller, key names, overwrites and
other applicable changes. A hardened Linux client may show an unverified
process name when its executable path is unavailable.
Descriptions come from the requesting device.
Deny unexpected requests even if a name looks familiar. VaultOS never
includes key values, env file contents, private notes or credentials in
the review. A fresh Touch ID or master password check protects each decision.

Choose **Review later** to keep a request waiting, or **Deny** to refuse it.
A command can run once. For an enrollment, single project request or
just-in-time request, choose the duration.

| Choice | Effect on the server |
| --- | --- |
| **Once** | One use of the additional access, shared across the selected projects, or one use of a new credential. Unused access expires within one hour. A lock or restart drops an unspent in-memory project grant. A credential is spent durably before serving the operation. Use `run` for a single-use enrollment. |
| **1 hour** | An absolute deadline one hour after the owner signed. Restarting the server or unlocking it again cannot extend the deadline. |
| **Until revoked** | A normal local grant. Inspect it with `vaultos agents list` or in **Settings → Agents** on the requesting device. Remove it with `vaultos agents grant NAME --remove-project PROJECT`, or revoke the whole credential with `vaultos agents revoke NAME`. |

`whoami` is safe to use to inspect a one-use credential. A failed authorized
attempt can consume a use. Existing permissions remain independent. An
extra scope on one project never gives that scope on other projects.
Replacing an agent's projects or scopes ends its additional project grants.
A grant cannot authorize commands or folders outside the reviewed permissions.
When run permission expires, VaultOS stops commands it supervises and
withholds their output. A value already handed to a client or exported to
a file cannot be recalled.

The owner CLI works against a running unlocked owner. It checks the owner's
password and any Secret Key. Copy the full review ID from the list and
choose one decision.

```sh
vaultos approvals list
vaultos approvals approve REVIEW_ID --for once
vaultos approvals approve REVIEW_ID --for 1h
vaultos approvals approve REVIEW_ID --for until-revoked
vaultos approvals deny REVIEW_ID
```

A queued decision still has to reach the requesting server. The owner uses
a review ID tied to the encrypted description. The requester has a separate
request ID and cannot decide a request.

## Automation and agents

Use `--remote` for a noninteractive request. The default wait is 120 seconds.
Set `--wait 0` to return immediately or use up to `--wait 600` to wait longer.
These examples assume an existing project and, after enrollment, a configured
agent identity.

```sh
vaultos --remote --wait 120 project create Staging
vaultos-agent --remote --wait 300 request-enroll builder --scopes read --projects Demo
VAULTOS_AGENT=builder vaultos-agent --remote --wait 30 request-access \
  --project Staging --scope read --reason "Check the staging key names"
VAULTOS_AGENT=builder vaultos-agent request-status REQUEST_ID
```

| Exit | JSON status | Meaning |
| --- | --- | --- |
| 0 | `approved` | The server applied the operation or granted access. |
| 6 | `unavailable` | No remote channel. An agent key already saved remains pending. |
| 7 | `denied` | Respect the decision. Do not resubmit. |
| 8 | `expired` or `canceled` | The request expired, was canceled, or is no longer available to this caller. |
| 9 | `pending` | The wait ended. The request can still be approved until `expiresAt` (Unix seconds). |
| 10 | `changed` or `failed` | The target changed, execution failed or delivery of the result was interrupted. Check the outcome before retrying. |

Other input, connection and token errors keep the CLI's normal error codes.
Enrollment and `connect` cancel at the wait limit so the command can collect
a new credential into a private file. Allow time for review. Do not submit
a second admin command to check the first. The local ticket that can collect
its result stays in the initiating CLI. Check the change itself if the CLI
has exited.

Agent-created keys from `add` or `import` automatically request injection
approval when possible. Use `--remote` to wait. MCP `request_access` can return
a pending ID, and key writes can include an `approval` object. Only the
requesting agent can use `request_status` with that ID. A finished result
can be collected once. Agent clients cannot list other requests or sign a
decision.

Several additions from one agent in the same project can appear in a
single review. Each write keeps its own status ID. Canceling one addition
withdraws the batch and queues the other additions for a fresh review.
The server reserves room for admin commands. It defers excess batches
within the original ten-minute deadline. It keeps up to 32 outstanding
additions per agent and 64 in total. Larger bursts or oversized requests
can leave keys awaiting local review. A denial pauses new requests from
that agent for one minute.

## Delivery and failure

Approvals share [automatic sync](SYNC.md#automatic-sync), including its
normal lock, integrity checks, halt rules and one-byte Tailscale nudge.
No extra listener is needed. If a hint is lost, polling still works.
Use `vaultos sync now` on an unlocked peer to catch up. A server lock,
restart or sync halt discards pending operations. A request expires in ten
minutes. A decision must arrive within two minutes of signing and before the
request expires. Keep device clocks synchronized.

Only descriptions and signed answers travel in encrypted batches. The
normal encrypted sync of the resulting vault changes is separate. Finished
messages disappear from the current Git tree on subsequent successful
rounds. Earlier encrypted commits can remain in history. See the
[security boundaries](../SECURITY.md#remote-approvals) for what a hostile
Git host or compromised device can do.
