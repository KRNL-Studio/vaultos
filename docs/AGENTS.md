# Connect a coding agent

For an agent-readable installation and management playbook, start at
[the portable VaultOS skill](../skills/vaultos/SKILL.md). Copy its whole folder
when installing it in a skill-aware client.

## Connect Claude Code or Codex

Open and unlock VaultOS and create a project. As the human, run the command
for your tool from your usual account. Use the full path to `vaultos` if needed.
On macOS the default is `/Applications/VaultOS.app/Contents/Helpers/vaultos`.

```sh
vaultos connect claude --project "Example App"
vaultos connect codex --project "Example App" --project Staging
```

1. On a paired agent server, review the [remote connection](REMOTE-APPROVALS.md) on the owner device. For local authorization supply the master password at the hidden prompt and `--secret-key-file PATH` if required. Each `--project` names an existing project or its ID. Omit it to set up the client without requesting project access. `--name NAME` chooses a plain agent name in place of `claude` or `codex`.
2. From **Projects** or **Settings → Agents**, open **Needs your review** and look under **Agent access requests**. Check each agent's projects, scopes, folders and permitted commands. Select one or several rows and choose **Approve** or **Deny**. When the desktop owns the vault, a new token stays inactive until you approve enrollment and the projects together in the desktop. Denying that enrollment revokes the unused credential.
3. Restart the tool. Ask it to call `whoami` and `list_projects` via MCP. Its shell can run `"$VAULTOS_AGENT_CLI" whoami`. New agents have `read` and `inject`. No folder is included. For a persistent `.env`, grant a specific folder in **Settings → Agents** or use `vaultos agents grant NAME --roots /absolute/project`.

Remote review can authorize enrollment and the displayed project selection
together. With local password authorization through `vaultosd`, the background
service or an offline CLI, the password authorizes enrollment. Projects still
await a human decision. Start and unlock
an owner before using the client. Review requests with the human CLI.

```sh
vaultos requests
vaultos approve ID1 ID2     # choose IDs from the listing
vaultos approve --all       # alternatively, review the entire pending list
vaultos deny ID1 ID2        # decline selected requests
```

The CLI shows the selected requests before applying a decision. Review the
grants and enter the fresh confirmation code on the controlling terminal
(`/dev/tty`). In tmux, screen or Zellij, approvals ask for the master password
again. Press Enter to cancel. With `--password-stdin`, pass the exact request IDs. The CLI prints
those requests to stderr and applies the decision without another prompt.
Local `approve --all` requires interactive confirmation and rejects `--password-stdin`. A remote bulk approval displays each grant on the owner device.
Approval adds projects to existing grants and leaves other permissions alone.
Requests that arrive after review stay pending. A changed selection needs a
fresh review. Granting a requested project with `--add-project` removes it
from the request. Removing that grant later does not reopen the request.
Use `vaultos requests` to see the remaining projects and their new request ID.
The [key review](#review-agent-changes) shares the screen and count with access requests. A key decision never grants project access.

### Preview, reuse and backups

Add `--dry-run` to `connect` to see exact configuration assignments and backup
paths, the token path, any projects already granted and the proposed request.
The preview authenticates to the vault and leaves it and the tool files unchanged.
Reconnecting with the same name reuses its private `<data directory>/agents/NAME.token`
(0600). Missing, mismatched and revoked credentials require explicit recovery
or a different name. A repeated project adds no second request. New projects
join that credential's pending request under a new ID.

The tool gets a user-level server called `vaultos` and shell settings for the same
identity. Changing `--name` points that tool's entry at the chosen agent.

| Tool | MCP configuration | Shell configuration |
| --- | --- | --- |
| [Claude Code](https://code.claude.com/docs/en/mcp) | `~/.claude.json` → `mcpServers.vaultos` | [`~/.claude/settings.json`](https://code.claude.com/docs/en/settings) → `env` |
| [Codex](https://developers.openai.com/codex/mcp/) | `~/.codex/config.toml` → `[mcp_servers.vaultos]` | [Same file](https://developers.openai.com/codex/config-reference/) → `[shell_environment_policy.set]` |

`CLAUDE_CONFIG_DIR` places both Claude files in that directory. `CODEX_HOME`
overrides `~/.codex`. Both clients get absolute `VAULTOS_DATA_DIR` and
`VAULTOS_AGENT_TOKEN_FILE` paths. The shell also gets `VAULTOS_AGENT_CLI`,
the path to `vaultos-agent`. Keep `vaultos-mcp` and `vaultos-agent` next to
`vaultos`. The tool settings contain paths only.

If a dotfile manager links a config file or folder, VaultOS leaves the link in
place and atomically updates the resolved file. You must own the target file
and its folder, and neither may be writable by the group or other users.
Dangling links and hard-linked files are refused. The limit is 64 MiB for
`.claude.json` and 8 MiB each for `settings.json` and `config.toml`.
Before replacing an existing config, VaultOS makes a private copy beside the
resolved file. It appends `.vaultos.bak` to the filename, then `.vaultos.bak.1`
and so on. Treat backups as sensitive because
the original settings may contain other credentials. Unchanged files are left
alone. Resolve conflicting server entries or inline token overrides before retrying.

## Manual setup for other clients

The process that owns the unlocked vault serves agents on a private Unix socket: the VaultOS app while it is unlocked, the optional [background service](#background-access) after the window closes, or `vaultosd` run from a terminal. Agents reach it through two programs that ship with the app:

| Program | macOS | Linux (default install) |
| --- | --- | --- |
| `vaultos-mcp`, the stdio MCP bridge | `/Applications/VaultOS.app/Contents/Helpers/vaultos-mcp` | `~/.local/opt/vaultos-preview/vaultos-mcp` |
| `vaultos-agent`, the shell client | `/Applications/VaultOS.app/Contents/Helpers/vaultos-agent` | `~/.local/opt/vaultos-preview/vaultos-agent` |
| `vaultos-ssh-sign`, Git's SSH signing program | `/Applications/VaultOS.app/Contents/Helpers/vaultos-ssh-sign` | `~/.local/opt/vaultos-preview/vaultos-ssh-sign` |

Use the path where you actually put the app. Neither program needs Node.js, keeps vault state or starts anything: each call is one request to the owner, which enforces the agent's scopes, project and folder grants and approvals.

1. Open and unlock VaultOS. Create a project and a disposable test key.
2. In Settings → Agents, enroll the tool. Select `read` and `inject`, that project's checkbox, and its output folder. Additional scopes grant additional authority; leave `reveal` off unless you deliberately want raw secrets in model context.
3. Copy the one-time agent token into a private file outside the project repository. Create its parent folder with mode 0700 and the file with mode 0600. Use an editor; do not paste it into shell history or commit it. If lost, reissue it in the desktop; the old token stops working.
4. Add an MCP stdio server to your client's configuration. Replace paths with your actual absolute paths. The example contains no live token:

```json
{
  "mcpServers": {
    "vaultos": {
      "command": "/Applications/VaultOS.app/Contents/Helpers/vaultos-mcp",
      "env": {
        "VAULTOS_AGENT_TOKEN_FILE": "/absolute/private/folder/agent-token"
      }
    }
  }
}
```

The bridge and `vaultos-agent` find their token in this order: `VAULTOS_AGENT_TOKEN`; `VAULTOS_AGENT_TOKEN_FILE` (absolute, a regular file owned by you with mode 0600); then, when `VAULTOS_AGENT=NAME` is set, `<data directory>/agents/NAME.token` with the same checks. A token file that exists but is unsafe is an error, not a silent fallback. With none of the three set, they use the token in `agents/` when it holds exactly one. They guess an identity from the process tree only when you ask: `VAULTOS_AGENT=auto` picks the one agent whose name begins with the nearest calling program's name (`claude` for `claude-code-laptop`, `codex` for `codex-laptop`; the name is the program's file name or a folder in its path below your home folder, so `~/.claude/remote/ccd-cli/2.1.3` counts as `claude`) and reports the detected callers when no agent matches or the matching names when several match. A single unrelated token only serves as a default when no selector is set. Set it once in your shell profile to give every agent's shell its own identity without a wrapper. It only chooses among token files your account can already read.

Client configuration locations vary. Use your client's documented MCP settings. If you selected a custom `VAULTOS_DATA_DIR`, set the same absolute path in the bridge environment. Never point the preview at an existing production vault directory. Tokens are credentials: the environment token override is supported for controlled automation, but a private token file avoids embedding one in client settings.

5. Restart the MCP connection. Ask the agent to call `whoami`, `list_projects`, and `list_secrets`. Then request `inject_secrets` for the approved project and an absolute `.env` path in the approved folder. Keep `.env` ignored by Git. Do not ask the agent to print or read the file if your aim is avoiding transcript disclosure.

`vault_status` reports whether the owner runs and is unlocked, its version and vault format, the bridge version, and public sync health (`state`, `halted`, `lastSyncAt`, `peerStalled`); sync error text is shown only to the owner (`vaultos status`).

## Scope reference

| Scope | Permits |
| --- | --- |
| `read` | List/search metadata for approved projects |
| `inject` | Write approved record values into approved folders |
| `add` | Create records and projects; new records require injection approval |
| `edit:own` | Update that agent's records |
| `edit:delegated` | Update records explicitly delegated to it |
| `delete:own` | Move that agent's records to the Trash |
| `run` | Start one of the commands the human allowed with an approved project's values in its environment; the agent gets the masked output, not the values |
| `reveal` | Return raw secret values and content fingerprints |

A human must approve enrollment and permanent grant changes. Agent credentials do not authorize either. Agents cannot approve their own records, adopt human-owned records, change settings, or undo human history via the API or MCP. Revoke a token to stop its supervised jobs and future API calls. Revocation does not erase files or values already disclosed.

`import_env` accepts `createProject: true`. It creates the project only when no project with that name exists, requires the same `add` scope as `create_project`, and validates the source path first. An existing project that is not approved for the agent is still refused.

`set_secret` takes optional `kind` (`login`, `api_key`, `note`, `ssh_key`, `database`, `server` or `certificate`) and `tags`. `delete_secret` moves the record to the Trash, where the human can restore it for 30 days. Items the human archives or moves to the Trash are absent for agents: listing, search, injection and reveal leave them out. Custom fields of kind concealed or one-time code are never sent to agents, even with `reveal`; favorites, attachments, versions, Watchtower and imports from other password managers are desktop and `vaultos` features.

### Environment access

Existing enrollments, new connection approvals, **All projects** and temporary
access cover normal values only. In **Settings → Agents → Environments…**, the
owner can replace the selection for an approved project. The CLI equivalent
is `vaultos agents grant Builder --environments App=normal,dev`. Repeat
`--environments` for another project. `App=prod` grants only prod and
`App=normal` returns to the original behavior. Grants bind both name and ID.
Removing a project drops its environment choices. A later environment needs
a new decision, including on a project already approved for the agent.
Removing an environment also removes its grant. A named-only grant can
become empty. This grants no normal access. Restoring an environment or
creating another with the same name requires fresh approval.

Use `whoami` to inspect `environmentGrants` by project ID. A missing entry
means Normal only for that granted project. A named selection still requires
the usual scopes, project access, command allowlist, approved keys and folder
rules. Without Normal, a missing override fails. A protected environment always
requires an override even with Normal. The following examples select dev.

```sh
vaultos-agent keys App --env dev
vaultos-agent import App "$PWD/dev.env" --env dev
vaultos-agent inject App "$PWD/.env" --env dev --strict --keys API_KEY
vaultos-agent run App --env dev --keys API_KEY -- npm test
```

| MCP tools | Optional selection arguments |
| --- | --- |
| `list_projects`, `list_pending`, `search` | `environment` filters granted projects |
| `list_secrets`, `reveal_secret`, `compare`, `inject_secrets`, `run_with_secrets`, `start_job` | `environment` and `strict` |
| `set_secret`, `import_env`, `delete_secret` | `environment` writes or removes only that override |

For example, `list_secrets` accepts `{"project":"App","environment":"dev","strict":true}`.
Look for `source`, `origin` or `origins` in results. `fallback` means the normal
value was used. A linked key exposes just the selected value under its local
name. The source project's other names, fields and link settings remain private.
On a whole-project `inject` or `inject_secrets`, inspect `skipped` for unavailable
keys. A merging export may keep earlier file entries for skipped keys. Supply
explicit keys or request strict mode when the application needs every value.
Only a human can create environments, change links or delete an entire shared
or multi-environment key. Supervised jobs stop if they lose the permission
needed for their selected values. Watched rendering is a human operation.
See the [project guide](PROJECT-VALUES.md) for references and link behavior.

### Running commands with secrets

Use `run_with_secrets` when you can wait for a command to finish within **ten minutes**. Use [a supervised job](#supervised-jobs) for longer work, live output or a client that may disconnect sooner.

Both need the `run` scope, a project grant, an approved working folder and a command the human allowed in Settings → Agents → Commands or with `vaultos agents grant NAME --scopes read,run --run-command "npm test"`. Check `whoami` for `runCommands`. The command is an argument list that must begin, word for word, with an allowed entry. Never put values in arguments.

`run_with_secrets` takes `{project, command, cwd, keys?, timeout_seconds?}`. The shell equivalent is `vaultos-agent run PROJECT [--keys A,B] [--timeout-seconds N] -- COMMAND` in the current folder. Both default to 600 seconds and accept 1–600. The owner returns the exit code and up to 64 KiB each of masked stdout and stderr. Dropping the request stops the command. A vault lock stops it and withholds its output.

The owner supplies approved values in a clean environment with no stdin. It resolves a bare program name on the caller's filtered `PATH`, excluding temporary, shared and agent folders. Allow an absolute path to pin a program. Specify `keys` to require particular keys. A missing or unapproved key prevents either mode from starting. Omit `keys` to use all eligible values and check `heldForApproval` for pending keys. The owner always withholds values shorter than four bytes and lists them in `tooShortToMask` because whole-token masking can miss embedded values.

The owner has four slots for one-shot runs and four separate slots for supervised jobs. Each agent can run two jobs at once by default. To change that limit for every agent, set `VAULTOS_MAX_JOBS_PER_AGENT` to an integer from 1 to 4 in the owner's environment before startup. Missing or invalid settings use 2. The owner enforces the limit across MCP and CLI clients using the same agent identity.

HTTP 429 identifies the limit reached. For jobs it lists only your active job IDs. At the owner-wide limit you also see how many jobs other agents hold. An ID alone grants no access. Check `list_jobs` for your own work and wait for a slot before retrying.

The allowed program can use the values. An interpreter or a script the agent can edit may let it disclose them. [Masking](../SECURITY.md#boundaries-and-limitations) catches exact values, including ones split across reads. Encoded, transformed or partial copies can escape it.

### Supervised jobs

Start a job with `start_job` using the same arguments as `run_with_secrets`. Choose a lifetime in seconds from 1 to 86,400. The default is one hour. For example, if the human has allowed `npm test`, a two-hour test run could use these arguments.

```json
{
  "project": "Example App",
  "command": ["npm", "test"],
  "cwd": "/absolute/project",
  "keys": ["EXAMPLE_API_KEY"],
  "timeout_seconds": 7200
}
```

The call returns a `jobId` immediately. Pass that string as `job_id` on later calls. The job survives a closed terminal or disconnected MCP bridge. To run the same test from the approved folder, use the following shell commands. Replace `ID` with the returned ID and `N` with the last `nextOffset`.

```sh
vaultos-agent job start "Example App" --keys EXAMPLE_API_KEY --timeout-seconds 7200 -- npm test
vaultos-agent job list
vaultos-agent job status ID
vaultos-agent job logs ID --offset 0
vaultos-agent job logs ID --offset N
vaultos-agent job stop ID
```

| MCP tool | Arguments | Result |
| --- | --- | --- |
| `list_jobs` | `{}` | This agent's active and recent jobs. Check here before retrying an interrupted start. |
| `job_status` | `{job_id}` | `state`, `exitCode`, `stopReason` and start metadata. |
| `job_output` | `{job_id, offset?}` | A page of combined, masked stdout and stderr in `output`, with the next cursor. |
| `job_stop` | `{job_id}` | Requests termination of the whole process group. Repeating the request is safe. |

Start at offset 0. Pass `nextOffset` unchanged on the next read. It counts bytes in the masked stream. Drain pages while `hasMore` is true, then poll at intervals while `state` is `running` or `stopping`. After `exited`, `stopped`, `timed_out` or `failed`, drain any remaining output. Only `exited` has an exit code. A nonzero code means the command failed.

The owner keeps the most recent 256 KiB per job in memory and returns up to 32 KiB per page. If you fall behind, `truncated` is true and `offset` gives the first available byte. Finished jobs expire after one hour. Agents share 32 records and can use spare space. When the registry fills, an agent at its share replaces its own oldest finished job first. An agent below its share can reclaim space from the largest history. A failed start never displaces a record.

Only the starting agent with current access can inspect or stop its jobs. The human can use `vaultos job list`, `status ID`, `logs ID [--offset N]` or `stop ID` with the master password and any required Secret Key. Revoking access, reissuing the token or ending a required temporary grant stops the job and blocks the agent from its old output.

The signed audit records the allowed command prefix, working folder and resolved executable for both modes. It omits extra arguments, values and output. Job starts, stops and exits include the job ID. A stop records the requesting agent, `human` for an owner request, or `system` for automatic stops.

A full vault lock, owner shutdown or handover stops jobs and forgets their output. A watchdog kills the process group if the owner crashes during a one-shot run or a job. If the watchdog exits unexpectedly, the owner kills the group. Restarting never restores or replays a job. Check the effect of an interrupted deploy before starting another one. The job itself does not prevent idle lock.

### Request enrollment in the running desktop

With VaultOS open and unlocked, run either command:

```sh
vaultos-agent request-enroll antigravity --scopes read,inject --projects "Example App" --roots /absolute/project
vaultos agents enroll antigravity --scopes read,inject --projects "Example App" --roots /absolute/project
```

The desktop shows the requesting executable and process ID when available, the proposed
agent name, effective scopes, projects, folder roots, and any retained run commands.
Choose **Allow** to approve, then confirm with Touch ID when available. If VaultOS
requires Touch ID for human actions and it is unavailable, enroll in Settings →
Agents with the master password. The request expires after two minutes. Dismiss
an expired dialog before asking again. Denying it, letting it expire, or locking the vault during
review prevents issuance. On a paired agent server, use
`vaultos-agent --remote request-enroll NAME --projects PROJECT` to request
[review by an owner device](REMOTE-APPROVALS.md). The human can still use
`vaultos agents enroll` with the master password while the service is unlocked.

Both commands save the token to `<data directory>/agents/NAME.token` with mode
0600 and never print it. Use a plain agent name for the default path or pass an
absolute `--token-file PATH`. Set `VAULTOS_AGENT=NAME` for the default path or
`VAULTOS_AGENT_TOKEN_FILE=PATH` for a custom path. The request itself needs no
agent token. Approving an existing name reissues the credential and invalidates the
previous one. Omitted grant flags retain their existing settings on reissue.
New enrollments default to `read,inject` with no approved projects or folders.

### Just-in-time access

An agent that needs more than it was enrolled with can ask instead of failing: `request_access` takes `{project, scopes, minutes?, reason}` (minutes 1 to 60, default 15), or `vaultos-agent request-access --project P --scope reveal --minutes 10 --reason "check the staging key"`. The app asks the human with Touch ID or a dialog that shows the agent, scopes, project, minutes and reason. A grant covers that project only, lives in the owner's memory and ends when it expires, when the vault locks, or when the human chooses End temporary access in Settings → Agents; `whoami` lists it under `grants`. A refused request returns 403, and the same agent must wait a minute before asking again (429). With no local review window, a paired agent server can send a remote request. If no review channel is available, the request returns 503. The project may be one that does not exist yet: the dialog says it will be created, and confirming creates it for this grant. A grant never lets an agent create other projects, and allowed run commands still come only from enrollment. Scope and project refusals say how to ask.

### Remote agent requests

The local desktop flow above uses the requested minutes. With
[remote approval](REMOTE-APPROVALS.md), the owner chooses **Once**,
**1 hour** or **Until revoked**. `whoami` shows temporary credits under
`grants`, scoped grants under `projectAccess` and a limited credential's
deadline under `credentialExpiresAt`. Keep the reason value-free.

`request_access` may return `pending` with an `id`. Agent key writes can
include an `approval` with its own ID. Use MCP `request_status` with
`{"id":"REQUEST_ID"}` or `vaultos-agent request-status REQUEST_ID`.
The finished result is available once, to the same credential. Agents can
only list their own pending keys. For a bounded CLI wait use, for example,
`vaultos-agent --remote --wait 60 request-access --project Demo --scope read --reason "Check key names"`.
Respect a denial. It pauses requests from that agent for one minute.
A pending result means the request is still live. Poll its ID instead of
resubmitting. New attempts by the same caller for the same target replace
the old review. Multiple writes to one project can share a review while
keeping separate status IDs. The reviewer must be an owner on the device
list for every affected project.

### All-access grants

Project and folder grants are deny-by-default: empty lists mean nothing. A human can instead tick **All projects, including future ones** (`allProjects`) or **Any folder** (`anyRoot`) in Settings → Agents, or use `--all-projects` / `--any-root` on a CLI enrollment or grant that the human authorizes. Both default off and require human approval. `allProjects` covers every current and future project within the agent's scopes. Named environments still require [explicit grants](#environment-access). `anyRoot` allows reading `.env` files from and injecting into any absolute path the account can write, except the vault data directory (checked after resolving symlinks); the final path component must not be a symlink. Prefer explicit grants.

`inject_secrets` supports dotenv, JSON, and shell formats. JSON merge preserves unrelated object keys. Dotenv merge preserves unrelated variables but rewrites formatting/comments. Shell output requires `merge:false` and must be sourced deliberately by the target program. An explicitly empty key list requests no keys. Omit `keys` to request all approved records, with pending keys listed in `heldForApproval`.

For `inject_secrets`, `run_with_secrets`, `start_job` and their shell equivalents, every explicitly requested key must exist, have a value and be approved. Missing, archived, trashed or pending keys fail the request and the error names the unavailable keys. No command starts and no target is overwritten. The restricted run scope still withholds short values as described above.

## Shell agents: `vaultos-agent`

Agents that work through a shell use `vaultos-agent`, with the same token discovery and grants as the bridge:

```sh
vaultos-agent status | whoami | projects | pending
vaultos-agent keys PROJECT
vaultos-agent search TEXT
vaultos-agent exec PROJECT [--keys A,B] -- ./deploy.sh       # values in the command's environment only
vaultos-agent exec PROJECT --file P8_KEY=KEY_PATH -- ./upload.sh   # one key as a file, removed at the end
vaultos-agent inject PROJECT --temp --keys A,B [--ttl-minutes 10]  # a file in the secrets folder, removed later
vaultos-agent inject PROJECT /absolute/project/.env --keys A,B --format dotenv   # a file you keep
printf %s "$VALUE" | vaultos-agent add PROJECT KEY --note "optional"
vaultos-agent import PROJECT /absolute/project/.env [--create-project]
vaultos-agent run PROJECT [--keys A,B] -- npm test           # run scope; output is masked
vaultos-agent request-access --project PROJECT --scope read --reason "why"
```

For an allowed command the owner should supervise, use [`job start`](#supervised-jobs) with `run` permission. For an interactive local command, use `exec`. It uses the `inject` scope and runs locally as the agent, passes through stdin, streams output without a time limit and returns the command's exit code. The owner sends approved values over a one-use Unix socket to the requesting process. No plaintext handoff file is written. Update the owner and CLI together. With `--keys` omitted the command gets all approved values and stderr lists keys awaiting approval.

For a tool that needs a key file, repeat `--file KEY[=VAR]` as needed. Each named key is required, even when omitted from `--keys`. Only these keys go to 0600 files in a private VaultOS secrets folder. The command receives the path in VAR (default `KEY_FILE`) in place of the value. The CLI cleans up on completion or error. If a signal kills the CLI, the owner removes the folder when its connection closes.

Both `vaultos-agent exec` and `vaultos run` mask exact values on stdout and stderr with `<concealed by VaultOS>`, including `--file` contents. For values shorter than four bytes, a letter, digit or underscore at either end needs a word boundary on that side. Unicode punctuation and ANSI color codes count as boundaries. For example, a PIN of `42` is masked in `“42”` and `PIN：42` and stays visible inside `a42b`. Short whitespace-only values would hide ordinary spacing, so stderr warns once with their key names. Embedded short values and transformed output can still be visible. Use trusted commands and avoid printing credentials.

The **VaultOS secrets folder** is the one place VaultOS writes short-lived secret files: `~/Library/Caches/VaultOS-Preview/secrets` on macOS, `$XDG_RUNTIME_DIR/VaultOS-Preview/secrets` (else `~/.cache/VaultOS-Preview/secrets`) on Linux, and `<data directory>-secrets` beside a vault kept elsewhere with `VAULTOS_DATA_DIR`. It is 0700; each use gets its own 0700 folder named `<expiry>-<random>` holding 0600 files. `inject PROJECT --temp` (inject scope, no approved folder needed, since the owner picks the path) writes there and prints the file's path; the owner removes it after `--ttl-minutes` (1 to 60, default 10). `inject PROJECT FILE` still writes, and merges into, a file you name inside an approved folder; use it only for a file that has to stay, such as a project's `.env` for a dev server.

Successful enrollment and other metadata commands return JSON without secret values or tokens. `add` reads the value from stdin only and refuses one passed as an argument. `--replace` turns off merging. Sync is an owner action, so agents cannot request a round. Exit codes: 2 usage, 3 not running, 4 locked, 5 token problem.

## Human CLI: `vaultos`

`vaultos` ships next to the bridge (`VaultOS.app/Contents/Helpers/vaultos` on macOS). You can manage projects, keys, agents and pending approvals while `vaultosd`, the desktop or the background service owns the vault. Unlock the owner first. On a paired agent server with automatic sync, eligible changes default to [remote approval](REMOTE-APPROVALS.md). Press Enter to use the usual hidden password prompt. Run `vaultos admin` for one password prompt across several commands. Standalone local authorization asks for the master password on each command or reads it with `--password-stdin`. If the vault has a Secret Key, use `--secret-key-file PATH`. Desktop enrollment uses [desktop approval](#request-enrollment-in-the-running-desktop).

The running owner saves changes, so agents see new keys and grants on their next request. With no owner, the CLI claims the owner lock and opens the vault itself. `--stop-backend` explicitly stops a running owner before taking the lock. Commands that still need exclusive access include password rotation, Secret Key changes, `import-items`, human injection and one-time codes. Lock or close the desktop first for those commands.

```sh
vaultos projects
vaultos project show "Example App"
vaultos project create Sandbox
vaultos project rename Sandbox Staging
vaultos add Staging API_KEY                         # hidden value prompt
vaultos keys Staging
vaultos show Staging API_KEY                        # metadata only
vaultos edit Staging API_KEY                        # requires an existing key
vaultos remove Staging API_KEY                      # move to Trash
vaultos project delete Staging --yes                # delete the project and its items
vaultos connect claude --project "Example App" --dry-run
vaultos requests
vaultos approve ID1 ID2                              # or --all
vaultos agents list
vaultos agents enroll NAME --token-file /absolute/private/NAME.token --scopes read,inject --projects "Example App" --roots /absolute/project
vaultos agents grant NAME --add-project Web --add-project API
vaultos agents grant NAME --remove-project Web
vaultos agents grant NAME --projects A,B             # replace the entire project list
vaultos agents grant NAME --all-projects             # includes future projects
vaultos agents revoke NAME
vaultos pending                                     # keys and project access requests
vaultos pending list                                # keys only
vaultos pending approve ID1 ID2
vaultos pending decline ID3 ID4                     # deny also works
vaultos pending approve --all --project Staging     # review the selection on your terminal
vaultos approver set --token-file /absolute/private/approver.token   # also: approver status, approver clear
vaultos rotate-password
vaultos secret-key set --new-secret-key-file /absolute/private/vault.secret-key    # or: secret-key remove
vaultos secret-key kit /absolute/private/emergency-kit.pdf   # the Emergency Kit: a printable PDF with the Secret Key
vaultos backup /absolute/new/dated-backup-directory
vaultos inject PROJECT /absolute/project/.env --keys A,B   # replaces the file
vaultos import PROJECT /absolute/project/.env --dry-run
vaultos import-items PROJECT /absolute/export.1pux   # or a Bitwarden .json or a .csv export
vaultos otp PROJECT KEY                              # prints the item's current one-time code
vaultos generate                                     # or --words 5, --pin --length 6, --no-symbols
vaultos agents grant NAME --scopes read,run --run-command "npm test"   # --no-run-commands removes them
vaultos read "vault://Example App/DB_URL"            # or vault://PROJECT/ITEM/FIELD
vaultos render config.tmpl -o config.yml             # fills {{ vault://… }} into a new 0600 file
vaultos run --project "Example App" -- npm start     # also --env-file F with vault:// values; output masked
vaultos scan --update-index                          # then: vaultos scan [PATHS] | --staged | --history [--names]
vaultos ssh keys                                     # public keys the app's SSH agent offers; ssh socket prints its path
```

`read`, `render`, `run` and `scan --update-index` or `--names` open the vault themselves when nothing owns it; while the app owns it they ask it, and the app confirms each request with Touch ID (or the CLI asks for the master password). For a pre-commit hook, put `vaultos scan --staged` in `.git/hooks/pre-commit`: it exits 1 when a staged file contains one of the vault's values and needs no password, only the saved index.

Project renames keep the project ID, existing agent grants and sync device list. Sync sends records and uses the project name when creating a project on another device. Renaming a project does not rename an existing project on a peer.

Each `grant` prints the resulting `projectNames`, project IDs in `projects` and the `allProjects` flag, even after a scope or folder change. Use repeatable `--add-project P` and `--remove-project P` with names or IDs to edit the list together. An edit cannot both add and remove the same project. Keep edits separate from `--projects`, `--no-projects` and `--all-projects`. For an all-projects grant, choose an explicit list with `--projects` before editing individual entries. Other grants stay unchanged unless you specify them.

`vaultos inject` replaces its target using human authority. The agent's `inject` merges by default. For human `inject` and `run --project`, use `--keys A,B` or repeat `--keys` to require individual approved keys. Missing keys and unresolved `vault://` references fail before output, file replacement or command startup.

`rotate-password` takes the new password on the second line with `--password-stdin`. It refreshes [managed Linux auto-unlock](LINUX-SERVER.md#lock-rotate-or-remove) when configured for this vault. `vaultos backup` copies `vault.enc`, the audit log, the sync index and the encrypted activity archive. It excludes tokens and machine credentials. Run `vaultos help COMMAND` for each command's options. Sync commands are in [the sync guide](SYNC.md).

[Sync device scopes](SYNC.md#limit-a-server-to-one-project) control which
machines can decrypt and update each project. Every new project defaults to
all paired devices. Any owner device can change a list, pair devices and
assign roles. Agent servers cannot. The human can use [`vaultos sync pair`](SYNC.md#pair-devices)
to compare codes and restrict private projects before approving a server.
This grants no local agent permissions. Grant those separately on the server.

The human CLI needs exclusive access for `sync pair`, `sync role`, `sync scope`
and [`sync migrate`](SYNC.md#upgrade-from-sync-format-2-or-3). Agent enrollment
and grant changes can use the unlocked owner. With autosync enabled, a
Tailscale hint prompts a verified pull and the service polls every 30 seconds
by default. Idle devices refresh their signed heartbeat every 15 minutes.
A pull prompted by a hint cannot clear an undelivered push warning.
If a peer pushes first during an access change, `REMOTE_CHANGED` means the
human needs to pull, review and repeat the change. Preserve the sync index.
After an [interrupted push](SYNC.md#an-interrupted-push), keep the private
sync files and checkout together. The human can reopen conflict review
to resume recovery and decide any concurrent edits. If Git is still
working, let it finish before retrying. Leave its lock files in place.
An agent token cannot initiate a round or change sync settings.

See [environments and linked keys](PROJECT-VALUES.md) for `--env`, `--strict`,
`vaultos link` and `vaultos render --watch`. Normal values remain the default.

### Review agent changes

An agent's new key or edit needs approval before injection, even if you
approved an earlier version or delegated the key. Open **Projects → Needs your
review**. Keys are grouped by project and show the submitting agent, time,
whether a value is being replaced and the device label when available.
Older records can lack a device or agent name. Choose **Reveal** to inspect a
value using the usual reveal check. Select individual keys or **Select all**
in **Keys for .env**, then **Approve** or **Decline**. Confirm the batch once
with Touch ID when enabled for human actions, or with the master password.

Approving releases only the reviewed versions. Declining an edit restores
the last approved value when the local item history has an unbroken chain of
agent edits. Other declined keys move to Trash. A key that changed during
review is skipped. The other selected keys are saved together and each gets
an audit entry. A new arrival stays pending.

The human CLI returns `keys` and `accessRequests` from `vaultos pending`.
Use the `id` from each **key** row with `vaultos pending approve` or
`vaultos pending decline`. These IDs replace the old project and key
arguments. The CLI displays the selection for terminal confirmation.
Both commands support `--all` and optional `--project PROJECT` with it.
With `--password-stdin`, supply explicit IDs. The result lists `decided`
rows, `restored` IDs and `stale` IDs. Stale IDs give a nonzero exit even
when other decisions succeeded. List again before handling skipped keys.
Use `vaultos approve` or `vaultos deny` separately for **access** requests.
Update the owner and CLI together.

### One password for an admin session

Run `vaultos admin` on a trusted terminal. Enter the master password and
any required Secret Key. Type ordinary admin commands without the
`vaultos` prefix. For example, in a session with Codex already connected,

```text
vaultos> help
vaultos> projects
vaultos> add "Example App" EXAMPLE_API_KEY
vaultos> agents grant codex --add-project "Example App"
vaultos> requests
vaultos> help agents grant
vaultos> exit
```

Enter values only at the hidden `Value: ` prompt. For PEM keys and other
multiline values, paste the whole block in a terminal with bracketed paste,
then press Enter. Hidden pastes drop exactly one final LF, CRLF or CR,
including when pasting a password. Interior line breaks become LF.

With no paste markers, the CLI keeps echo off while input settles. It
discards a stray key after Enter and rejects detected multiline pastes.
A gap of 300 ms or more can look like the end of input. Later lines could
appear at the command prompt and the first line could be saved on its own.
If unsure, use a private file outside the session, for example
`vaultos add "Example App" SIGNING_KEY < /absolute/private-file`.
File input also removes one trailing line ending.

Use quotes around names with spaces, left and right arrows to edit,
Ctrl-A or Ctrl-E to move to the ends, and Ctrl-U to erase back to the
start. Ordinary commands can be typed ahead. There is no command history
or shell expansion. Ctrl-C while waiting for the owner returns to the
prompt. The owner may still finish that command, so check the result
before retrying. The session ends on `exit`, Ctrl-D, a vault lock, owner
shutdown or ten minutes without input, including sleep on Linux and
macOS. `--idle-timeout SECONDS` also applies during value entry and review.
A timeout exits 124.

For a standalone `vaultos agents grant`, review the requested edit and
enter your password once to confirm it. Inside a session, check the
current and proposed grants. Removing access needs no code. Any new
access, even alongside a removal, requires the fresh six-character code
shown on the terminal. Enrolling or reissuing an agent, connecting a
tool, approving requests or pending keys, and issuing an approval relay
token with `approver set` also require confirmation.

The CLI discards queued answers before displaying a challenge. This
helps against a process that can type blindly into your terminal. It can
still issue ordinary commands. A process that can read the screen could
copy the code. For detected tmux, screen and Zellij sessions, the CLI
asks for the master password again instead. It checks local parent
processes and environment markers. A multiplexer on another machine
across SSH is invisible to this check. Neither method protects against
a compromised terminal or a keystroke recorder. Use a trusted terminal,
keep agents out of the session and exit when you finish.

The session holds its authorization in this process only. A running owner
checks every operation and rejects the session after a lock, even if unlocked
again immediately. Offline, the CLI holds the owner lock until exit.
Other commands still need their own authorization. Commands that expose
values, run programs, rotate credentials or stop the owner stay separate.

### One-shot admin batches

Use a UTF-8 file with one command per line. Blank lines and shell-style
comments are fine. Quote arguments as at the admin prompt. Never put
passwords, Secret Keys or item values in the file. For example, a plan
called `review.txt` could contain these commands.

```text
projects
agents grant codex --add-project "Example App"
pending list
```

On a trusted terminal run `vaultos admin --batch review.txt`. Enter
the password once, then review the resolved plan. It shows project
names and IDs, current and proposed access, new versus existing agents,
and the names of imported and overwritten keys. A new project or agent
is identified by the line that creates it. For a batch that widens
access, confirm the entire plan with one fresh code, or with the
password in a detected multiplexer. There is no digest to copy for this
interactive flow. Enter any values at the hidden prompts.

For automation, use a trusted local password box that pipes directly to
VaultOS. The agent should never receive the password. This example uses
Linux's `systemd-ask-password` for two separate invocations.

```sh
systemd-ask-password "Vault master password for review" |
  vaultos admin --batch review.txt --dry-run --password-stdin --json
# After reviewing the resolved plan, enter the planDigest you saw.
read -r PLAN_DIGEST
systemd-ask-password "Vault master password for execution" |
  vaultos admin --batch review.txt --password-stdin --json --expect-plan "$PLAN_DIGEST"
```

For a keyed vault supply `--secret-key-file PATH`. A dry run takes only the
password. Without a terminal or `--password-stdin`, `--dry-run` checks
syntax only and returns `resolved: false` with no digest. To supply values
on the real run, include `--value-stdin` on each `add` or `edit` and have
the trusted input source write **one additional nonempty line per value**
after the password, in order. Use [a reviewed env import](#import-a-env-file)
for files. Never put secret values in command arguments.

The owner resolves the plan against the unlocked vault before execution.
Terminal controls and invisible formatting appear as escapes. The
vault-keyed `planDigest` binds command order, targets, relevant current
grants and credentials, proposed changes and the exact imported file
contents. It excludes separately supplied value lines. With
`--password-stdin`, pass the reviewed digest using `--expect-plan DIGEST`
when `requiresExpectPlan` is true. Reductions alone need no digest.
Keep the digest in the trusted launcher. Recomputing it from an
agent-editable file at execution time defeats the check. A mismatch
after unlocking stops the run before the first change.

Use explicit IDs from `requests` for `approve` or `deny` and use
`pending approve PROJECT KEY` for a pending item. Each request can be
decided once. A preceding grant can satisfy some or all of a request.
A project rename keeps the original project ID. The CLI rejects
conflicting decisions and requests expanded by earlier commands.

With `--password-stdin`, a saving import needs `--expect DIGEST` from a
reviewed import preview or an exact `--overwrite KEY,...` list. An import
can create its own project. Creating, renaming or deleting its target
first, or changing an imported key earlier in the batch, can invalidate
the review. The owner checks for those conflicts before execution and
rechecks the reviewed state when applying changes.

Stdout is one JSON report with `ok`, `dryRun`, `plan` and `results`. Each
attempted command has a source `line`, `ok` and a `result` or `error`.
With `--password-stdin`, `--json` also prints the plan as JSON on stderr. An error identifies
the phase and line when known. Commands execute in order and stop at the
first failure. Earlier successful changes remain. Check the report before
retrying. Batches are limited to 100 commands, a 256 KiB plan, 8 MiB of
imports and 64 KiB per value line.

### Import a .env file

In a desktop project, choose **Import .env…**, select the file and review
**New keys** and **Will overwrite**. Cancel to discard the preview. Confirmation
uses the reviewed file contents and checks for changes to those keys.

For a terminal import, run one command with the absolute path to a regular
UTF-8 file of at most 1 MiB.

```sh
vaultos import "Example App" /absolute/project/.env
```

Check the project, `newKeys` and `overwrittenKeys` on the terminal. Press Enter
to cancel or type `y` to import. The CLI reads the file once and shows only
names. Confirmation saves that same snapshot in one batch, creating the project
if needed. If the project or a reviewed item changes during confirmation,
review the import again. This works offline and with an unlocked owner.

For automation, first run a preview and review the names. Pass the returned
`digest` as `DIGEST` below. Supply the password on stdin for the second command.

```sh
vaultos import "Example App" /absolute/project/.env --dry-run
vaultos --password-stdin import "Example App" /absolute/project/.env --expect DIGEST
```

With `--password-stdin`, saving requires either `--expect DIGEST` or an exact
list of replacements such as `--overwrite API_KEY,DATABASE_URL`. Use
`--expect` to bind the import to the reviewed file bytes and vault target,
including for a file with only new keys. The list form checks only which
existing keys will be replaced. It also imports any new keys in that file.
Use it only with trusted input. Both forms print the key names to stderr
before saving. Values stay out of the review and result.

### Without the desktop

On a Linux server, use the [headless installer and `vaultos server setup`](LINUX-SERVER.md#install-and-enroll) for a managed systemd user service. The package installs
`vaultos-agent` and `vaultos-mcp` in `~/.local/bin` by default. Use the absolute
bridge path and the same token selectors as above. With systemd, use
`systemctl --user start vaultosd.service` in place of `vaultos start`. The human
can enroll agents and change grants while the service is unlocked.
The service starts locked unless the human opts in to unattended unlock.
Use `vaultos status --json` for the owner's summary and
[`vaultos status --check`](LINUX-SERVER.md#health-and-alerts) for monitoring.
For an unlocked owner, a halt or sync error takes priority and exits 6, even
after a manual sync. With automatic sync off and no failure, the check exits 5.

The same tools run a vault with no window, for a server or a terminal-only setup. The human runs these; each password prompt is hidden.

```sh
vaultos init                                  # add --new-secret-key-file /absolute/private/vault.secret-key to require a Secret Key
vaultos start
vaultos unlock
vaultos add "Example App" EXAMPLE_API_KEY      # creates the project; asks for the value at a hidden prompt
vaultos connect codex --project "Example App"
vaultos approve --all                         # check the displayed projects and agents
```

`vaultos add` and `vaultos edit` read the value from a hidden prompt, from stdin when it is piped, or, with `--password-stdin`, from the lines after the password. Both refuse a value passed as an argument. `vaultos import PROJECT /absolute/file.env` stores every `KEY=VALUE` in an env file. `add` and `import` create the project if it does not exist, and keys a human adds need no approval before injection.

`vaultos start` runs `vaultosd` in the background and sends its messages (never values) to `vaultosd.log` (mode 0600) in the data directory. `vaultos status`, `lock` and `stop` talk to it. `vaultosd --idle-lock-minutes N` locks after N minutes without a request.

`vaultosd` (like the app) listens on `vaultosd.sock` in the data directory and writes `daemon.json` (mode 0600) with the socket's path, its process id and a random session token. When the data directory's path is too long for a socket, the socket goes in `$XDG_RUNTIME_DIR/vaultos`, else in `vaultos-UID` in the temporary folder; that folder must be a real directory owned by you with no group or other access, or the owner refuses to start. The socket accepts only peers running as your user. Browsers cannot reach a Unix socket, and requests with browser headers are refused anyway.

### Read activity

Open **Projects → Activity** in the unlocked desktop app. Select a device
or outcome, open **More filters** for names and dates, then choose **Apply
filters**. Expand the verification summary for the status of each device.
**Refresh** includes new entries already received. **Load older entries**
continues from the last displayed sequence on each device.

The human CLI requires the master password and any Secret Key, even with an
unlocked owner. Agent tokens, MCP and Quick Access cannot read activity.

```sh
vaultos audit
vaultos audit --agent codex --project "Example App" --key STRIPE_KEY
vaultos audit --device local --action reveal --outcome success --json
vaultos audit --since 2026-01-01 --until 2026-01-31 --limit 100
vaultos audit --since 2026-01-01T12:00:00Z --device Laptop
vaultos audit --follow --limit 0 --json
vaultos audit --verify
vaultos audit --sharing off
vaultos audit --sharing on
```

The default is the newest 50 matches. Names are exact, ignoring ASCII
case. Use an agent name or id, a device label or id, or `local` for this
device. Bounds include both ends. The CLI accepts UTC dates and RFC 3339
timestamps with an offset. The desktop takes local times. Outcomes are
`success`, `denied`, `failed`, `pending` and `recorded`. The last means
the entry has no final result. Audit records can precede a save or a program
exit. An entry alone does not prove the operation completed.

`--json` includes verification, per-device status and matching entries.
`--follow` prints the initial matches oldest first and then new arrivals
until interrupted, one JSON object per entry with `--json`. Use `--limit 0`
to start with new arrivals. The follower keeps the password and any Secret
Key in memory for the command and authenticates each read. Stop it with
Ctrl+C when finished. Reading does not pull from Git. `--verify`
checks the entire log and all received device histories even when filtering.
It lists failures for each device, with the first affected entry and a trusted
time when available. It never repairs a log.

| Exit | Meaning |
| --- | --- |
| 0 | Verified, with no known gaps in the history available to this owner |
| 2 | Integrity problem, unacknowledged log restart or reported sharing failure |
| 3 | No integrity failure, but some activity was paused, expired or has yet to arrive |

After checking a reported restart, the human owner can acknowledge that
boundary with `vaultos audit --device DEVICE_ID --acknowledge-restart ENTRY`.
Use the id and first affected entry from the warning. This records the
decision on this owner only. Future restarts require separate review.

In JSON, inspect each device’s `problems` and `gaps`. A current pause,
a pending batch or an older peer without a checkpoint gives exit 3. The available entries
can be `verified` even when coverage is incomplete (`complete` is false).
Entries outside this device’s time as an owner count as `excluded`.
See [activity across devices](SYNC.md#activity-across-devices) for coverage
and timing limits.

Activity shows names, action codes and outcomes. It leaves out values, paths,
commands, diagnostics and free-form explanations. Older entries may lack a
key or project. Store sensitive data only in secret fields. Keep raw logs
private. They retain local command lines, reference fields, injection paths
and diagnostics, which can contain sensitive text.

## Approval relay

An external approver, such as a notification service you run, can relay
your decisions on pending keys. It is off by default. Use
`vaultos approver set --token-file PATH` to create its private token file.
The vault stores the token's SHA-256 hash. `vaultos approver clear` revokes
it. Connect to the local socket as the vault's user, even if the service
starts as root. Both calls require the bearer session token from
`daemon.json` and the relay secret in `X-Vault-Approver`. Requests with an
agent token are refused.

1. Call `GET /pending/reviews` when preparing the prompt. Each row has an
   `id`, project and key names, agent and device when known, `updatedAt`
   and `replacesExisting`. There are no values or access requests.
2. Send the ID from **that prompt** to `POST /pending/decide`, for example
   `{"id":"<review ID>","approve":true}`. Use `false` to decline. A relay
   that sends only the project and key must be updated. Missing IDs return
   HTTP 400. A changed or already decided item returns HTTP 409. Show a
   fresh prompt before sending a new decision.

Declining an edit restores the previous approved value when the local
history links it to this edit (`restored: true`). A new item or one with
no recoverable approved predecessor goes to the Trash (`removed: true`).

## Background access

By default agents are served only while the app is open and unlocked. Closing the window locks the vault, and Lock, screen lock, sleep and 15 idle minutes lock it fully. To keep agents working with the window closed:

1. In **Settings → Background access**, turn on background access. It remembers the master password in the macOS Keychain or, on Linux, the Secret Service (`secret-tool` from libsecret and a running keyring such as GNOME Keyring); there is no plaintext fallback.
2. Install the background service, which is the app's own program run as `VaultOS --service` without windows:
   - macOS: `scripts/install-service-macos.sh` from a source checkout of the same version installs a per-user LaunchAgent (`org.vaultos.preview.backend`). `--app PATH` names the app if it is not `/Applications/VaultOS.app`; `--data-dir` and `--sync-repo` take nondefault absolute paths, `--print` shows the property list first, and `--uninstall` removes it. Its log is `~/Library/Logs/VaultOS-Preview/backend.log`.
   - Linux: `scripts/install-linux.sh --enable-service` installs and starts the `vaultos-preview-backend` systemd user unit.

The service waits while a VaultOS window owns the vault and takes over when the window closes; opening the app asks it to stop, and it stands by until the window lets go. It never serves after a full lock: Lock, screen lock, sleep and idle (with the default hard lock policy) clear the remembered password and block the service until you unlock in the app again. It stops for good (exit status 0, so neither launchd nor systemd restarts it in a loop, with the reason in its log) when there is no vault, background access is off, or the remembered password or Secret Key no longer opens the vault. The service itself does not watch for screen lock; use Lock before leaving if you need that boundary. Nothing installs it automatically.

## Locked or unavailable

Errors distinguish a running but locked vault (exit code 4 from `vaultos-agent`) from one that is not running (exit code 3). Nothing starts an owner for an agent: the human opens and unlocks the app, or runs `vaultos start` and `vaultos unlock`, or relies on an installed background service. A connection interruption after a write is ambiguous: inspect the result before retrying. The bridge does not blindly replay writes.
