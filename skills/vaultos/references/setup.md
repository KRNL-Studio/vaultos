# Install and connect

## Identify the target

Determine whether the app and MCP client run on this machine or another host.
Inspect OS and architecture using non-secret metadata. For SSH work, run checks on
the target host; paths refer to that host. The stdio bridge and the vault's owner
must run on the same machine and user: the owner serves agents on a private Unix
socket that accepts only that user. A client on another machine needs an explicitly
configured remote stdio transport; never expose the socket to the network.

Reuse the intended preview installation when present. Do not install over another
vault or search its credential files. Defaults for this project:

| Item | Value |
| --- | --- |
| App | `VaultOS.app` (macOS), `~/.local/opt/vaultos-preview/vaultos-preview` (Linux) |
| Tools in the app | `vaultos`, `vaultos-agent`, `vaultos-mcp`, `vaultosd`: `VaultOS.app/Contents/Helpers/` on macOS, the install folder on Linux |
| macOS data | `~/Library/Application Support/VaultOS-Preview` |
| Linux data | `~/.config/VaultOS-Preview` (or `$XDG_CONFIG_HOME/VaultOS-Preview`) |
| Keychain / Secret Service prefix | `org.vaultos.preview.` |
| Linux desktop entry | `org.vaultos.preview.desktop` |
| Optional data override | `VAULTOS_DATA_DIR`, an absolute directory |
| MCP entry point | `vaultos-mcp` from the app, with no arguments |
| Agent credential | `VAULTOS_AGENT_TOKEN_FILE`, an absolute private (0600) file path, or `VAULTOS_AGENT=NAME` for `<data dir>/agents/NAME.token`. With one enrolled agent neither is needed; `VAULTOS_AGENT=auto` picks the agent named after the calling program |

Use a new absolute data directory for testing. Setting the bridge's data override
does not change the app's directory: both processes need the same setting.

## Install on macOS

The easiest path is the [preview release](https://github.com/KRNL-Studio/vaultos/releases).
VaultOS runs on Apple Silicon Macs (`arm64`) only. The deployment target is
macOS 13+; check the release notes for versions actually tested. Download the ZIP
and matching checksum, and run this in the download directory, substituting the
actual filename:

```sh
shasum -a 256 -c <download-name>.zip.sha256
```

Require `OK` before extraction. A checksum checks integrity, not publisher identity
independently of GitHub. Extract and place the app in the chosen folder without
replacing an existing different installation. A download named `notarized` is
signed and notarized and opens normally; one named `unsigned` is not. If that one
is blocked, the human can use
Apple's [per-app Open Anyway flow](https://support.apple.com/en-us/102445) after
deciding to trust it. Do not disable Gatekeeper or strip quarantine as an
installation shortcut. Managed Macs may prohibit opening it.

To build from source instead, install Rust (rustup fetches the toolchain pinned in
`rust-toolchain.toml`), Node.js 22+ for the build scripts, Git, and the macOS
command-line developer tools. From a chosen parent directory, use a new checkout
name if `vaultos` already exists:

```sh
git clone https://github.com/KRNL-Studio/vaultos.git
cd vaultos
npm run dist:mac        # dist/VaultOS-darwin-<arch>/VaultOS.app, unsigned
```

`npm start` runs a debug build instead. Launching the GUI requires an interactive
desktop session. Creating or unlocking the vault requires the human's password
entry; a new passphrase must be at least 12 characters. No password reset service
exists.

### An 0.2 vault

A vault created by VaultOS 0.2 or earlier opens only to be upgraded: the unlock
screen offers **Upgrade this vault**. The upgrade is one-way and keeps a backup;
never start it, or run `vaultos upgrade`, unless the human asked. Sync from 0.2
does not carry over (see the [sync guide](https://github.com/KRNL-Studio/vaultos/blob/main/docs/SYNC.md)).

## Install on Linux

The release has an x64 tarball; other architectures build from source. The app
needs the system's WebKitGTK 4.1 and, for the tray icon, libayatana-appindicator3.
From a source checkout, with the tarball and its `.sha256` downloaded:

```sh
scripts/install-linux.sh --from /absolute/path/to/<download-name>.tar.gz
```

To build instead, install Rust, Node.js 22+ and the WebKitGTK development packages
(on Debian/Ubuntu: `libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev
libxdo-dev`), then `npm run dist:linux` and `scripts/install-linux.sh`. The
installer is per-user and does not use root. Do not pass `--enable-service` during
routine setup: it installs a systemd user unit that keeps the vault served after
the window closes. Background access on Linux needs `secret-tool` (libsecret) and an
unlocked keyring such as GNOME Keyring.

## Headless (no window)

For a Linux server use `npm run dist:linux-headless` in a checkout on the target
architecture. In `dist`, verify the matching `.tar.gz.sha256` with `sha256sum -c`,
extract `vaultos-headless-<version>-linux-<arch>.tar.gz` and run its
`./install.sh`. Tools default to `~/.local/bin` (`--prefix` for another absolute
binary directory). Use the installed absolute `vaultos-mcp` path. The user
units are initially inactive. Keep the same absolute test data override for
the installer and clients.

Have the human run `vaultos server setup --dry-run` and then
`vaultos server setup` as the service user. Setup checks systemd, linger,
Git and the Tailscale address, creates or reuses the vault, starts and
unlocks the user service, offers installed tools and checks health. An
existing vault needs one password entry and any Secret Key. Creating one
also needs confirmation. On interruption have the human rerun the command.
Only consent to stopping a running service after checking supervised jobs.
Setup collects the owner's code before stopping and restores the service
before waiting for approval. Finishing pairing can require a second stop.
Have the human check `vaultos status --json` after a disconnect.

For requested [encrypted sync](operations.md#optional-sync-and-removal)
use an existing owner's private Git group. The human compares the owner's
code on the server, then compares the server code on the owner, chooses
**agent server** and restricts private projects before approving. Every new
project goes to every device by default. The human checks each local
access review and types the fresh confirmation code or, inside tmux,
screen or Zellij, re-enters the password. This is separate from comparing device
codes. Use `--no-sync` to skip pairing.
Leave auto-sync, unattended unlock and linger to the human. The service
user and host administrators can recover an unattended password. Linger
keeps all of the user's enabled services running after logout. Tool setup
does not authorize these choices or grant project access.

For expressly authorized automation, see the [noninteractive flags](https://github.com/KRNL-Studio/vaultos/blob/main/docs/LINUX-SERVER.md#noninteractive-setup).
Use `--non-interactive --password-stdin` only with a trusted local password
box piping directly to VaultOS. Never handle the password in the agent.
A pending request prints the server code and exits 2. Resume after owner
approval. Keep existing credentials and require review before config changes.

Device access covers all environments in a project. Links need both projects
on that device. Existing agent grants cover Normal only. Update every client
before using either feature. See [environment access](operations.md#selecting-environments-and-using-links).

The tools from the desktop package can also run independently. Keep
`vaultosd` next to `vaultos` or on `PATH`. For manual startup with a new vault,
the human runs the following commands.

```sh
vaultos init
vaultos start
vaultos unlock
vaultos add "Example App" EXAMPLE_API_KEY
vaultos connect codex --project "Example App"
vaultos approve --all   # after checking the displayed agents and projects
```

`vaultos add` creates the project and asks for the value at a hidden prompt (or
reads it from a pipe); the human types or pipes it, never an agent, and never as an
argument. `vaultos init --new-secret-key-file PATH` also requires a Secret Key; then
every command that opens the vault needs `--secret-key-file PATH`, and
`vaultos secret-key kit FILE` writes its Emergency Kit, a printable PDF with the
key, to a new 0600 file. The human can manage projects, keys, agents (including
enrollment and grants) and pending approvals through an unlocked `vaultosd`.
A paired agent server with automatic sync asks an owner desktop to review
eligible changes. Press Enter for the master password and any required
Secret Key instead.
Use `vaultos admin` for several commands with one password and any Secret
Key. Leave the terminal and access confirmations to the human. With no owner,
the CLI opens the vault itself. Password rotation still needs exclusive access.
For a manually started daemon, use `--stop-backend` for that operation, then
`vaultos start` and `vaultos unlock` again. No agent client starts the daemon.
A manual `vaultos start` logs to `vaultosd.log` in the data directory.

After setup, `vaultos status --check` exits
5 for an unlocked owner with sync off and no failure. A halt or sync error
exits 6 even with automatic sync off. Leave sync off unless the human opts in.
For password rotation, stop the unit and have the human run `vaultos rotate-password`
with the same vault and config home. It refreshes the managed credential using
the existing method. Check the result before restarting the unit.
Never enable unattended unlock or its plaintext
`--plaintext-file` alternative as a workaround. Without a TPM, root and the
hosting provider can unlock an unattended vault. Keep only agent-project
secrets there. See the [server guide](../../../docs/LINUX-SERVER.md).

## Connect Claude Code or Codex

Have the human unlock VaultOS and create a project. Use the `vaultos` binary
next to `vaultos-mcp` and `vaultos-agent`. The human runs one command under
the account that runs the coding tool. Choose the line for that tool. On a
paired agent server, the human may approve on their Mac. For local password
authorization supply `--secret-key-file PATH` if required.

```sh
vaultos connect claude --project "Example App"
vaultos connect codex --project "Example App" --project Staging
```

- Repeat `--project` for each existing name or ID. Omit it to configure the
  tool without project access. `--name NAME` changes the default agent name
  (`claude` or `codex`). The tool has one user-level `vaultos` entry.
- Add `--dry-run` for a preview of assignments, backup paths and requests.
  No config, credential or grant changes during the preview. A real run
  backs up each existing config it edits as a private `.vaultos.bak` sibling
  with a numeric suffix if needed. Backups may contain other credentials.
- VaultOS saves `<data dir>/agents/NAME.token` privately (0600). Repeating
  setup reuses it, keeps existing grants and avoids duplicate requests.
  If a token is missing, revoked or mismatched, have the human review and
  explicitly reissue it or pick another name. Never copy tokens between agents.
- From **Projects** or **Settings → Agents**, the human opens **Needs your
  review**. Under **Agent access requests** they select the intended rows and approve
  enrollment and projects together. A new desktop token stays inactive until
  approval. Remote approval can grant enrollment and the displayed projects
  in one decision. With local password authorization on a server or offline,
  the password authorizes enrollment. The human reviews `vaultos requests` and uses
  `vaultos approve ID1 ID2` or `vaultos approve --all`. `vaultos deny ID`
  declines a request. Review the displayed requests and confirm on `/dev/tty`.
  With `--password-stdin`, the CLI requires explicit IDs and prints the
  selection to stderr before applying it. `--all` is interactive only.
  An agent must never approve its own access.
- New agents start with `read,inject` and no folders. For persistent file
  injection, the human also approves the intended folder in **Settings → Agents**
  or with `vaultos agents grant NAME --roots /absolute/project`. This replaces
  the folder list. Leave reveal and wildcard permissions off.

Claude Code uses `~/.claude.json` (`mcpServers.vaultos`) and
`~/.claude/settings.json` (`env`), or both files inside `CLAUDE_CONFIG_DIR`.
Codex uses `config.toml` under `CODEX_HOME` or `~/.codex`
(`[mcp_servers.vaultos]` and `[shell_environment_policy.set]`).
VaultOS preserves symlinks to user-owned config files and folders. The
resolved file and its folder must have no group or other write access.
Backups go beside the resolved file. The limit is 64 MiB for `.claude.json`
and 8 MiB for each other config file.
The tool receives absolute `VAULTOS_DATA_DIR` and `VAULTOS_AGENT_TOKEN_FILE`
paths. Its shell can run `"$VAULTOS_AGENT_CLI" whoami`. Restart the tool
and [verify the connection](#verify-connection). The owner must be unlocked.

To populate a project from a file, have the human run
`vaultos import PROJECT /absolute/project/.env` and confirm the new and
overwritten names on the terminal. See [human imports](operations.md#human-imports)
for the dry-run digest and noninteractive options.

## Manual setup for other clients

1. Have the human open and unlock the app, create a test project and disposable
   key, then use **Settings → Agents** to enroll this client. Start with `read`
   and `inject`, select the intended project, and approve an existing project
   folder. Empty project/folder grants do not mean unrestricted access.
   For commands the owner runs, including supervised jobs, the human must
   also grant `run` and allow the specific command in the approved folder.
   A grant for `inject` alone covers local `vaultos-agent exec`. It does not
   authorize the owner to start a job.
   With the desktop open and unlocked, either CLI can ask the human to review
   enrollment instead:

   ```sh
   vaultos-agent request-enroll NAME --scopes read,inject --projects "Example App" --roots /absolute/project
   ```

   `vaultos agents enroll NAME` accepts the same flags. Review the caller and
   grants in VaultOS, choose Allow, and use Touch ID when prompted. A denial
   or a two-minute timeout leaves the credential unchanged. On approval the
   CLI saves it directly to `<data dir>/agents/NAME.token` (0600) or an
   absolute `--token-file PATH`. Configure the client for that file and
   skip the manual token save in step 2.

   On a paired agent server, use `vaultos-agent --remote --wait 300 request-enroll NAME --scopes read,inject --projects "Example App"` for
   [remote review](operations.md#remote-requests). Leave the CLI running to
   receive the private credential. A timeout cancels enrollment. Do not
   display the token or enter a password on the human's behalf.

   To update existing access the human can run `vaultos agents grant NAME
   --add-project "Example App"` or `--remove-project "Example App"`. Repeat
   these flags to edit more entries. `--projects` replaces the entire list.
   Review `projectNames` and `allProjects` in the result.
2. The token appears once. Have the human save it with an editor into a private
   file outside source control, with parent mode `0700` and file mode `0600`.
   Never put it in chat, shell command arguments/history, or client inline JSON.
   An agent can prepare paths and permissions without reading the token. Lost
   tokens are reissued through the desktop; the previous token stops working.
   Headless alternative for the human: `vaultos agents enroll NAME
   --token-file /absolute/private/NAME.token --projects "Example App" --roots
   /absolute/project` prompts for the master password and writes the token to
   that file without printing it.
3. Add a stdio MCP entry using the client's supported settings or add-server
   command. Preserve all existing entries and inspect only relevant configuration.
   This common JSON shape is an example, not a universal client format:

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

Resolve every placeholder on the target host, including the app's actual location
(on Linux, `~/.local/opt/vaultos-preview/vaultos-mcp` expanded to an absolute
path). `~` and shell variables are not automatically expanded in JSON. If using
custom storage, add the same absolute `VAULTOS_DATA_DIR` as the app. Do not
configure the internal session token as the agent token. The environment token
override is supported, but the private file is preferred.

## Verify connection

Reconnect/restart this client's MCP server, discover its tools, then:

1. Call `whoami` and verify identity, scopes, project IDs, and approved roots.
   If the task needs command execution, check `runCommands` and the `run`
   grant on the intended project. For [supervised jobs](operations.md#supervised-jobs)
   verify that `start_job` and `job_output` are available. Use matching versions
   of the owner and bridge. Check active jobs before restarting an owner.
   `vault_status` reports owner availability and version information; it alone
   does not prove agent authentication.
2. Call `list_projects`, then `list_secrets` for the intended project. Empty lists
   can mean missing grants. Never infer access to another project.
3. Only with an approved folder and an authorized smoke test, inject a disposable, human-approved key to a new
   file inside the approved folder. Example tool arguments (replace placeholders):

```json
{
  "project": "Example App",
  "target_path": "/absolute/project/.env.vaultos-test",
  "format": "dotenv",
  "keys": ["EXAMPLE_API_KEY"],
  "merge": true
}
```

Check returned key names/counts, any `heldForApproval` result, and file
existence/permissions without printing contents. Ensure the output is Git-ignored
before writing it. Report success only when the intended key was written; an
empty export is not success. Remove only the disposable smoke-test file when
finished. For real application setup, inject only the task's requested keys.
