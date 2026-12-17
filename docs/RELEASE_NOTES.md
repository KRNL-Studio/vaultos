VaultOS is a local vault for project credentials with scoped coding-agent access through MCP. Injection writes an approved environment file without returning values in the tool response. This preview runs on **macOS and Linux**.

This is an **evaluation preview**. The macOS downloads named `notarized` are signed with a Developer ID and notarized by Apple, and open like any other app. The downloads named `unsigned`, and the Linux tarball, come from the public release workflow: the macOS ones carry only an ad-hoc integrity signature. Start with synthetic credentials and keep independent backups. VaultOS has not received an independent security audit.

## Downloads

- macOS `arm64` (Apple Silicon) ZIPs with **VaultOS.app**. Intel Macs are not supported from preview.5. Deployment target: macOS 13+. The MCP bridge and CLIs are inside it, in `VaultOS.app/Contents/Helpers`.
- Linux `x64` tarball. Install it per user with `scripts/install-linux.sh --from <tarball>` from a source checkout; it needs the system's WebKitGTK 4.1. See the README.
- Linux `x64` **server** tarball, `vaultos-headless-<version>-linux-x64.tar.gz`, without the desktop app. Extract it, run `./install.sh`, then `vaultos server setup`. See docs/LINUX-SERVER.md.
- Verify the matching `.sha256` before opening. A CycloneDX JSON inventory of the Rust crates is attached for each build. Each archive and inventory also has signed GitHub build provenance: `gh attestation verify <download> --repo KRNL-Studio/vaultos` checks that the release workflow of this repository built it from the tagged source. That provenance covers the `unsigned` ZIPs, the tarballs and the inventories. The `notarized` ZIPs are built and signed on the maintainer's Mac from the same tag, because the signing identity is not in CI: they carry a checksum and Apple's notarization ticket, not GitHub provenance.
- Builds use a separate preview data, Keychain and Secret Service namespace. Nothing installs a login service or imports another vault on its own.

## Before updating to preview.6

**Sync needs a one-time upgrade.** Preview.6 uses sync format 4 and does not sync with earlier versions. While every device still runs the old version, finish syncing, resolve conflicts, pause automatic sync and back up each vault with its sync index. Then update all devices, run `vaultos sync migrate` on one of them and confirm its code on the others. docs/SYNC.md has the steps. Vaults stay in format v4 and need no upgrade.

## New in preview.6

- **Linux servers.** A package without the desktop app, a guided `vaultos server setup`, optional unattended unlock, and health checks with alerts.
- **Owner devices and agent servers.** Owners approve devices and choose which projects each one receives. An agent server syncs its projects and cannot administer access.
- **Approve server changes on your Mac.** A server can ask an owner desktop for a change; review it and confirm with Touch ID or the master password.
- **Faster sync.** Verified pushes notify your other devices over Tailscale. The default polling interval is 30 seconds.
- **Conflict review.** Compare both versions with secrets hidden, then keep either one or both, in the app or with `vaultos sync resolve`.
- **One place to review agents.** `vaultos connect claude` and `vaultos connect codex` set up an agent and request its projects. **Needs your review** collects access requests and pending keys.
- **Project environments and linked keys.** Override values per environment, protect production values, and link one approved value into another project.
- **A fuller CLI.** `vaultos admin` asks for the password once per session. Long-running agent jobs, `.env` imports and `vaultos render --watch` work while the app is running.
- **Activity.** Filter and verify the signed log, including activity from paired devices.

The changelog has the full list.

## New in 0.3

- **Rust throughout.** The app is a Tauri shell around the same pages in the system web view; the agent API, CLIs, MCP bridge and sync are Rust. No Electron, Chromium or Node.js runtime ships.
- **Vault format v4.** Argon2id, an optional Secret Key, per-project keys, separately sealed item metadata and secrets, a whole-file MAC and a signed audit chain.
- **Agents over a private socket.** The app serves agents on a Unix socket that accepts only your user. Point MCP clients at `VaultOS.app/Contents/Helpers/vaultos-mcp`; tool names and schemas are unchanged.
- **Background access** is `VaultOS --service`, installed only by `scripts/install-service-macos.sh` or `scripts/install-linux.sh --enable-service`.
- **Sync format 2**, in the app and the CLI, with keys inside the vault and no `age` binary. A lost or retired device can be removed (`vaultos sync untrust`), and each other device confirms the removal.

## New in preview.5

- **In-app updates on macOS.** Settings → Updates checks this repository's releases once a day (you can turn this off) and notifies you when a new version is out. **Install and restart** installs it only when it carries the VaultOS update signature for that version, then restarts VaultOS locked. This is the first release that can update itself; earlier versions update by hand once.
- **Touch ID after automatic locks.** Screen lock, sleep and idle no longer turn Touch ID unlock off. Only **Lock** asks for the typed password next time.
- **Apple Silicon only.** macOS builds are now `arm64` only; Intel Macs stay on preview.4.
- **Access requests for new projects.** An agent asking for access to a project that does not exist yet now gets your confirmation dialog, which says the project will be created, instead of a silent refusal. Agents refused for a missing scope are told how to ask.

## Fixed in preview.4

- `VAULTOS_AGENT=auto` finds the agent when the calling program is installed under a version number, as Claude's desktop sessions are on Linux: it matches the folders in the program's path as well as its file name.

## New in preview.3

- **Sync from the repository address.** Settings → Sync sets a device up from the address alone and adds another device after you compare a short code on both. `vaultos sync setup`, `pending` and `approve` do the same from a terminal.
- **Agent identity.** One enrolled agent needs no `VAULTOS_AGENT`; `VAULTOS_AGENT=auto` picks the agent named after the calling program.
- `/status` reports `unlocked` as well as `locked`, and the upgrade notes cover services, running agent sessions and helpers that read the old session file.

## Fixed in preview.2

- Setting up sync after upgrading from 0.2 no longer stops at the first push with "Invalid sync index": enrolling sets the earlier version's index aside.
- Two display faults on the home screen: an empty gap under the search field and a focus ring around the heading.

## Upgrading from 0.2

A 0.2 vault opens only to be upgraded, when you choose **Upgrade this vault**. The upgrade is one-way and keeps the old file in `backups/`. Sync from 0.2 (format 1) does not carry over: start a new, empty sync repository. Reinstall an always-on service, and update MCP entries that ran `node .../mcp/server.mjs`. `import-legacy` is not in 0.3. Read docs/RECOVERY.md first.

## Before real credentials

Read SECURITY.md, docs/AGENTS.md, docs/SYNC.md and docs/RECOVERY.md. Agents with filesystem or shell access can read injected files. Optional sync trusts whole devices; it is not a multi-user access-control system.

## Testing

Release automation runs the Rust tests, the desktop flow and service-mode tests, and the packaged app smoke test on **macOS 15 Apple Silicon**, and the Rust tests plus Linux packaging on **Ubuntu**. macOS 13 is the deployment target and has not been separately exercised.
