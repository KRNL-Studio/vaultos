//! `vaultos`: the human's command line. It creates and
//! upgrades vaults, drives `vaultosd` (start, unlock, lock, stop), and runs recovery and
//! admin commands through the running owner or under the owner lock offline. Values
//! are printed only when asked for (`read`, `render`, `otp`, `generate`) and given to a
//! command by `run`; tokens and Secret Keys go to private files.

#[path = "vaultos/conflicts.rs"]
mod conflicts;
#[path = "vaultos/audit.rs"]
mod audit;
#[path = "vaultos/connect.rs"]
mod connect;
#[path = "vaultos/environments.rs"]
mod environments;
#[path = "vaultos/watch.rs"]
mod watch;
use vaultos_cli::project_values;
use vaultos_core::admin::ProjectValues;
use vaultos_core::environments::Lookup;
#[path = "vaultos/health.rs"]
mod health;
#[path = "vaultos/pair.rs"]
mod pair;
#[cfg(unix)]
#[path = "vaultos/password.rs"]
mod password;
#[path = "vaultos/pending.rs"]
mod pending;
#[cfg(target_os = "linux")]
#[path = "vaultos/server.rs"]
mod server;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, ExitCode, Stdio};
use std::time::{Duration, Instant};
use vaultos_cli::{
    emit, list, prepare_private_file, read_stdin, remote, say, unsaved_token, write_token, Access,
    Enroll, Fail, Result,
};
use vaultos_client::Client;
use vaultos_core::admin::{Admin, ProjectChange, Request as AdminRequest};
use vaultos_core::agents::Selection;
use vaultos_core::fs_safe::{self, LockFile};
use vaultos_core::model::HUMAN;
use vaultos_core::refs::{self, SecretRef};
use vaultos_core::store::VAULT_FILE;
use vaultos_core::{Error, KdfParams, SecretKey, SecretString, Store};
use vaultos_sync::Role;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::process::CommandExt;

const VIA: &str = "admin CLI";
/// The largest value `add` reads, as `vaultos-agent add`.
const MAX_VALUE: usize = 65536;

#[derive(Debug, Parser)]
#[command(
    name = "vaultos",
    version,
    about = "VaultOS for the human: create, unlock and manage the vault, and give secrets to your own commands.",
    after_help = "Set VAULTOS_DATA_DIR to use a non-default data directory. Project, item, agent and pending commands can use an unlocked owner. Commands that \
change the vault directly need it to themselves: quit the desktop app, or pass --stop-backend \
to stop vaultosd first."
)]
struct Cli {
    #[command(flatten)]
    remote: remote::Options,
    #[command(flatten)]
    values: project_values::Options,
    /// Read the master password from stdin (rotate-password: the new one on the next line)
    #[arg(long, global = true)]
    password_stdin: bool,
    /// The file holding this vault's Secret Key, when it has one
    #[arg(long, global = true, value_name = "PATH")]
    secret_key_file: Option<PathBuf>,
    /// Stop a running vaultosd before a command that needs the vault to itself
    #[arg(long, global = true)]
    stop_backend: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create a new vault
    Init {
        /// Also require a new Secret Key, written to this file (mode 0600). Without it the
        /// vault cannot be opened: keep a copy offline.
        #[arg(long, value_name = "PATH")]
        new_secret_key_file: Option<PathBuf>,
    },
    /// Upgrade a v3 vault to v4, keeping the password. A backup of the v3 file is made
    /// first; the earlier app cannot open the upgraded vault.
    Upgrade {
        /// Also require a new Secret Key, written to this file (mode 0600)
        #[arg(long, value_name = "PATH")]
        new_secret_key_file: Option<PathBuf>,
    },
    /// Is vaultosd running and unlocked?
    Status {
        /// Stable machine-readable summary instead of the detailed local report
        #[arg(long)]
        json: bool,
        /// Exit 0 healthy, 3 stopped, 4 locked, 5 sync off, 6 sync halted or failing even with auto-sync off
        #[arg(long)]
        check: bool,
        /// Notify VAULTOS_ALERT_URL on state changes only (for the health timer)
        #[arg(long, requires = "check")]
        alert: bool,
    },
    /// Configure the headless Linux user service
    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    Server(server::Command),
    /// Start vaultosd in the background (it starts locked)
    Start,
    /// Unlock the running vaultosd
    Unlock,
    /// Lock the running vaultosd
    Lock,
    /// Stop the running vaultosd
    Stop,
    /// Inspect or stop any agent's jobs through the unlocked owner (requires the password)
    #[command(subcommand)]
    Job(vaultos_cli::JobCommand),
    /// Read and verify activity on this device and the owner's paired devices
    Audit(audit::Args),
    /// List or stop live render watches through the unlocked owner
    #[command(subcommand)]
    Watch(watch::Command),
    /// List projects
    Projects,
    /// Manage named environments and compare keys without showing values
    #[command(subcommand, visible_alias = "environment")]
    Env(environments::EnvironmentCommand),
    /// Approve a link to one value in another project, including current matching environments
    Link {
        project: String,
        key: String,
        source_project: String,
        source_key: String,
        /// Replace or review an existing link. Never overwrites a stored value
        #[arg(long)]
        replace: bool,
    },
    /// Rename a key in place, preserving links
    Rename {
        project: String,
        key: String,
        name: String,
    },
    /// List a project's key names and metadata
    Keys { project: String },
    /// Show one item's metadata without revealing its value
    Show { project: String, key: String },
    /// Show, create, rename or delete a project
    #[command(subcommand)]
    Project(ProjectCommand),
    /// Store a key, creating its project if needed. The value is read from stdin (after the
    /// password's line with --password-stdin), or at a hidden prompt; never an argument
    Add(SetItem),
    /// Replace an existing key's value, using the same input as add
    Edit(SetItem),
    /// Move a key to the Trash
    Remove {
        project: String,
        key: String,
        /// Confirm after reviewing affected links. With --env remove just the override
        #[arg(long)]
        yes: bool,
    },
    /// Import an absolute .env file. Shows new and overwritten key names, never values
    ///
    /// Confirm the listed changes on the terminal. With --password-stdin, saving
    /// requires --expect from a reviewed dry run or an exact --overwrite list.
    Import {
        project: String,
        file: PathBuf,
        /// Preview the keys and get a digest for --expect without saving
        #[arg(long, conflicts_with = "stop_backend")]
        dry_run: bool,
        /// Require exactly these existing keys to be replaced (new keys are also imported)
        #[arg(
            long,
            value_name = "KEY,...",
            value_delimiter = ',',
            conflicts_with_all = ["dry_run", "expect"]
        )]
        overwrite: Vec<String>,
        /// Require the exact file and target reviewed in a dry run
        #[arg(long, value_name = "DIGEST", conflicts_with = "dry_run")]
        expect: Option<String>,
    },
    /// Write a project's keys into an absolute file, replacing it
    Inject {
        project: String,
        file: PathBuf,
        #[arg(default_value = "dotenv", value_parser = ["dotenv", "json", "shell"])]
        format: String,
        /// Require these approved keys (comma-separated or repeated)
        #[arg(long, value_name = "KEYS")]
        keys: Option<Vec<String>>,
    },
    /// Import a 1Password .1pux, Bitwarden .json or CSV export (an absolute path) into a
    /// project, creating it if needed. Attachments and passkeys are not imported
    ImportItems { project: String, file: PathBuf },
    /// Print an item's current one-time code
    Otp { project: String, key: String },
    /// Print the value a reference names: vault://Project/Item, or vault://Project/Item/field
    /// (password, username, email, url, note, otp, or a custom field's label). While the app
    /// owns the vault it asks you to confirm with Touch ID
    Read {
        reference: String,
        /// No newline after the value
        #[arg(short = 'n', long)]
        no_newline: bool,
    },
    /// Fill a template's {{ vault://… }} references, writing it to a new file (mode 0600)
    /// or to stdout
    Render {
        template: PathBuf,
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
        #[command(flatten)]
        watch: watch::Options,
    },
    /// Look for the vault's values in files, in what is staged for the next commit, or in Git
    /// history, using a saved index of keyed hashes (no values are stored). Exits 1 when it
    /// finds any; for a pre-commit hook: vaultos scan --staged
    Scan {
        /// Files or folders (default: the current folder); .git and node_modules are skipped
        paths: Vec<PathBuf>,
        /// What is staged for the next commit
        #[arg(long, conflicts_with_all = ["history", "paths"])]
        staged: bool,
        /// The lines every commit on every branch added
        #[arg(long, conflicts_with = "paths")]
        history: bool,
        /// Rebuild the index from the vault first (do this after adding secrets)
        #[arg(long)]
        update_index: bool,
        /// Name the items found, which needs the vault (Touch ID while the app owns it)
        #[arg(long)]
        names: bool,
    },
    /// Run with a project's approved values and vault:// references from the environment
    /// or env files. Output masking covers values under 4 bytes as whole tokens only
    Run {
        /// Give the command this project's values (keys awaiting approval are left out)
        #[arg(long)]
        project: Option<String>,
        /// Require these approved keys of --project (comma-separated or repeated)
        #[arg(long, requires = "project", value_name = "KEYS")]
        keys: Option<Vec<String>>,
        /// A dotenv file whose values may be vault:// references (repeatable)
        #[arg(long, value_name = "PATH")]
        env_file: Vec<PathBuf>,
        /// Pass the command's output through unmasked
        #[arg(long)]
        no_masking: bool,
        /// The command and its arguments, after --
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<std::ffi::OsString>,
    },
    /// Print a new random password, passphrase or PIN. Nothing is stored or opened
    Generate {
        /// Characters in a random password (8-128), or digits in a PIN (4-32)
        #[arg(long)]
        length: Option<usize>,
        /// A passphrase of this many words (3-20) instead
        #[arg(long, conflicts_with = "pin")]
        words: Option<usize>,
        /// A PIN instead
        #[arg(long)]
        pin: bool,
        /// Letters and digits only
        #[arg(long)]
        no_symbols: bool,
    },
    /// Copy the encrypted vault file into an absolute directory
    Backup { directory: PathBuf },
    /// Enrolled agents
    #[command(subcommand)]
    Agents(AgentsCommand),
    /// Connect Claude Code or Codex and request project access
    Connect(connect::Connect),
    /// Review remote requests on this paired owner device
    #[command(subcommand)]
    Approvals(ApprovalsCommand),
    /// List pending agent enrollments and permanent project access requests
    Requests,
    /// Approve the specified access requests together, or --all
    Approve {
        /// Request IDs from vaultos requests
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        ids: Vec<String>,
        /// Review all pending access requests on the terminal. Cannot be used with --password-stdin
        #[arg(long)]
        all: bool,
    },
    /// Decline one or more access requests without changing existing grants
    Deny {
        #[arg(required = true)]
        ids: Vec<String>,
    },
    /// List keys and access requests waiting for review, or decide on keys
    Pending {
        #[command(subcommand)]
        command: Option<pending::Command>,
    },
    /// The approval relay's token
    #[command(subcommand)]
    Approver(ApproverCommand),
    /// Change the master password and refresh this vault's managed Linux auto-unlock credential
    RotatePassword,
    /// Add, replace or remove the vault's Secret Key
    #[command(subcommand)]
    SecretKey(SecretKeyCommand),
    /// End-to-end encrypted sync through a Git checkout (VAULTOS_SYNC_REPO, or
    /// sync-repository in the data directory)
    #[command(subcommand)]
    Sync(SyncCommand),
    /// The app's SSH agent (turned on in its Settings), for ssh and Git commit signing
    #[command(subcommand)]
    Ssh(SshCommand),
    /// The browser extension's helper, for Chrome, Chromium, Brave, Edge, Arc, Helium and
    /// Vivaldi
    #[command(subcommand)]
    Browser(BrowserCommand),
}

#[derive(Debug, clap::Args)]
struct SetItem {
    project: String,
    key: String,
    #[arg(long)]
    note: Option<String>,
    #[arg(long)]
    provider: Option<String>,
    /// Caught so that a value passed by mistake is refused, never echoed.
    #[arg(hide = true, num_args = 0.., allow_hyphen_values = true)]
    extra: Vec<String>,
}

#[derive(Debug, Subcommand)]
enum ProjectCommand {
    Show {
        project: String,
    },
    Create {
        name: String,
    },
    Rename {
        project: String,
        name: String,
    },
    /// Delete a project and all its items
    Delete {
        project: String,
        /// Confirm deletion of the project and its items
        #[arg(long, required = true)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
enum BrowserCommand {
    /// Register the helper in this user's browsers and show the extension's folder to load
    Install {
        /// Only this browser (repeatable); every one found otherwise
        #[arg(long = "browser", value_name = "NAME")]
        browsers: Vec<String>,
    },
    /// Remove the helper's registration from every browser
    Uninstall,
    /// The browsers found and whether the helper is registered in each
    Status,
}

#[derive(Debug, Subcommand)]
enum SshCommand {
    /// The public keys the app's SSH agent offers (only while the app is unlocked)
    Keys,
    /// The agent's socket, for SSH_AUTH_SOCK or IdentityAgent in ~/.ssh/config
    Socket,
}

#[derive(Debug, Subcommand)]
enum SyncCommand {
    /// Enrol this device: in a new, empty checkout, or in a clone of an existing sync repository
    Init { label: String },
    /// Set this device up from the repository's Git address alone: starts an empty
    /// repository, or joins one other devices already use
    Setup {
        /// The private repository's Git address (no password or token in it)
        url: String,
        label: String,
    },
    /// Pair a new device with an owner, comparing codes and reviewing what it will receive
    Pair(pair::Pair),
    /// Change an approved device's role (owner devices only)
    Role {
        id: String,
        #[arg(value_parser = pair::role, value_name = "owner|agent-server")]
        role: Role,
    },
    /// List pending requests, or owners to verify on a joining device
    Pending,
    /// Verify a device code and stage approval. Exits 2 until delivered with sync push
    Approve {
        /// The device's id, from `sync pending`
        id: String,
        /// The code that device shows (`sync identity`, or Settings → Sync)
        code: String,
        #[arg(long, value_parser = pair::role, default_value = "agent-server")]
        role: Role,
    },
    /// This device's public identity and fingerprint, to compare and trust on the others
    Identity,
    /// Trust another device's identity file (its machines/<id>.json, or `sync identity`
    /// output) once its fingerprint matches. Exits 2 until delivered with sync push
    Trust {
        file: PathBuf,
        /// Enter the code from the other device, not a code from the repository
        #[arg(long)]
        code: String,
        #[arg(long, value_parser = pair::role, default_value = "agent-server")]
        role: Role,
    },
    /// Show or change which devices can read and write a project
    #[command(subcommand)]
    Scope(ScopeCommand),
    /// Upgrade a format 2 or 3 repository, or verify its migration on a peer
    Migrate {
        /// Migration code displayed by the owner who started the upgrade
        #[arg(long)]
        code: Option<String>,
        /// Comma-separated device ids or labels of the reviewed owners
        /// (required with --password-stdin or --non-interactive)
        #[arg(long, value_delimiter = ',', requires = "code")]
        owners: Vec<String>,
        /// Do not prompt for confirmation; requires --owners naming the reviewed owners
        #[arg(long, requires = "code")]
        non_interactive: bool,
    },
    /// The devices this vault trusts, with their ids, and the ones removed from sync
    Devices,
    /// Remove a device from sync (a lost or retired one), or confirm a removal another
    /// device made. Remove it from explicit project lists first
    Untrust {
        /// The device's id, from `sync devices`
        id: String,
    },
    /// Acknowledge discarded access changes for a device id or project tag
    Dismiss { target: String },
    /// Cancel an undelivered pending access change and clean up its staging checkout
    Cancel,
    /// Fetch, then report one state for the whole; exits 2 unless IN_SYNC
    Status,
    /// Encrypt, commit and push this device's changes; exits 2 unless delivered
    Push,
    /// Fetch and merge; concurrent edits stop the merge until accepted
    Pull,
    /// What a pull would change, by project and key name (never values)
    Plan,
    /// Fetch and compare conflicting versions without showing secret values
    Conflicts {
        /// Print a structured review with its digest and per-item IDs
        #[arg(long)]
        json: bool,
    },
    /// Choose versions, confirm the whole set, save and sync
    Resolve(conflicts::Resolve),
    /// Fetch and merge, resolving concurrent edits by revision (back up first)
    AcceptConflicts,
    /// Ask the running vaultosd to sync now, the way autosync would (this also clears a
    /// halt); exits 2 unless it succeeded
    Now,
    /// Turn autosync in vaultosd on or off (it is off until turned on)
    Auto {
        #[arg(value_parser = ["on", "off"])]
        state: String,
        /// Seconds between rounds, 30 to 86400 (default 30)
        #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(30..=86_400))]
        interval: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum ScopeCommand {
    /// List verified project names or opaque tags, membership and pending rotations
    List,
    /// Show the project's policy in this checkout
    Show { project: String },
    /// Re-encrypt this project's synced files and push the new policy
    Set {
        project: String,
        /// Comma-separated paired device ids or labels, or all
        #[arg(long, value_delimiter = ',', required = true)]
        devices: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AgentsCommand {
    List,
    /// Enroll an agent or reissue its token. A running desktop asks for approval.
    #[command(alias = "enrol")]
    Enroll(Enroll),
    /// Change an agent's scopes or grants
    Grant {
        name: String,
        #[arg(long, value_name = "A,B")]
        scopes: Option<String>,
        #[command(flatten)]
        access: Access,
        /// Add one project by name or ID, keeping the others (repeatable)
        #[arg(long = "add-project", value_name = "P", conflicts_with_all = ["projects", "all_projects", "no_projects"])]
        add_projects: Vec<String>,
        /// Remove one project by name or ID, keeping the others (repeatable)
        #[arg(long = "remove-project", value_name = "P", conflicts_with_all = ["projects", "all_projects", "no_projects"])]
        remove_projects: Vec<String>,
        /// Replace the environments granted for one project (repeatable). Include normal to allow fallback
        #[arg(long, value_name = "PROJECT=normal,dev")]
        environments: Vec<String>,
        /// Remove every project grant
        #[arg(long, conflicts_with = "projects")]
        no_projects: bool,
        /// Remove every folder grant
        #[arg(long)]
        no_roots: bool,
        /// With the run scope: a command it may run with secrets, a program and optionally
        /// its first arguments ("npm test"). Repeat it; the list replaces the current one
        #[arg(long = "run-command", value_name = "COMMAND")]
        run_commands: Vec<String>,
        /// Remove every allowed command
        #[arg(long, conflicts_with = "run_commands")]
        no_run_commands: bool,
    },
    Revoke {
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum ApprovalsCommand {
    /// List waiting requests with their verified device and exact changes
    List,
    /// Approve by the full ID from approvals list. A command always runs once
    Approve {
        id: String,
        #[arg(long = "for", default_value = "once", value_parser = ["once","1h","hour","until-revoked"])]
        choice: String,
    },
    /// Deny by the full ID from approvals list
    Deny { id: String },
}

#[derive(Debug, Subcommand)]
enum ApproverCommand {
    /// Issue a new relay token and write it to a private file
    Set {
        #[arg(long, value_name = "PATH", required = true)]
        token_file: PathBuf,
    },
    Clear,
    Status,
}

#[derive(Debug, Subcommand)]
enum SecretKeyCommand {
    /// Generate a new Secret Key (replacing any current one) and write it to a private file
    Set {
        #[arg(long, value_name = "PATH", required = true)]
        new_secret_key_file: PathBuf,
    },
    /// Stop requiring a Secret Key
    Remove,
    /// Write the Emergency Kit, a printable PDF with the vault's Secret Key, to a new file
    Kit {
        #[arg(value_name = "PATH")]
        file: PathBuf,
    },
}

struct Ctx {
    remote: remote::Options,
    lookup: Lookup,
    data_dir: PathBuf,
    password_stdin: bool,
    secret_key_file: Option<PathBuf>,
    // Only a follower spans repeated owner connections. Keep its credentials
    // in memory for this command, still authenticating each fresh read.
    follow_key: Option<std::sync::OnceLock<Option<SecretKey>>>,
    stop_backend: bool,
}

enum AdminOwner {
    Direct(LockFile),
    Running {
        client: Client,
        secret_key: bool,
        desktop_enrollment: bool,
    },
}

/// A vault this process has to itself, unlocked.
struct Open {
    store: Store,
    password: SecretString,
    secret_key: Option<SecretKey>,
    _owner: LockFile,
}

impl Drop for Open {
    fn drop(&mut self) {
        self.store.lock();
    }
}

fn prompt(label: &str) -> Result<SecretString> {
    #[cfg(unix)]
    let _tty = password::hide_input()
        .map_err(|_| Fail::new("cannot read the password from the terminal"))?;
    rpassword::prompt_password(label)
        .map(SecretString::new)
        .map_err(|_| Fail::new("cannot read the password from the terminal"))
}

/// Writes a new Secret Key to a file that must not exist yet, so a key belonging to another
/// vault is never overwritten.
fn write_secret_key(file: &Path, key: &SecretKey) -> Result<()> {
    let mut text = Zeroizing::new(key.display().expose().as_bytes().to_vec());
    text.push(b'\n');
    write_new_private(file, "--new-secret-key-file", "Secret Key file", &text)
}

/// Writes `bytes` to `file`, which must not exist yet, readable only by this user.
fn write_new_private(file: &Path, flag: &str, what: &str, bytes: &[u8]) -> Result<()> {
    prepare_private_file(file, flag)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(file).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Fail::new(format!("The {what} already exists; choose a new path"))
        } else {
            Fail::new(format!("cannot create the {what}"))
        }
    })?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    if written.is_err() {
        let _ = std::fs::remove_file(file);
        return Err(Fail::new(format!("cannot write the {what}")));
    }
    if let Some(dir) = file.parent() {
        fs_safe::sync_dir(dir)?;
    }
    Ok(())
}

/// Runs `f` with a new Secret Key already safe in `file`; if `f` fails before the vault
/// could need the key, the file is removed again.
fn with_new_secret_key<R>(
    file: Option<&Path>,
    f: impl FnOnce(Option<&SecretKey>) -> std::result::Result<R, Error>,
) -> Result<(R, Option<Value>)> {
    let Some(file) = file else {
        return Ok((f(None)?, None));
    };
    let key = SecretKey::generate();
    write_secret_key(file, &key)?;
    match f(Some(&key)) {
        Ok(r) => Ok((
            r,
            Some(json!({
                "secretKeyFile": file,
                "secretKeyId": key.id(),
                "note": "Keep a copy of the Secret Key offline: the vault cannot be opened without it.",
            })),
        )),
        Err(e) => {
            if !matches!(e, Error::Unconfirmed(_)) {
                let _ = std::fs::remove_file(file);
            }
            Err(e.into())
        }
    }
}

/// Records a change that has already been saved; failing to record it does not undo it.
fn audited(store: &mut Store, action: &str) -> bool {
    store.audit(action, &format!("via {VIA}"), HUMAN).is_ok()
}

fn warnings(audited: bool) -> Vec<&'static str> {
    if audited {
        Vec::new()
    } else {
        vec!["The change was saved, but the audit event could not be written."]
    }
}

fn merge(mut base: Value, extra: Option<Value>) -> Value {
    if let (Some(b), Some(Value::Object(e))) = (base.as_object_mut(), extra) {
        b.extend(e);
    }
    base
}

impl Ctx {
    fn owner_client(&self) -> Client {
        Client::with_token(self.data_dir.clone(), None)
    }

    /// The master password (and, for `count == 2`, the new one).
    fn passwords(&self, count: usize, confirm_new: bool) -> Result<Vec<SecretString>> {
        if self.password_stdin {
            let input = read_stdin(8192, "Password input too long")?;
            let lines: Vec<&str> = input
                .split('\n')
                .map(|l| l.trim_end_matches('\r'))
                .collect();
            if lines.len() < count || lines[..count].iter().any(|l| l.is_empty()) {
                return Err(Fail::new(format!(
                    "Expected {count} password line(s) on stdin"
                )));
            }
            return Ok(lines[..count]
                .iter()
                .map(|l| SecretString::new(*l))
                .collect());
        }
        let mut out = Vec::new();
        if count == 2 || !confirm_new {
            out.push(prompt("Master password: ")?);
        }
        if count == 2 || confirm_new {
            let next = prompt("New master password: ")?;
            if prompt("Confirm new password: ")?.expose() != next.expose() {
                return Err(Fail::new("The new passwords do not match"));
            }
            out.push(next);
        }
        Ok(out)
    }

    /// What `add` reads before opening the vault: with `--password-stdin`, the password's
    /// line and then the value; else a value piped on stdin. `None` for the value means
    /// stdin is a terminal, so it is asked for at a hidden prompt once the vault is open.
    fn add_input(&self) -> Result<(Option<SecretString>, Option<SecretString>)> {
        fn one_line_off(s: &str) -> &str {
            let s = s.strip_suffix('\n').unwrap_or(s);
            s.strip_suffix('\r').unwrap_or(s)
        }
        if self.password_stdin {
            let input = read_stdin(MAX_VALUE + 8192, "Input too long")?;
            let Some((password, rest)) = input.split_once('\n') else {
                return Err(Fail::usage(
                    "Expected the password's line, then the value, on stdin",
                ));
            };
            let password = password.trim_end_matches('\r');
            if password.is_empty() {
                return Err(Fail::usage("Expected the password's line on stdin"));
            }
            return Ok((
                Some(SecretString::new(password)),
                Some(SecretString::new(one_line_off(rest))),
            ));
        }
        if std::io::stdin().is_terminal() {
            return Ok((None, None));
        }
        let input = read_stdin(MAX_VALUE, "Value is too large")?;
        Ok((None, Some(SecretString::new(one_line_off(&input)))))
    }

    /// The vault's Secret Key, from `--secret-key-file` or a prompt, when it has one.
    fn secret_key(&self, store: &Store) -> Result<Option<SecretKey>> {
        // A v3 vault has no Secret Key; unlocking it asks for the upgrade.
        let required = self.secret_key_file.is_none()
            && store.file_version()? >= 4
            && store.secret_key_id()?.is_some();
        self.read_secret_key(required)
    }

    fn read_secret_key(&self, required: bool) -> Result<Option<SecretKey>> {
        let Some(cache) = &self.follow_key else {
            return self.load_secret_key(required);
        };
        if let Some(key) = cache.get() {
            return Ok(key.clone());
        }
        let key = self.load_secret_key(required)?;
        Ok(cache.get_or_init(|| key).clone())
    }

    fn load_secret_key(&self, required: bool) -> Result<Option<SecretKey>> {
        if let Some(file) = &self.secret_key_file {
            let bytes = zeroize::Zeroizing::new(fs_safe::read_regular(file, 256)?);
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| Fail::new("The Secret Key file is not text"))?;
            return Ok(Some(SecretKey::parse(text.trim())?));
        }
        if !required {
            return Ok(None);
        }
        if self.password_stdin {
            return Err(Fail::usage(
                "This vault uses a Secret Key; pass --secret-key-file PATH",
            ));
        }
        let typed = prompt("Secret Key: ")?;
        Ok(Some(SecretKey::parse(typed.expose().trim())?))
    }

    /// `admin.js` `own`: the owner lock, after stopping vaultosd when asked to.
    fn own(&self) -> Result<LockFile> {
        match fs_safe::claim(&self.data_dir, "owner.lock") {
            Ok(l) => return Ok(l),
            Err(Error::Busy) => {}
            Err(e) => return Err(e.into()),
        }
        if !self.stop_backend {
            return Err(Fail::new(
                "VaultOS is running. Quit the desktop app, or pass --stop-backend to stop vaultosd, then retry",
            ));
        }
        let client = self.owner_client();
        if client.live(Duration::from_millis(1500)).is_some() {
            let _ = client.owner("POST", "/shutdown", None);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match fs_safe::claim(&self.data_dir, "owner.lock") {
                Ok(l) => return Ok(l),
                Err(Error::Busy) => std::thread::sleep(Duration::from_millis(200)),
                Err(e) => return Err(e.into()),
            }
        }
        Err(Fail::new(
            "The running VaultOS owner did not stop; quit the desktop app and retry",
        ))
    }

    fn store(&self) -> Result<Store> {
        let store = Store::new(&self.data_dir)?;
        if !store.exists() {
            return Err(Fail::new("No vault exists in this data directory"));
        }
        Ok(store)
    }

    fn open(&self) -> Result<Open> {
        self.open_with_password(None)
    }

    fn open_with_password(&self, password: Option<SecretString>) -> Result<Open> {
        let store = self.store()?;
        let owner = self.own()?;
        let mut open = self.unlock_owned(store, owner, password)?;
        let _ = open.store.purge_expired_trash(HUMAN);
        Ok(open)
    }

    /// Decide once, before sending any credentials or changes. Never replay a
    /// request locally if the owner disconnects or refuses it.
    fn admin_owner(&self) -> Result<AdminOwner> {
        fs_safe::private_dir(&self.data_dir)?;
        if self.stop_backend {
            return Ok(AdminOwner::Direct(self.own()?));
        }
        match fs_safe::claim(&self.data_dir, "owner.lock") {
            Ok(lock) => Ok(AdminOwner::Direct(lock)),
            Err(Error::Busy) => {
                let client = self.owner_client();
                let info = if self.remote.remote {
                    client
                        .owner_within("GET", "/human/admin", None, remote::STATUS_TIMEOUT)
                        .map_err(|e| remote::unavailable(&e.message))?
                } else {
                    client.owner("GET", "/human/admin", None)?
                };
                Ok(AdminOwner::Running {
                    client,
                    secret_key: info["secretKeyRequired"] == true,
                    desktop_enrollment: info["desktopEnrollment"] == true,
                })
            }
            Err(e) => Err(e.into()),
        }
    }

    fn remote<'a>(&self, owner: &'a AdminOwner) -> Result<Option<remote::Wait<'a>>> {
        if self.password_stdin || self.stop_backend {
            return Ok(None);
        }
        let client = match owner {
            AdminOwner::Running {
                desktop_enrollment: true,
                ..
            } if !self.remote.remote => return Ok(None),
            AdminOwner::Running { client, .. } => Some(client),
            AdminOwner::Direct(_) => None,
        };
        self.remote.prepare(client)
    }

    fn admin(&self, command: Admin) -> Result<()> {
        let owner = self.admin_owner()?;
        if command.changes_store() && !matches!(command, Admin::Deny { .. }) {
            emit(&self.execute(owner, None, || Ok(command))?)
        } else {
            emit(&self.with_admin(owner, None, |send| send(command))?)
        }
    }

    fn approvals(&self, cmd: ApprovalsCommand) -> Result<()> {
        let owner = self.admin_owner()?;
        if matches!(owner, AdminOwner::Direct(_)) {
            return Err(Fail::new(
                "Remote approvals require a running, unlocked owner device",
            ));
        }
        let (id, choice) = match cmd {
            ApprovalsCommand::List => {
                return emit(&self.with_admin(owner, None, |send| send(Admin::RemoteApprovals))?)
            }
            ApprovalsCommand::Approve { id, choice } => (
                id,
                if choice == "1h" {
                    "hour".to_owned()
                } else {
                    choice
                },
            ),
            ApprovalsCommand::Deny { id } => (id, "deny".to_owned()),
        };
        emit(&self.with_admin(owner, None, |send| {
            let reviews = send(Admin::RemoteApprovals)?;
            let review = reviews
                .as_array()
                .and_then(|items| items.iter().find(|item| item["id"] == id))
                .ok_or_else(|| {
                    Fail::new("No waiting request with that ID. Run vaultos approvals list.")
                })?;
            if review["access"] != true && !matches!(choice.as_str(), "once" | "deny") {
                return Err(Fail::usage("An admin command can only be approved once"));
            }
            let question =
                if review["description"]["command"] == "approve-requests" && choice == "once" {
                    "Grant all listed access until revoked?".to_owned()
                } else {
                    format!("Send this decision ({choice})?")
                };
            self.confirm_review(review, &question)?;
            send(Admin::DecideRemote { id, choice })
        })?)
    }

    fn execute(
        &self,
        owner: AdminOwner,
        password: Option<SecretString>,
        build: impl FnOnce() -> Result<Admin>,
    ) -> Result<Value> {
        if let Some(wait) = self.remote(&owner)? {
            let command = build()?;
            if let Some(reply) = wait.command(&command, None)? {
                return Ok(reply);
            }
            return self.with_admin(owner, password, |send| send(command));
        }
        self.with_admin(owner, password, |send| send(build()?))
    }

    /// Ask for credentials once for preview and commit. The owner verifies
    /// each POST independently.
    fn with_admin(
        &self,
        owner: AdminOwner,
        password: Option<SecretString>,
        operation: impl FnOnce(&mut dyn FnMut(Admin) -> Result<Value>) -> Result<Value>,
    ) -> Result<Value> {
        match owner {
            AdminOwner::Direct(lock) => {
                let mut open = self.unlock_owned(self.store()?, lock, password)?;
                let mut first = true;
                operation(&mut |command| {
                    // Reading evidence must never trigger a save or reset a damaged log.
                    if let Admin::Activity(query) = command {
                        return Ok(json!(vaultos_sync::activity::read(&open.store, &query)?));
                    }
                    // Preserve the usual human-unlock cleanup, except for previews.
                    if first
                        && !matches!(
                            &command,
                            Admin::Connect { dry_run: true, .. }
                                | Admin::Pending
                                | Admin::Reviews
                                | Admin::ImportEnv { expect: None, .. }
                                | Admin::ProjectValues(ProjectValues::RemoveEnvironment {
                                    expect: None,
                                    ..
                                })
                        )
                    {
                        let _ = open.store.purge_expired_trash(HUMAN);
                    }
                    first = false;
                    Ok(command.execute(&mut open.store)?)
                })
            }
            AdminOwner::Running {
                client, secret_key, ..
            } => {
                let password = match password {
                    Some(p) => p,
                    None => self.passwords(1, false)?.remove(0),
                };
                let key = self
                    .read_secret_key(secret_key)?
                    .map(|k| k.display())
                    .unwrap_or_default();
                operation(&mut |command| {
                    let request = AdminRequest {
                        password: password.clone(),
                        secret_key: key.clone(),
                        command,
                    };
                    let mut body = json!(request);
                    let reply = client.owner("POST", "/human/admin", Some(&body));
                    vaultos_core::secret::scrub_json(&mut body);
                    Ok(reply?)
                })
            }
        }
    }

    /// Callers must check the explicit selection before a noninteractive review.
    /// Keep both the interactive question and its answer on the controlling
    /// terminal, even when a parent redirects stdin, stdout or stderr.
    fn confirm_review(&self, details: &impl serde::Serialize, question: &str) -> Result<()> {
        let details = serde_json::to_string_pretty(details)
            .map_err(|_| Fail::new("Cannot encode the review"))?;
        self.confirm_summary(&details, question)
    }

    fn confirm_summary(&self, details: &str, question: &str) -> Result<()> {
        let display_error = |_| Fail::new("Cannot display the review");
        if self.password_stdin {
            return writeln!(std::io::stderr().lock(), "{details}").map_err(display_error);
        }
        let mut tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| Fail::new("Cannot open the terminal for confirmation"))?;
        write!(tty, "{details}\n{question} [y/N] ")
            .and_then(|()| tty.flush())
            .map_err(display_error)?;
        let mut answer = String::new();
        BufReader::new(tty)
            .read_line(&mut answer)
            .map_err(|_| Fail::new("Cannot read confirmation from the terminal"))?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Err(Fail::new("Canceled. Nothing changed."));
        }
        Ok(())
    }

    fn import_env(
        &self,
        project: String,
        file: &Path,
        dry_run: bool,
        mut overwrite: Vec<String>,
        expect: Option<String>,
    ) -> Result<()> {
        #[derive(serde::Deserialize, serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Review {
            project: String,
            #[serde(default, skip_serializing_if = "Option::is_none")]
            environment: Option<String>,
            created_project: bool,
            new_keys: Vec<String>,
            overwritten_keys: Vec<String>,
            #[serde(skip_serializing)]
            digest: String,
        }

        if !file.is_absolute() {
            return Err(Fail::usage("Specify an absolute file path"));
        }
        let contents = vaultos_core::env::read_import(file)?;
        let owner = self.admin_owner()?;
        if !dry_run {
            if let Some(wait) = self.remote(&owner)? {
                let command = Admin::ImportEnv {
                    project: project.clone(),
                    contents: contents.clone(),
                    expect: expect.clone(),
                };
                if let Some(reply) =
                    wait.command(&command, (!overwrite.is_empty()).then_some(&overwrite))?
                {
                    return emit(&reply);
                }
            }
        }
        let result = self.with_admin(owner, None, |send| {
            let preview = send(Admin::ImportEnv {
                environment: self.lookup.environment.clone(),
                project: project.clone(),
                contents: contents.clone(),
                expect: None,
            })?;
            if dry_run {
                return Ok(preview);
            }
            if self.password_stdin && overwrite.is_empty() && expect.is_none() {
                emit(&preview)?;
                return Err(Fail::usage(
                    "Nothing imported. With --password-stdin, use --expect DIGEST from a dry run or --overwrite KEY,... for the exact replacements.",
                ));
            }
            let review: Review = serde_json::from_value(preview)
                .map_err(|_| Fail::new("Invalid import review from the owner"))?;
            if expect.is_some_and(|digest| digest != review.digest) {
                return Err(Fail::new(
                    "The file or target differs from --expect. Review the import again.",
                ));
            }
            if !overwrite.is_empty() {
                let mut actual = review.overwritten_keys.clone();
                actual.sort_unstable();
                overwrite.sort_unstable();
                if overwrite != actual {
                    return Err(Fail::new(
                        "Nothing imported. --overwrite must match overwrittenKeys exactly. Check with --dry-run.",
                    ));
                }
            }
            self.confirm_review(&review, "Import these keys?")?;
            // Never reopen the path after review. The owner rechecks this
            // snapshot against the current project under its store lock.
            send(Admin::ImportEnv {
                environment: self.lookup.environment.clone(),
                project,
                contents,
                expect: Some(review.digest),
            })
        })?;
        emit(&result)
    }

    fn set_item(&self, item: SetItem, edit: bool) -> Result<()> {
        let SetItem {
            project,
            key,
            note,
            provider,
            extra,
        } = item;
        if !extra.is_empty() {
            return Err(Fail::usage(
                "The value is read from stdin or a hidden prompt; never pass it as an argument",
            ));
        }
        let (password, value) = self.add_input()?;
        emit(&self.execute(self.admin_owner()?, password, || {
            let value = match value {
                Some(v) => v,
                None => prompt("Value: ")?,
            };
            if value.is_empty() {
                return Err(Fail::usage("No value was received"));
            }
            Ok(Admin::Set {
                environment: self.lookup.environment.clone(),
                project,
                key,
                value,
                note,
                provider,
                edit,
            })
        })?)
    }

    fn unlock_owned(
        &self,
        mut store: Store,
        owner: LockFile,
        password: Option<SecretString>,
    ) -> Result<Open> {
        let password = match password {
            Some(p) => p,
            None => self.passwords(1, false)?.remove(0),
        };
        let secret_key = self.secret_key(&store)?;
        store.unlock(&password, secret_key.as_ref())?;
        Ok(Open {
            store,
            password,
            secret_key,
            _owner: owner,
        })
    }

    fn start(&self) -> Result<()> {
        let client = self.owner_client();
        if let Some((s, _)) = client.live(Duration::from_millis(1500)) {
            return emit(&json!({ "running": true, "started": false, "pid": s.pid }));
        }
        let sibling = std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|d| d.join("vaultosd")))
            .filter(|p| p.is_file());
        // Its messages (no secrets) go to a private log, so a failed start can say why.
        fs_safe::private_dir(&self.data_dir)?;
        let log_path = self.data_dir.join("vaultosd.log");
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let log = opts
            .open(&log_path)
            .map_err(|_| Fail::new("cannot create vaultosd.log"))?;
        let mut cmd = Process::new(sibling.unwrap_or_else(|| PathBuf::from("vaultosd")));
        cmd.arg("--data-dir")
            .arg(&self.data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log);
        // Its own process group, so ^C here does not stop it.
        #[cfg(unix)]
        cmd.process_group(0);
        let mut child = cmd.spawn().map_err(|_| {
            Fail::new("cannot start vaultosd; is it installed next to vaultos or on PATH?")
        })?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some((s, _)) = client.live(Duration::from_millis(500)) {
                return emit(&json!({ "running": true, "started": true, "pid": s.pid }));
            }
            if let Ok(Some(status)) = child.try_wait() {
                let said = fs_safe::read_regular(&log_path, 64 * 1024)
                    .ok()
                    .and_then(|b| {
                        String::from_utf8_lossy(&b)
                            .lines()
                            .rev()
                            .find(|l| !l.trim().is_empty())
                            .map(str::to_owned)
                    })
                    .unwrap_or_else(|| format!("vaultosd exited ({status})"));
                return Err(Fail::new(said));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(Fail::new(format!(
            "vaultosd did not answer; see {}",
            log_path.display()
        )))
    }

    fn unlock(&self) -> Result<()> {
        let client = self.owner_client();
        let status = client.status();
        if status["running"] != json!(true) {
            return Err(Fail {
                message: "vaultosd is not running. Start it with `vaultos start`".into(),
                code: 3,
            });
        }
        if status["unlocked"] == json!(true) {
            return emit(&json!({ "ok": true, "locked": false }));
        }
        let store = self.store()?;
        let password = self.passwords(1, false)?.remove(0);
        let secret_key = self.secret_key(&store)?;
        let mut body = json!({ "password": password.expose() });
        if let Some(k) = &secret_key {
            body["secretKey"] = json!(k.display().expose());
        }
        let reply = client.owner("POST", "/unlock", Some(&body));
        if let Some(o) = body.as_object_mut() {
            for v in o.values_mut() {
                if let Value::String(s) = v {
                    zeroize::Zeroize::zeroize(s);
                }
            }
        }
        emit(&reply?)
    }

    fn owner_route(&self, route: &str) -> Result<()> {
        emit(&self.owner_client().owner("POST", route, None)?)
    }

    /// Asks vaultosd to stop and waits until it has released the vault.
    fn stop(&self) -> Result<()> {
        let client = self.owner_client();
        client.owner("POST", "/shutdown", None)?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if client.live(Duration::from_millis(500)).is_none() {
                return emit(&json!({ "ok": true, "stopped": true }));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(Fail::new("vaultosd did not stop in time"))
    }

    fn status(&self) -> Result<()> {
        let client = self.owner_client();
        let mut status = client.status();
        let store = Store::new(&self.data_dir)?;
        if let Some(o) = status.as_object_mut() {
            // The owner sees autosync's full status, its error and peer problems included.
            if o.get("running") == Some(&json!(true)) {
                if let Ok(full) = client.owner("GET", "/status", None) {
                    if let Some(sync) = full.get("sync") {
                        o.insert("sync".into(), sync.clone());
                    }
                }
            }
            o.insert("dataDir".into(), json!(self.data_dir));
            o.insert("vault".into(), json!(store.exists()));
            if store.exists() {
                let version = store.file_version()?;
                o.insert("fileVersion".into(), json!(version));
                if version >= 4 {
                    o.insert("secretKey".into(), json!(store.secret_key_id()?.is_some()));
                } else {
                    o.insert("needsUpgrade".into(), json!(true));
                }
            }
        }
        emit(&status)
    }

    fn init(&self, new_secret_key_file: Option<&Path>) -> Result<()> {
        let mut store = Store::new(&self.data_dir)?;
        if store.exists() {
            return Err(Fail::new("A vault already exists in this data directory"));
        }
        let _owner = self.own()?;
        let password = self.passwords(1, true)?.remove(0);
        let ((), key) = with_new_secret_key(new_secret_key_file, |k| {
            store.create(&password, k, KdfParams::DEFAULT)
        })?;
        store.lock();
        emit(&merge(
            json!({ "created": true, "dataDir": self.data_dir, "formatVersion": 4 }),
            key,
        ))
    }

    fn upgrade(&self, new_secret_key_file: Option<&Path>) -> Result<()> {
        self.store()?;
        let _owner = self.own()?;
        let password = self.passwords(1, false)?.remove(0);
        let (done, key) = with_new_secret_key(new_secret_key_file, |k| {
            vaultos_core::upgrade::upgrade(&self.data_dir, &password, k, KdfParams::DEFAULT)
        })?;
        emit(&merge(
            json!({
                "upgraded": true,
                "formatVersion": 4,
                "backup": done.backup,
                "projects": done.projects,
                "items": done.items,
                "history": done.history,
                "note": "The earlier app cannot open this vault; the backup is the untouched v3 file.",
            }),
            key,
        ))
    }

    fn backup(&self, target: &Path) -> Result<()> {
        if !target.is_absolute() {
            return Err(Fail::usage("Specify an absolute backup directory"));
        }
        let store = self.store()?;
        let dir = store.data_dir();
        let optional = |name: &str, max: u64| -> Result<Option<(String, Vec<u8>)>> {
            let file = dir.join(name);
            if file.exists() {
                Ok(Some((name.to_owned(), fs_safe::read_regular(&file, max)?)))
            } else {
                Ok(None)
            }
        };
        // Read in this order while sync or agents may still write. The sync index before the
        // vault: an index older than the vault only re-checks records, one newer would make a
        // merge base of a version the copied vault never had. The audit log after it, under
        // its lock, so it holds every entry the copied vault records. Nothing is written
        // until all three are read.
        let index = optional(vaultos_sync::INDEX_FILE, fs_safe::MAX_VAULT_BYTES)?;
        let vault = fs_safe::read_regular(&dir.join(VAULT_FILE), fs_safe::MAX_VAULT_BYTES)?;
        let log = {
            let _lock = vaultos_core::audit::lock(dir)?;
            optional(
                vaultos_core::audit::FILE,
                vaultos_core::audit::MAX_LOG_BYTES,
            )?
        };
        fs_safe::private_dir(target)?;
        fs_safe::atomic_write(&target.join(VAULT_FILE), &vault)?;
        for (name, bytes) in index.into_iter().chain(log) {
            fs_safe::atomic_write(&target.join(name), &bytes)?;
        }
        vaultos_sync::activity::backup(dir, target)?;
        say("Encrypted vault, audit log, sync index and received activity backed up. Restoring needs the password and Secret Key. Agent tokens and machine credentials were not copied.")
    }

    fn rotate_password(&self) -> Result<()> {
        // Restore the signal mask after discarding any failed staging, recording
        // the audit entry and releasing both locks, even on an early return.
        #[cfg(target_os = "linux")]
        let mut signals = server::DeferredSignals::default();
        let mut store = self.store()?;
        let _owner = self.own()?;
        let pw = self.passwords(2, true)?;
        if pw[0].expose() == pw[1].expose() {
            return Err(Fail::new(
                "The new password must differ from the current one",
            ));
        }
        let secret_key = self.secret_key(&store)?;
        store.unlock(&pw[0], secret_key.as_ref())?;
        let change = store.prepare_password_change(&pw[0], &pw[1], secret_key.as_ref())?;
        #[cfg(target_os = "linux")]
        let rotation = server::prepare_rotation(self, &pw[1], secret_key.is_some(), &mut signals)?;
        let changed = change.commit();
        // An unconfirmed directory flush still leaves the NEW vault in place.
        #[cfg(target_os = "linux")]
        let refreshed = match rotation {
            Some(update) if matches!(&changed, Ok(()) | Err(Error::Unconfirmed(_))) => {
                update.commit().map(|()| true)
            }
            _ => Ok(false),
        };
        let audited = changed.is_ok() && audited(&mut store, "rotate_master_password");
        store.lock();
        let note = "Unlock VaultOS again with the new password.";
        #[cfg(target_os = "linux")]
        let note = if refreshed? {
            "Updated the saved auto-unlock credential. Start the service with `systemctl --user start vaultosd.service`."
        } else {
            note
        };
        changed?;
        emit(&json!({
            "ok": true,
            "note": note,
            "warnings": warnings(audited),
        }))
    }
}

/// An omitted dimension keeps the current grant. Resolve it only under the store lock.
fn selection(values: &[String], all: bool, none: bool, usage: &str) -> Result<Option<Selection>> {
    match (all, !values.is_empty() || none) {
        (true, true) => Err(Fail::usage(usage)),
        (true, false) => Ok(Some(Selection::All)),
        (false, true) => Ok(Some(Selection::Only(list(values)))),
        (false, false) => Ok(None),
    }
}

fn agents(ctx: &Ctx, cmd: AgentsCommand) -> Result<()> {
    match cmd {
        AgentsCommand::List => ctx.admin(Admin::Agents),
        AgentsCommand::Enroll(enroll) => enroll_agent(ctx, enroll),
        AgentsCommand::Grant {
            name,
            scopes,
            access,
            add_projects,
            remove_projects,
            environments,
            no_projects,
            no_roots,
            run_commands,
            no_run_commands,
        } => {
            let scopes = scopes.map(|s| list(&[s]));
            let projects = if add_projects.is_empty() && remove_projects.is_empty() {
                selection(
                    &access.projects,
                    access.all_projects,
                    no_projects,
                    "Use either --all-projects or --projects/--no-projects",
                )?
                .map(ProjectChange::Replace)
            } else {
                Some(ProjectChange::Edit {
                    add: add_projects,
                    remove: remove_projects,
                })
            };
            let roots = selection(
                &access.roots,
                access.any_root,
                no_roots,
                "Use either --any-root or --roots/--no-roots",
            )?;
            let commands = (no_run_commands || !run_commands.is_empty()).then_some(run_commands);
            let environments = environments::grants(&environments)?;
            if projects.is_none()
                && roots.is_none()
                && scopes.is_none()
                && commands.is_none()
                && environments.is_empty()
            {
                return Err(Fail::usage(
                    "Specify --scopes, --environments, --add-project/--remove-project, --projects/--all-projects/--no-projects, --roots/--any-root/--no-roots or --run-command/--no-run-commands",
                ));
            }
            ctx.admin(Admin::Grant {
                name,
                environments,
                scopes,
                projects,
                roots,
                commands,
            })
        }
        AgentsCommand::Revoke { name } => ctx.admin(Admin::Revoke { name }),
    }
}

fn enroll_agent(ctx: &Ctx, enroll: Enroll) -> Result<()> {
    let (request, file) = enroll.prepare(&ctx.data_dir)?;
    let owner = ctx.admin_owner()?;
    if let AdminOwner::Running {
        client,
        desktop_enrollment: true,
        ..
    } = &owner
    {
        if ctx.remote.remote {
            return Err(Fail::usage("Request remote approval on an agent server"));
        }
        return vaultos_cli::enroll_live(client, &request, &file);
    }
    let reply = ctx.execute(owner, None, || Ok(Admin::Enroll(request)))?;
    let (token, mut out) = Client::take_enrollment(reply)?;
    write_token(&file, &token).map_err(unsaved_token)?;
    let reissued = out
        .as_object_mut()
        .and_then(|obj| obj.shift_remove("reissued"))
        .ok_or_else(|| Fail::new("The enrollment summary is incomplete"))?;
    out["tokenFile"] = json!(file);
    out["reissued"] = reissued;
    emit(&out)
}

fn approver(ctx: &Ctx, cmd: ApproverCommand) -> Result<()> {
    if let ApproverCommand::Set { token_file } = &cmd {
        prepare_private_file(token_file, "--token-file")?;
    }
    let mut open = ctx.open()?;
    let store = &mut open.store;
    match cmd {
        ApproverCommand::Set { token_file } => {
            // Written after the save, so the file never holds a token the vault does not know.
            let token = store.issue_approver_token()?;
            write_token(&token_file, &token).map_err(unsaved_token)?;
            emit(&json!({ "approverConfigured": true, "tokenFile": token_file }))
        }
        ApproverCommand::Clear => {
            emit(&json!({ "approverConfigured": store.set_approver_hash(None)? }))
        }
        ApproverCommand::Status => {
            emit(&json!({ "approverConfigured": store.approver_configured()? }))
        }
    }
}

fn secret_key(ctx: &Ctx, cmd: SecretKeyCommand) -> Result<()> {
    let mut open = ctx.open()?;
    let Open {
        store,
        password,
        secret_key,
        ..
    } = &mut open;
    match cmd {
        SecretKeyCommand::Set {
            new_secret_key_file,
        } => {
            let ((), key) = with_new_secret_key(Some(&new_secret_key_file), |next| {
                store.set_secret_key(password, secret_key.as_ref(), next)
            })?;
            let audited = audited(store, "set_secret_key");
            emit(&merge(
                json!({ "ok": true, "warnings": warnings(audited) }),
                key,
            ))
        }
        SecretKeyCommand::Remove => {
            if secret_key.is_none() {
                return Err(Fail::new("This vault does not use a Secret Key"));
            }
            store.set_secret_key(password, secret_key.as_ref(), None)?;
            let audited = audited(store, "remove_secret_key");
            emit(&json!({ "ok": true, "secretKey": false, "warnings": warnings(audited) }))
        }
        SecretKeyCommand::Kit { file } => {
            let Some(key) = secret_key else {
                return Err(Fail::new("This vault does not use a Secret Key"));
            };
            let file = std::path::absolute(&file)
                .map_err(|_| Fail::usage("cannot resolve the Emergency Kit path"))?;
            let date = vaultos_core::model::now_iso();
            let pdf = vaultos_core::emergency_kit::pdf(key, store.vault_id()?, &date[..10]);
            write_new_private(&file, "The Emergency Kit path", "Emergency Kit file", &pdf)?;
            emit(&json!({ "ok": true, "file": file, "secretKeyId": key.id() }))
        }
    }
}

fn sync(ctx: &Ctx, cmd: SyncCommand) -> Result<()> {
    let exit = |ok: bool| if ok { Ok(()) } else { Err(Fail::quiet(2)) };
    if let SyncCommand::Now = cmd {
        let reply = ctx.owner_client().owner("POST", "/sync", None)?;
        emit(&reply)?;
        return exit(reply["ok"] == json!(true));
    }
    let repo = vaultos_sync::default_repo(&ctx.data_dir)?;
    let mut open = if matches!(cmd, SyncCommand::Conflicts { .. } | SyncCommand::Resolve(_)) {
        // A review, even one that is later canceled, must not clear the Trash.
        ctx.unlock_owned(ctx.store()?, ctx.own()?, None)?
    } else if matches!(cmd, SyncCommand::Pair(_)) && ctx.password_stdin {
        // Leave any subsequent interactive answers for the pairing prompts.
        let password = pair::password_line()?;
        ctx.open_with_password(Some(password))?
    } else {
        ctx.open()?
    };
    let store = &mut open.store;
    let engine = vaultos_sync::Sync::new(&ctx.data_dir, &repo);
    match cmd {
        SyncCommand::Init { label } => {
            let identity = engine.init(store, &label)?;
            let _ = store.audit("sync_init", &label, HUMAN);
            emit(&identity)
        }
        SyncCommand::Identity => emit(&engine.identity(store)?),
        SyncCommand::Setup { url, label } => {
            let made = engine.setup(store, &url, &label)?;
            let _ = store.audit("sync_init", &label, HUMAN);
            emit(&made)
        }
        SyncCommand::Pending => {
            let _ = engine.fetch();
            emit(&engine.pending(store)?)
        }
        SyncCommand::Pair(args) => {
            let out = pair::run(&engine, store, args)?;
            emit(&out)?;
            exit(out["delivered"] == true)
        }
        SyncCommand::Role { id, role } => {
            let out = engine.set_role(store, &id, role)?;
            emit(&out)?;
            exit(out["delivered"] == true)
        }
        SyncCommand::Approve { id, code, role } => {
            let approval = engine.approve_role(store, &id, &code, role)?;
            emit(&approval)?;
            exit(approval["delivered"] == true)
        }
        SyncCommand::Trust { file, code, role } => {
            let bytes = fs_safe::read_regular(&file, 16 * 1024)?;
            let identity: Value = serde_json::from_slice(&bytes)
                .map_err(|_| Fail::new("The identity file is not JSON"))?;
            let approval = engine.trust(store, &identity, &code, role)?;
            emit(&approval)?;
            exit(approval["delivered"] == true)
        }
        SyncCommand::Scope(ScopeCommand::List) => emit(&engine.scope_list(store)?),
        SyncCommand::Scope(ScopeCommand::Show { project }) => {
            emit(&engine.scope_show(store, &project)?)
        }
        SyncCommand::Scope(ScopeCommand::Set { project, devices }) => {
            let pushed = engine.scope_set(store, &project, &devices)?;
            emit(&pushed)?;
            exit(pushed["delivered"] == json!(true))
        }
        SyncCommand::Migrate {
            code: Some(code),
            owners,
            non_interactive,
        } => {
            let noninteractive = non_interactive || ctx.password_stdin;
            let result = engine.confirm_migration_with_review(store, &code, |review| {
                if !owners.is_empty() {
                    if let Err(err) = review.verify_owners(&owners) {
                        let _ = writeln!(std::io::stderr().lock(), "{}", review.summary());
                        return Err(err);
                    }
                }
                if noninteractive {
                    let _ = writeln!(std::io::stderr().lock(), "{}", review.summary());
                    if owners.is_empty() {
                        return Err(vaultos_sync::SyncError::new(
                            "ERROR",
                            "Nothing confirmed. Supply --owners ID,... naming the reviewed owners.",
                        ));
                    }
                    return Ok(());
                }
                ctx.confirm_summary(
                    review.summary(),
                    "Accept these migration roles and project counts?",
                )
                .map_err(|e| vaultos_sync::SyncError::new("ERROR", e.message))
            })?;
            emit(&result)
        }
        SyncCommand::Migrate { code: None, .. } => {
            let pushed = engine.migrate(store)?;
            emit(&pushed)?;
            exit(pushed["delivered"] == json!(true))
        }
        SyncCommand::Devices => emit(&engine.devices(store)?),
        SyncCommand::Untrust { id } => {
            let removed = engine.untrust_remote(store, &id)?;
            emit(&removed)?;
            exit(removed["removed"] == true && removed["delivered"] == true)
        }
        SyncCommand::Dismiss { target } => {
            let out = engine.dismiss_discard(store, &target)?;
            emit(&out)?;
            exit(out["dismissed"].is_string())
        }
        SyncCommand::Cancel => {
            let out = engine.cancel_control(store)?;
            emit(&out)?;
            exit(out["canceled"] == true)
        }
        SyncCommand::Status => {
            let status = engine.status_remote(store)?;
            emit(&status)?;
            exit(status["state"] == json!("IN_SYNC"))
        }
        SyncCommand::Push => {
            let pushed = engine.push_remote(store, None)?;
            emit(&pushed)?;
            exit(pushed["delivered"] == json!(true))
        }
        SyncCommand::Plan => emit(&engine.pull(store, false, false)?.detail()),
        SyncCommand::Pull => emit(&engine.pull_remote(store, false)?),
        SyncCommand::Conflicts { json } => conflicts::list(&engine, store, json),
        SyncCommand::Resolve(args) => conflicts::resolve(&engine, store, args, ctx.password_stdin),
        SyncCommand::AcceptConflicts => emit(&engine.pull_remote(store, true)?),
        SyncCommand::Auto { state, interval } => {
            let mut auto = store
                .settings()?
                .get("autoSync")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            auto.insert("enabled".into(), json!(state == "on"));
            if let Some(i) = interval {
                auto.insert("intervalSeconds".into(), json!(i));
            }
            let mut patch = serde_json::Map::new();
            patch.insert("autoSync".into(), Value::Object(auto.clone()));
            store.update_settings(patch, HUMAN)?;
            emit(&json!({ "ok": true, "autoSync": auto }))
        }
        SyncCommand::Now => Ok(()),
    }
}

fn run(cli: Cli) -> Result<()> {
    cli.remote.validate()?;
    if cli.remote.remote
        && (cli.password_stdin
            || cli.stop_backend
            || !matches!(
                &cli.command,
                Command::Add(_)
                    | Command::Edit(_)
                    | Command::Remove { .. }
                    | Command::Import { dry_run: false, .. }
                    | Command::Project(
                        ProjectCommand::Create { .. }
                            | ProjectCommand::Rename { .. }
                            | ProjectCommand::Delete { .. }
                    )
                    | Command::Agents(
                        AgentsCommand::Grant { .. }
                            | AgentsCommand::Revoke { .. }
                            | AgentsCommand::Enroll(_)
                    )
                    | Command::Approve { .. }
                    | Command::Pending { command: Some(pending::Command::Approve(_)) }
                    | Command::Connect(connect::Connect { dry_run: false, .. })
            ))
    {
        return Err(Fail::usage("--remote requires a supported change and a running agent server. Omit --password-stdin and --stop-backend."));
    }
    let data_dir = vaultos_core::paths::default_data_dir()?;
    let ctx = Ctx {
        remote: cli.remote,
        lookup: environments::options(cli.values, &cli.command)?,
        data_dir,
        password_stdin: cli.password_stdin,
        secret_key_file: cli.secret_key_file,
        follow_key: matches!(&cli.command, Command::Audit(args) if args.follow)
            .then(std::sync::OnceLock::new),
        stop_backend: cli.stop_backend,
    };
    match cli.command {
        Command::Init {
            new_secret_key_file,
        } => ctx.init(new_secret_key_file.as_deref()),
        Command::Upgrade {
            new_secret_key_file,
        } => ctx.upgrade(new_secret_key_file.as_deref()),
        Command::Status {
            json: false,
            check: false,
            ..
        } => ctx.status(),
        Command::Status { json, check, alert } => health::run(&ctx, json, check, alert),
        #[cfg(target_os = "linux")]
        Command::Server(command) => server::run(&ctx, command),
        Command::Start => ctx.start(),
        Command::Unlock => ctx.unlock(),
        Command::Lock => ctx.owner_route("/lock"),
        Command::Stop => ctx.stop(),
        Command::Watch(command) => watch::admin(&ctx, command),
        Command::Job(command) => {
            if ctx.stop_backend {
                return Err(Fail::usage(
                    "Jobs require the running owner. Omit --stop-backend",
                ));
            }
            let owner = ctx.admin_owner()?;
            if matches!(owner, AdminOwner::Direct(_)) {
                return Err(Fail::new("Jobs require a running VaultOS owner"));
            }
            emit(&ctx.with_admin(owner, None, |send| send(Admin::Job(command.into())))?)
        }
        Command::Backup { directory } => ctx.backup(&directory),
        Command::RotatePassword => ctx.rotate_password(),
        Command::Audit(args) => audit::run(&ctx, args),
        Command::Projects => ctx.admin(Admin::Projects),
        Command::Project(command) => ctx.admin(match command {
            ProjectCommand::Show { project } => Admin::Project { project },
            ProjectCommand::Create { name } => Admin::CreateProject { name },
            ProjectCommand::Rename { project, name } => Admin::RenameProject { project, name },
            ProjectCommand::Delete { project, yes } => Admin::DeleteProject {
                project,
                confirmed: yes,
            },
        }),
        Command::Env(command) => command.run(&ctx),
        Command::Link {
            project,
            key,
            source_project,
            source_key,
            replace,
        } => ctx.admin(Admin::ProjectValues(ProjectValues::Link {
            project,
            key,
            source: source_project,
            source_key,
            replace,
        })),
        Command::Rename { project, key, name } => {
            ctx.admin(Admin::ProjectValues(ProjectValues::Rename {
                project,
                key,
                name,
            }))
        }
        Command::Keys { project } => ctx.admin(Admin::Keys {
            project,
            lookup: ctx.lookup.clone(),
        }),
        Command::Show { project, key } => ctx.admin(Admin::Show {
            project,
            key,
            lookup: ctx.lookup.clone(),
        }),
        Command::Add(item) => ctx.set_item(item, false),
        Command::Edit(item) => ctx.set_item(item, true),
        Command::Remove { project, key, yes } => ctx.admin(Admin::Remove {
            project,
            key,
            environment: ctx.lookup.environment.clone(),
            confirmed: yes,
        }),
        Command::Import {
            project,
            file,
            dry_run,
            overwrite,
            expect,
        } => ctx.import_env(project, &file, dry_run, overwrite, expect),
        Command::Inject {
            project,
            file,
            format,
            keys,
        } => {
            if !file.is_absolute() {
                return Err(Fail::usage("Specify an absolute file path"));
            }
            let format = vaultos_core::env::Format::parse(&format)?;
            let mut open = ctx.open()?;
            let keys = keys.as_deref().map(list);
            emit(&open.store.inject_in(
                &project,
                &file,
                vaultos_core::store::InjectOptions {
                    format,
                    merge: false,
                    keys: keys.as_deref(),
                    lookup: &ctx.lookup,
                },
                HUMAN,
            )?)
        }
        Command::ImportItems { project, file } => {
            if !file.is_absolute() {
                return Err(Fail::usage("Specify an absolute file path"));
            }
            let meta = std::fs::metadata(&file).map_err(|e| Fail::new(e.to_string()))?;
            if !meta.is_file() || meta.len() > vaultos_core::import::MAX_IMPORT_BYTES as u64 {
                return Err(Fail::usage("Specify an export file of at most 64 MB"));
            }
            let bytes = zeroize::Zeroizing::new(
                std::fs::read(&file).map_err(|e| Fail::new(e.to_string()))?,
            );
            let name = file
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let format = vaultos_core::import::Format::detect(&name, &bytes).ok_or_else(|| {
                Fail::usage("Expected a 1Password .1pux, a Bitwarden .json or a .csv export")
            })?;
            let report = vaultos_core::import::parse(format, &bytes)?;
            let mut open = ctx.open()?;
            emit(&open.store.batch(|s| {
                if s.find_project(&project)?.is_none() {
                    s.create_project(&project, HUMAN)?;
                }
                s.import_items(&project, report, HUMAN)
            })?)
        }
        Command::Otp { project, key } => {
            let open = ctx.open()?;
            let otp = open.store.otp(&project, &key, HUMAN)?;
            say(otp.code.expose())
        }
        Command::Read {
            reference,
            no_newline,
        } => {
            let got = ctx.values(&[SecretRef::parse(&reference)?], None, "read")?;
            let mut out = std::io::stdout().lock();
            let value = got.refs.first().map_or("", |v| v.as_str());
            out.write_all(value.as_bytes())
                .and_then(|()| {
                    if no_newline {
                        Ok(())
                    } else {
                        out.write_all(b"\n")
                    }
                })
                .and_then(|()| out.flush())
                .map_err(|_| Fail::new("cannot write to stdout"))
        }
        Command::Render {
            template,
            output,
            watch,
        } => ctx.render(&template, output.as_deref(), watch),
        Command::Scan {
            paths,
            staged,
            history,
            update_index,
            names,
        } => ctx.scan(&paths, staged, history, update_index, names),
        Command::Run {
            project,
            keys,
            env_file,
            no_masking,
            command,
        } => ctx.run_command(
            project.as_deref(),
            keys.as_deref().map(list).as_deref(),
            &env_file,
            no_masking,
            command,
        ),
        Command::Generate {
            length,
            words,
            pin,
            no_symbols,
        } => {
            use vaultos_core::generator::{generate, Recipe};
            let recipe = match (words, pin) {
                (Some(words), _) => Recipe::Passphrase {
                    words,
                    separator: "-".into(),
                    capitalize: false,
                    number: false,
                },
                (None, true) => Recipe::Pin {
                    length: length.unwrap_or(6),
                },
                (None, false) => Recipe::Random {
                    length: length.unwrap_or(24),
                    digits: true,
                    symbols: !no_symbols,
                    avoid_ambiguous: false,
                },
            };
            say(generate(&recipe)?.value.expose())
        }
        Command::Agents(c) => agents(&ctx, c),
        Command::Connect(c) => connect::run(&ctx, c),
        Command::Approvals(c) => ctx.approvals(c),
        Command::Requests => ctx.admin(Admin::AccessRequests),
        Command::Approve { ids, all } => connect::decide(&ctx, ids, all, true),
        Command::Deny { ids } => connect::decide(&ctx, ids, false, false),
        Command::Pending { command } => pending::run(&ctx, command),
        Command::Approver(c) => approver(&ctx, c),
        Command::SecretKey(c) => secret_key(&ctx, c),
        Command::Sync(c) => sync(&ctx, c),
        Command::Ssh(c) => ssh(&ctx, c),
        Command::Browser(c) => browser(c),
    }
}

fn browser(c: BrowserCommand) -> Result<()> {
    use vaultos_core::native_host;
    let exe = std::env::current_exe().map_err(|_| Fail::new("cannot find this program"))?;
    match c {
        BrowserCommand::Install { browsers } => {
            let program = exe
                .parent()
                .map(|d| d.join("vaultos-browser"))
                .filter(|p| p.is_file())
                .ok_or_else(|| Fail::new("vaultos-browser is not beside vaultos"))?;
            let program = std::fs::canonicalize(&program).unwrap_or(program);
            let installed = native_host::install(&program, &browsers)?;
            if installed.is_empty() {
                return Err(Fail::new(
                    "No supported browser was found for this user (or none matched --browser)",
                ));
            }
            emit(&json!({
                "installed": installed,
                "extension": native_host::extension_dir(&exe),
                "extensionId": native_host::EXTENSION_ID,
            }))
        }
        BrowserCommand::Uninstall => emit(&json!({ "removed": native_host::uninstall()? })),
        BrowserCommand::Status => emit(&json!({ "browsers": native_host::browsers()? })),
    }
}

fn ssh(ctx: &Ctx, c: SshCommand) -> Result<()> {
    let socket = vaultos_core::session::ssh_socket_path(&ctx.data_dir)?;
    match c {
        SshCommand::Socket => say(&socket.to_string_lossy()),
        SshCommand::Keys => {
            let keys = vaultos_client::ssh::identities(&socket).map_err(|_| {
                Fail::new("The VaultOS SSH agent is not running. Turn it on in the app's Settings")
            })?;
            let keys: Vec<Value> = keys
                .iter()
                .map(|(blob, comment)| {
                    json!({
                        "publicKey": format!("{} {}", vaultos_core::ssh::ED25519, vaultos_core::crypto::b64(blob)),
                        "fingerprint": vaultos_core::ssh::fingerprint(blob),
                        "comment": comment,
                    })
                })
                .collect();
            emit(&json!({ "socket": socket, "keys": keys }))
        }
    }
}

fn git(args: &[&str]) -> Result<Vec<u8>> {
    let out = Process::new("git")
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| Fail::new("cannot run git"))?;
    if !out.status.success() {
        return Err(Fail::new("git failed; run this inside a Git repository"));
    }
    Ok(out.stdout)
}

/// What is staged for the next commit, as a pre-commit hook would check it.
fn scan_staged(index: &vaultos_core::leak::Index) -> Result<vaultos_core::leak::TreeScan> {
    use vaultos_core::leak::{is_text, Finding, TreeScan, MAX_FILE};
    let mut out = TreeScan::default();
    let names = git(&[
        "diff",
        "--cached",
        "--name-only",
        "-z",
        "--diff-filter=ACMR",
    ])?;
    for name in names.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let name = String::from_utf8_lossy(name).into_owned();
        out.files += 1;
        let Some(bytes) = staged_blob(&name, MAX_FILE)? else {
            out.skipped += 1;
            continue;
        };
        if !is_text(&bytes) {
            out.skipped += 1;
            continue;
        }
        for h in index.scan(&bytes) {
            out.findings.push(Finding {
                path: name.clone(),
                commit: None,
                line: h.line,
                column: h.column,
                sources: h.sources,
            });
        }
    }
    Ok(out)
}

/// A staged file's contents, or `None` when it is larger than `limit`, which is never read.
fn staged_blob(name: &str, limit: u64) -> Result<Option<Zeroizing<Vec<u8>>>> {
    use std::io::Read;
    let spec = format!(":{name}");
    let size: u64 = String::from_utf8_lossy(&git(&["cat-file", "-s", &spec])?)
        .trim()
        .parse()
        .map_err(|_| Fail::new("git failed; run this inside a Git repository"))?;
    if size > limit {
        return Ok(None);
    }
    let mut child = Process::new("git")
        .args(["cat-file", "blob", &spec])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Fail::new("cannot run git"))?;
    // Sized up front, so no partial copy is left behind by a reallocation.
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        usize::try_from(size).unwrap_or(0).saturating_add(1),
    ));
    let read = child
        .stdout
        .take()
        .map(|o| o.take(limit + 1).read_to_end(&mut bytes));
    let status = child.wait().map_err(|_| Fail::new("git failed"))?;
    if !matches!(read, Some(Ok(_))) || !status.success() {
        return Err(Fail::new("git failed; run this inside a Git repository"));
    }
    // Restaged meanwhile, larger.
    if bytes.len() as u64 > limit {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// The lines every commit added, on every branch: a value removed later is still in the
/// history anyone with the repository has.
fn scan_history(index: &vaultos_core::leak::Index) -> Result<vaultos_core::leak::TreeScan> {
    use std::io::BufRead;
    use vaultos_core::leak::{Finding, TreeScan, MAX_FINDINGS};
    let mut child = Process::new("git")
        .args([
            "log",
            "--all",
            "-p",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--unified=0",
            "--format=%x00commit %H",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Fail::new("cannot run git"))?;
    let mut out = TreeScan::default();
    let Some(stdout) = child.stdout.take() else {
        return Err(Fail::new("cannot read git's output"));
    };
    let mut reader = std::io::BufReader::new(stdout);
    let mut line = Zeroizing::new(Vec::new());
    let (mut commit, mut path, mut at) = (String::new(), None::<String>, 0usize);
    // Inside a hunk every line starts with +, - or a space, so an added line that starts
    // with "++ " is not a "+++ " file header.
    let mut in_hunk = false;
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let l = line.strip_suffix(b"\n").unwrap_or(&line);
        if let Some(c) = l.strip_prefix(b"\0commit ") {
            commit = String::from_utf8_lossy(c).into_owned();
            out.files += 1;
            in_hunk = false;
        } else if l.starts_with(b"diff ") {
            in_hunk = false;
        } else if let Some(p) = l.strip_prefix(b"+++ ").filter(|_| !in_hunk) {
            path = p
                .strip_prefix(b"b/")
                .map(|p| String::from_utf8_lossy(p).into_owned());
        } else if l.starts_with(b"@@ ") {
            in_hunk = true;
            // @@ -a,b +c,d @@: added lines are numbered from c.
            at = String::from_utf8_lossy(l)
                .split(' ')
                .find_map(|w| w.strip_prefix('+'))
                .and_then(|w| w.split(',').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
        } else if let (Some(added), Some(p)) = (l.strip_prefix(b"+"), &path) {
            for h in index.scan(added) {
                out.findings.push(Finding {
                    path: p.clone(),
                    commit: Some(commit.clone()),
                    line: at,
                    column: h.column,
                    sources: h.sources,
                });
            }
            at += 1;
            if out.findings.len() >= MAX_FINDINGS {
                out.incomplete = true;
                let _ = child.kill();
                break;
            }
        }
    }
    let status = child.wait().map_err(|_| Fail::new("git failed"))?;
    if !status.success() && !out.incomplete {
        return Err(Fail::new("git failed; run this inside a Git repository"));
    }
    Ok(out)
}

/// What [`Ctx::values`] returns: the references' values in order, and a project's values.
struct Got {
    refs: Vec<Zeroizing<String>>,
    env: Vec<(String, Zeroizing<String>)>,
    held: Vec<String>,
}

const MAX_TEMPLATE: u64 = 1024 * 1024;

impl Ctx {
    /// Values for the human's own commands. While the app or vaultosd owns the vault, it is
    /// asked (it confirms with Touch ID, or this asks for the master password); otherwise the
    /// vault is opened here for the moment it takes.
    fn values(
        &self,
        refs: &[SecretRef],
        env: Option<(&str, Option<&[String]>)>,
        purpose: &str,
    ) -> Result<Got> {
        let mut refs = refs.to_vec();
        for r in &mut refs {
            r.apply_lookup(&self.lookup)?;
        }
        if env.is_some() {
            self.lookup.validate()?;
        }
        let client = self.owner_client();
        if client.live(Duration::from_millis(1500)).is_none() {
            let mut open = self.open()?;
            let values = if refs.is_empty() {
                Vec::new()
            } else {
                let found = open.store.resolve_with_origins(&refs, purpose, HUMAN)?;
                project_values::report(&found.origins);
                found.values
            };
            let (env, held) = match env {
                Some((project, keys)) => {
                    let e =
                        open.store
                            .env_values_in(project, keys, &self.lookup, purpose, HUMAN)?;
                    project_values::report(&e.origins);
                    (e.pairs, e.held_for_approval)
                }
                None => (Vec::new(), Vec::new()),
            };
            return Ok(Got {
                refs: values,
                env,
                held,
            });
        }
        let mut body = json!({
            "refs": refs.iter().map(SecretRef::to_uri).collect::<Vec<_>>(),
            "purpose": purpose,
        });
        if refs.iter().any(|r| !r.lookup.is_normal()) {
            body["requireProjectValues"] = json!(true);
        }
        if let Some((project, keys)) = env {
            project_values::add_selection(&mut body, &self.lookup);
            body["env"] = json!({ "project": project });
            if let Some(k) = keys {
                body["env"]["keys"] = json!(k);
            }
        }
        let reply = self.ask_owner(&client, body)?;
        project_values::report_reply(&reply)?;
        project_values::report_reply(&reply["env"])?;
        let text = |v: &Value| Zeroizing::new(v.as_str().unwrap_or_default().to_owned());
        let values = reply["values"]
            .as_array()
            .map(|a| a.iter().map(text).collect())
            .unwrap_or_default();
        let pairs = reply["env"]["values"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|p| {
                        (
                            p["key"].as_str().unwrap_or_default().to_owned(),
                            text(&p["value"]),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let held = reply["env"]["heldForApproval"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Got {
            refs: values,
            env: pairs,
            held,
        })
    }

    /// `POST /human/values` to the running owner. Without `--password-stdin` the owner
    /// confirms with Touch ID; when it cannot, this asks for the master password and retries.
    fn ask_owner(&self, client: &Client, mut body: Value) -> Result<Value> {
        let mut with_password = self.password_stdin;
        loop {
            if with_password {
                let store = self.store()?;
                let password = self.passwords(1, false)?.remove(0);
                body["password"] = json!(password.expose());
                if let Some(k) = self.secret_key(&store)? {
                    body["secretKey"] = json!(k.display().expose());
                }
            }
            let reply = client.owner("POST", "/human/values", Some(&body));
            for field in ["password", "secretKey"] {
                if let Some(Value::String(s)) = body.get_mut(field) {
                    zeroize::Zeroize::zeroize(s);
                }
            }
            match reply {
                Err(e) if e.status == Some(401) && !with_password => with_password = true,
                other => return Ok(other?),
            }
        }
    }

    /// `vaultos scan`: the saved leak index against files, staged changes or history.
    fn scan(
        &self,
        paths: &[PathBuf],
        staged: bool,
        history: bool,
        update: bool,
        names: bool,
    ) -> Result<()> {
        use vaultos_core::leak::{scan_tree, Index};
        let client = self.owner_client();
        let owner = client.live(Duration::from_millis(1500)).is_some();
        if update {
            let indexed = if owner {
                self.ask_owner(&client, json!({ "leakIndex": true, "purpose": "scan" }))?["indexed"]
                    .clone()
            } else {
                let mut open = self.open()?;
                let index = open.store.leak_index(HUMAN)?;
                index.save(&self.data_dir)?;
                json!(index.len())
            };
            eprintln!("vaultos: indexed {indexed} values");
        }
        let index = Index::load(&self.data_dir)?.ok_or_else(|| Fail {
            message: "No leak index yet. Run `vaultos scan --update-index` once, and again after adding secrets".into(),
            code: 2,
        })?;
        let mut report = if staged {
            scan_staged(&index)?
        } else if history {
            scan_history(&index)?
        } else {
            let roots = if paths.is_empty() {
                vec![PathBuf::from(".")]
            } else {
                paths.to_vec()
            };
            let mut all = vaultos_core::leak::TreeScan::default();
            for root in roots {
                let root = std::path::absolute(&root).map_err(|_| Fail::usage("Invalid path"))?;
                if !root.exists() {
                    return Err(Fail::usage(format!("{} does not exist", root.display())));
                }
                let one = scan_tree(&index, &root, &self.data_dir)?;
                all.findings.extend(one.findings);
                all.files += one.files;
                all.skipped += one.skipped;
                all.incomplete |= one.incomplete;
            }
            all
        };
        report.findings.truncate(vaultos_core::leak::MAX_FINDINGS);
        let mut out = serde_json::to_value(&report)
            .map_err(|_| Fail::new("The report could not be encoded"))?;
        out["indexedAt"] = json!(index.created_at);
        if names && !report.findings.is_empty() {
            let mut sources: Vec<vaultos_core::leak::Source> = Vec::new();
            for f in &report.findings {
                for src in &f.sources {
                    if !sources.contains(src) {
                        sources.push(src.clone());
                    }
                }
            }
            let named: Vec<Value> = if owner {
                let r = self.ask_owner(&client, json!({ "names": sources, "purpose": "scan" }))?;
                r["names"].as_array().cloned().unwrap_or_default()
            } else {
                let open = self.open()?;
                open.store
                    .name_sources(&sources)?
                    .into_iter()
                    .map(|n| serde_json::to_value(n).unwrap_or_default())
                    .collect()
            };
            if let Some(list) = out["findings"].as_array_mut() {
                for (f, finding) in list.iter_mut().zip(&report.findings) {
                    f["items"] = finding
                        .sources
                        .iter()
                        .filter_map(|src| sources.iter().position(|x| x == src))
                        .map(|i| named.get(i).cloned().unwrap_or_default())
                        .collect();
                }
            }
        }
        emit(&out)?;
        match report.findings.len() {
            0 => Ok(()),
            n => {
                eprintln!(
                    "vaultos: found {n} value(s) from the vault; rotate any that were shared"
                );
                Err(Fail::quiet(1))
            }
        }
    }

    fn render(&self, template: &Path, output: Option<&Path>, watch: watch::Options) -> Result<()> {
        let template =
            std::path::absolute(template).map_err(|_| Fail::usage("Invalid template path"))?;
        let bytes = Zeroizing::new(fs_safe::read_regular(&template, MAX_TEMPLATE)?);
        let text =
            std::str::from_utf8(&bytes).map_err(|_| Fail::new("The template is not UTF-8 text"))?;
        let found = refs::placeholders(text)?;
        let wanted: Vec<SecretRef> = found.iter().map(|p| p.reference.clone()).collect();
        if watch.watch {
            let output = output.ok_or_else(|| Fail::usage("--watch needs an output file"))?;
            let output = self.render_target(output)?;
            return watch.run(self, &template, text, &found, output);
        }
        let values = if wanted.is_empty() {
            Vec::new()
        } else {
            let name = template
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            self.values(&wanted, None, &format!("render {name}"))?.refs
        };
        let rendered = Zeroizing::new(refs::render(text, &found, &values));
        let Some(output) = output else {
            let mut out = std::io::stdout().lock();
            return out
                .write_all(rendered.as_bytes())
                .and_then(|()| out.flush())
                .map_err(|_| Fail::new("cannot write to stdout"));
        };
        let output = self.render_target(output)?;
        fs_safe::atomic_write(&output, rendered.as_bytes())?;
        emit(&json!({ "output": output, "references": found.len() }))
    }

    fn render_target(&self, output: &Path) -> Result<PathBuf> {
        let output = std::path::absolute(output).map_err(|_| Fail::usage("Invalid output path"))?;
        let (Some(folder), Some(name)) = (output.parent(), output.file_name()) else {
            return Err(Fail::usage("Invalid output path"));
        };
        // The folder as it really is: a symlink on the way must not lead into vault data.
        // The file itself is replaced by a rename, which never follows a symlink.
        let folder = std::fs::canonicalize(folder)
            .ok()
            .filter(|f| f.is_dir())
            .ok_or_else(|| Fail::usage("The output file's folder does not exist"))?;
        let data = std::fs::canonicalize(&self.data_dir).unwrap_or_else(|_| self.data_dir.clone());
        if folder.starts_with(&data)
            || vaultos_core::agents::resolve_lexically(&output).starts_with(&self.data_dir)
        {
            return Err(Fail::usage("Cannot write over vault data"));
        }
        Ok(folder.join(name))
    }

    /// `vaultos run`: references in env files and in this environment, and a project's
    /// values, given to the command; its exit code becomes this process's.
    fn run_command(
        &self,
        project: Option<&str>,
        keys: Option<&[String]>,
        env_files: &[PathBuf],
        no_masking: bool,
        command: Vec<std::ffi::OsString>,
    ) -> Result<()> {
        let mut plain = Vec::new();
        let mut named: Vec<(String, SecretRef)> = Vec::new();
        for file in env_files {
            let file =
                std::path::absolute(file).map_err(|_| Fail::usage("Invalid env file path"))?;
            for (k, v) in vaultos_core::env::read_env_file(&file)? {
                if refs::is_ref(&v) {
                    named.push((k, SecretRef::parse(&v)?));
                } else {
                    plain.push((k, v.as_str().to_owned()));
                }
            }
        }
        for (k, v) in std::env::vars_os() {
            let (Some(k), Some(v)) = (k.to_str(), v.to_str()) else {
                continue;
            };
            let set = |n: &String| n == k;
            if refs::is_ref(v)
                && !named.iter().any(|(n, _)| set(n))
                && !plain.iter().any(|(n, _)| set(n))
            {
                named.push((k.to_owned(), SecretRef::parse(v)?));
            }
        }
        if named.is_empty() && project.is_none() {
            return Err(Fail::usage(
                "Nothing to give the command: pass --project or --env-file, or set variables to vault:// references",
            ));
        }
        let program = command
            .first()
            .and_then(|c| Path::new(c).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let refs: Vec<SecretRef> = named.iter().map(|(_, r)| r.clone()).collect();
        let got = self.values(&refs, project.map(|p| (p, keys)), &format!("run {program}"))?;
        if !got.held.is_empty() {
            eprintln!(
                "vaultos: left out keys awaiting your approval: {}",
                got.held.join(", ")
            );
        }
        let mut env = got.env;
        env.extend(named.into_iter().map(|(k, _)| k).zip(got.refs));
        let program = vaultos_client::run::Program {
            argv: command,
            cwd: None,
            env,
            plain,
        };
        let code = vaultos_client::run::stream(&program, !no_masking)
            .map_err(|e| Fail::new(format!("cannot run the command: {e}")))?;
        match code {
            0 => Ok(()),
            c => Err(Fail::quiet(u8::try_from(c).unwrap_or(1))),
        }
    }
}

fn main() -> ExitCode {
    vaultos_core::hardening::harden_process();
    let cli = Cli::parse();
    let remote = cli.remote.remote;
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            if remote {
                remote::error(&f);
            } else if !f.message.is_empty() {
                eprintln!("vaultos: {}", f.message);
            }
            ExitCode::from(f.code)
        }
    }
}
