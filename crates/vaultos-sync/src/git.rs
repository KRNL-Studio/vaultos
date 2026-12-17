//! The Git commands sync runs, each with a timeout, no prompts, no hooks and literal paths.

#[cfg(unix)]
mod locks;

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use vaultos_core::crypto::sha256_hex;

const LOCAL: Duration = Duration::from_secs(60);
const NETWORK: Duration = Duration::from_secs(60);
const GIT_ENV: [(&str, &str); 4] = [
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_ASKPASS", "/bin/true"),
    ("SSH_ASKPASS", "/bin/true"),
    // A read-only status must not leave an index lock if the process dies.
    ("GIT_OPTIONAL_LOCKS", "0"),
];

/// A Git command's outcome: its trimmed output, or the first lines of its error.
#[derive(Clone, Debug)]
pub struct Out {
    pub ok: bool,
    pub out: String,
    pub error: String,
}

/// The outcome of a network step, with a code naming the kind of failure.
#[derive(Clone, Debug, Default)]
pub struct Remote {
    pub ok: bool,
    pub error: String,
    pub code: &'static str,
    pub changed: bool,
    pub remote_sha: Option<String>,
}

impl Remote {
    pub(super) fn fail(code: &'static str, error: impl Into<String>) -> Remote {
        Remote {
            ok: false,
            error: error.into(),
            code,
            ..Remote::default()
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Divergence {
    pub ahead: u64,
    pub behind: u64,
}

pub(super) enum ControlState {
    Pending,
    Delivered(String),
    Advanced,
}

/// The outcome of [`GitRepo::commit_paths`].
#[derive(Clone, Debug)]
pub struct Commit {
    pub ok: bool,
    pub committed: bool,
    pub sha: Option<String>,
    pub error: String,
}

fn first_lines(s: &str) -> String {
    scrub_urls(&s.trim().lines().take(4).collect::<Vec<_>>().join(" "))
}

/// Git's messages quote remote URLs in full. A user name and password, or a token in a query
/// string, would reach the daemon's log and the audit log, so both are masked.
fn scrub_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        let (head, tail) = rest.split_at(i + 3);
        out.push_str(head);
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '<' | '>' | '`'))
            .unwrap_or(tail.len());
        let (url, after) = tail.split_at(end);
        let host_end = url.find(['/', '?', '#']).unwrap_or(url.len());
        let (authority, path) = url.split_at(host_end);
        match authority.rfind('@') {
            Some(at) => {
                out.push_str("***@");
                out.push_str(&authority[at + 1..]);
            }
            None => out.push_str(authority),
        }
        match path.find(['?', '#']) {
            Some(q) => {
                out.push_str(&path[..q]);
                out.push_str("?***");
            }
            None => out.push_str(path),
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

fn clean_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

fn normalize_path(path: &Path) -> PathBuf {
    let cleaned = clean_lexical(path);
    for ancestor in cleaned.ancestors() {
        if let Ok(real) = std::fs::canonicalize(ancestor) {
            let tail = cleaned.strip_prefix(ancestor).unwrap_or(Path::new(""));
            return clean_lexical(&real.join(tail));
        }
    }
    cleaned
}

/// Only VaultOS's own `sync-control-<32hex>/checkout` directory may be
/// registered, removed, or unregistered here, and none of its components may
/// be a symlink pointing outside the staging folder.
fn check_staging_checkout(path: &Path) -> Result<(), String> {
    let is_checkout = path.file_name().and_then(|s| s.to_str()) == Some("checkout");
    let parent = path.parent();
    let is_stage_dir = parent
        .and_then(Path::file_name)
        .and_then(|s| s.to_str())
        .and_then(|n| n.strip_prefix("sync-control-"))
        .is_some_and(|id| super::is_hex(id, 32));
    if !is_checkout || !is_stage_dir {
        return Err("Refusing to operate on a path outside VaultOS sync staging".into());
    }
    if let Some(parent) = parent {
        match std::fs::symlink_metadata(parent) {
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
            Ok(_) => return Err("Refusing to use a symlinked sync staging directory".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("Cannot inspect sync staging directory: {e}")),
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
        Ok(_) => return Err("Refusing to use a symlinked sync staging checkout".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot inspect sync staging checkout: {e}")),
    }
    match std::fs::symlink_metadata(path.join(".git")) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => {}
        Ok(_) => return Err("Refusing to use an invalid or symlinked staging .git file".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot inspect sync staging .git file: {e}")),
    }
    Ok(())
}

/// Runs `git` with the arguments every sync command uses. Every path VaultOS hands Git is a
/// file or folder name, never a pattern: without `--literal-pathspecs` a stray file named
/// `records/*` would match every record.
fn run(repo: &Path, args: &[&str], timeout: Duration, env: &[(String, String)]) -> Out {
    run_capture(repo, args, timeout, env, None)
}

fn run_capture(
    repo: &Path,
    args: &[&str],
    timeout: Duration,
    env: &[(String, String)],
    binary: Option<&mut Vec<u8>>,
) -> Out {
    #[cfg(all(test, debug_assertions))]
    vaultos_core::fs_safe::test_io::step("git-before");
    let mut cmd = Command::new("git");
    cmd.args([
        "--literal-pathspecs",
        "-c",
        "core.hooksPath=/dev/null",
        "-C",
    ])
    .arg(repo)
    .args(args)
    .envs(GIT_ENV)
    .envs(env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    #[cfg(test)]
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.stdin(Stdio::null());
    let out = capture(cmd, timeout, binary);
    #[cfg(all(test, debug_assertions))]
    {
        vaultos_core::fs_safe::test_io::step("git-after");
        if out.ok {
            let step = match (args.first().copied(), args.get(1).copied()) {
                (Some("fetch"), _) => Some("git:fetch"),
                (Some("push"), _) => Some("git:push"),
                (Some("merge"), _) => Some("git:merge"),
                (Some("reset"), _) => Some("git:reset"),
                (Some("rebase"), _) => Some("git:rebase"),
                (Some("commit"), _) => Some("git:commit"),
                (Some("worktree"), Some("add")) => Some("git:worktree-add"),
                (Some("worktree"), Some("remove")) => Some("git:worktree-remove"),
                _ => None,
            };
            if let Some(step) = step {
                vaultos_core::fs_safe::test_io::step(step);
            }
        }
    }
    out
}

fn capture(mut cmd: Command, timeout: Duration, binary: Option<&mut Vec<u8>>) -> Out {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let fail = |error: String| Out {
        ok: false,
        out: String::new(),
        error,
    };
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return fail(format!("cannot run git: {e}")),
    };
    let (tx, rx) = mpsc::channel();
    for (which, pipe) in [
        (
            0u8,
            child
                .stdout
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        ),
        (
            1u8,
            child
                .stderr
                .take()
                .map(|p| Box::new(p) as Box<dyn Read + Send>),
        ),
    ] {
        if let Some(mut pipe) = pipe {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.read_to_end(&mut buf);
                let _ = tx.send((which, buf));
            });
        }
    }
    drop(tx);
    let deadline = Instant::now() + timeout;
    let mut pause = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    // A persisted SSH master may hold an inherited pipe open after git itself has exited.
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    for _ in 0..2 {
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok((0, b)) => stdout = b,
            Ok((_, b)) => stderr = b,
            Err(_) => break,
        }
    }
    // Encrypted blobs are binary. Never trim them, convert them to UTF-8
    // or include their contents in diagnostic messages.
    let stdout = if let Some(bytes) = binary {
        *bytes = stdout;
        String::new()
    } else {
        String::from_utf8_lossy(&stdout).trim_end().to_owned()
    };
    let stderr = String::from_utf8_lossy(&stderr).into_owned();
    match status {
        Some(s) if s.success() => Out {
            ok: true,
            out: stdout,
            error: String::new(),
        },
        Some(s) => fail(first_lines(&format!(
            "{stderr} {stdout} git exited with {}",
            s.code()
                .map_or_else(|| "a signal".into(), |c| c.to_string())
        ))),
        None => fail(first_lines(&format!(
            "{stderr} git stopped after {}s; the remote may have timed out",
            timeout.as_secs()
        ))),
    }
}

/// One sync round fetches, pushes and fetches again to verify the push. Over SSH each of those
/// was a separate handshake. A private control socket per remote lets them share one
/// connection, and keeps it for a few minutes so the next autosync round reuses it too.
/// Anything the user configured for SSH wins, and an unsafe socket folder turns reuse off.
fn ssh_reuse_env(repo: &Path, remote: &str) -> Vec<(String, String)> {
    if std::env::var_os("GIT_SSH_COMMAND").is_some() || std::env::var_os("GIT_SSH").is_some() {
        return Vec::new();
    }
    let configured = run(repo, &["config", "--get", "core.sshCommand"], LOCAL, &[]);
    if configured.ok && !configured.out.is_empty() {
        return Vec::new();
    }
    let url = run(repo, &["remote", "get-url", remote], LOCAL, &[]);
    if !url.ok || url.out.is_empty() {
        return Vec::new();
    }
    let dir = std::env::temp_dir().join(format!("vaultos-ssh-{}", vaultos_core::session::euid()));
    let Some(dir_str) = dir.to_str() else {
        return Vec::new();
    };
    if !dir_str
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
    {
        return Vec::new();
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    if let Err(e) = builder.create(&dir) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            return Vec::new();
        }
    }
    if !vaultos_core::session::private_to_us(&dir) {
        return Vec::new();
    }
    let socket = dir.join(&sha256_hex(url.out.as_bytes())[..16]);
    vec![(
        "GIT_SSH_COMMAND".into(),
        format!(
            "ssh -o ControlMaster=auto -o ControlPersist=300 -o ControlPath={}",
            socket.display()
        ),
    )]
}

/// Check a private repo address without contacting the remote.
pub fn validate_url(url: &str) -> Result<&str, String> {
    let url = url.trim();
    if url.is_empty() || url.len() > 2000 || url.starts_with('-') || url.contains(char::is_control)
    {
        return Err("Enter the Git address of your private sync repository".into());
    }
    if scrub_urls(url) != url {
        return Err("Leave passwords and tokens out of the address; Git's credential helper or an SSH key signs in".into());
    }
    Ok(url)
}

/// Makes `dir` a checkout of the sync repository at `url`: a clone when the remote already
/// has a branch, otherwise a new repository on `main` with `origin` set. Says whether it
/// cloned. Commits need an author, so one is set for this checkout when Git has none.
pub fn prepare(dir: &Path, url: &str, require_group: bool) -> Result<bool, String> {
    let url = validate_url(url)?;
    if dir.join(".git").exists() {
        return Err("This device already has a sync checkout".into());
    }
    if std::fs::read_dir(dir).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} is not empty", dir.display()));
    }
    let (Some(parent), Some(target)) = (dir.parent(), dir.to_str()) else {
        return Err("Invalid sync checkout path".into());
    };
    let heads = run(parent, &["ls-remote", "--heads", "--", url], NETWORK, &[]);
    if !heads.ok {
        return Err(format!("Cannot reach the sync repository: {}", heads.error));
    }
    let cloned = !heads.out.is_empty();
    if require_group && !cloned {
        return Err(
            "Expected a sync group to join, but this remote is empty. Check the repository address"
                .into(),
        );
    }
    let made = if cloned {
        run(
            parent,
            &["clone", "--quiet", "--", url, target],
            NETWORK,
            &[],
        )
    } else {
        run(
            parent,
            &["init", "--quiet", "-b", "main", target],
            LOCAL,
            &[],
        )
    };
    if !made.ok {
        return Err(format!("Cannot create the sync checkout: {}", made.error));
    }
    let git = |args: &[&str]| run(dir, args, LOCAL, &[]);
    if !cloned {
        let added = git(&["remote", "add", "origin", url]);
        if !added.ok {
            return Err(added.error);
        }
    }
    GitRepo::new(dir).ensure_author()?;
    Ok(cloned)
}

/// A sync checkout. Its branch, remote and SSH settings are looked up once.
#[derive(Debug)]
pub struct GitRepo {
    dir: PathBuf,
    branch: OnceLock<String>,
    remote: OnceLock<String>,
    ssh: OnceLock<Vec<(String, String)>>,
}

impl GitRepo {
    pub fn new(dir: &Path) -> GitRepo {
        GitRepo {
            dir: dir.to_owned(),
            branch: OnceLock::new(),
            remote: OnceLock::new(),
            ssh: OnceLock::new(),
        }
    }

    fn git(&self, args: &[&str]) -> Out {
        run(&self.dir, args, LOCAL, &[])
    }

    fn net(&self, args: &[&str], remote: &str) -> Out {
        let env = self.ssh.get_or_init(|| ssh_reuse_env(&self.dir, remote));
        run(&self.dir, args, NETWORK, env)
    }

    pub fn is_repo(&self) -> bool {
        self.dir.join(".git").exists()
    }

    /// A completed clone may still need its local author after interruption.
    /// Preserve any configured name and email independently.
    pub(super) fn ensure_author(&self) -> Result<(), String> {
        for (key, default) in [
            ("user.name", "VaultOS Sync"),
            ("user.email", "sync@vaultos.local"),
        ] {
            if !self.git(&["config", "--get", key]).ok && !self.git(&["config", key, default]).ok {
                return Err("Could not configure a Git author in this sync checkout".into());
            }
        }
        Ok(())
    }

    /// Compare without exposing the configured URL in messages.
    pub fn matches_origin(&self, url: &str) -> bool {
        let r = self.git(&["config", "--get", "remote.origin.url"]);
        r.ok && r.out == url.trim()
    }

    pub(super) fn recover_commit(&self) -> Result<(), String> {
        #[cfg(unix)]
        locks::recover(
            &self.dir.join(".git"),
            &self.dir,
            self.remote_name().as_deref(),
        )?;
        Ok(())
    }
    pub fn branch(&self) -> Option<String> {
        if let Some(b) = self.branch.get() {
            return Some(b.clone());
        }
        let r = self.git(&["rev-parse", "--abbrev-ref", "HEAD"]);
        (r.ok && !r.out.is_empty()).then(|| self.branch.get_or_init(|| r.out).clone())
    }

    pub fn remote_name(&self) -> Option<String> {
        if let Some(r) = self.remote.get() {
            return Some(r.clone());
        }
        let r = self.git(&["remote"]);
        if !r.ok {
            return None;
        }
        let names: Vec<&str> = r
            .out
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let name = if names.contains(&"origin") {
            "origin"
        } else {
            names.first()?
        };
        Some(self.remote.get_or_init(|| name.to_owned()).clone())
    }

    pub fn head(&self) -> Option<String> {
        let r = self.git(&["rev-parse", "HEAD"]);
        r.ok.then_some(r.out)
    }

    /// A heartbeat identifies this device's snapshot. A peer's push or a
    /// previous heartbeat must not, by itself, change that identifier.
    pub(super) fn last_commit(&self, path: &str) -> Option<String> {
        let r = self.git(&["log", "-1", "--format=%H", "--", path]);
        (r.ok && !r.out.is_empty()).then_some(r.out)
    }

    /// The files under these paths that Git tracks, committed or staged.
    pub fn tracked_paths(&self, paths: &[&str]) -> Result<BTreeSet<String>, String> {
        let mut args = vec!["ls-files", "-z", "--"];
        args.extend_from_slice(paths);
        let r = self.git(&args);
        if !r.ok {
            return Err(r.error);
        }
        Ok(r.out
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect())
    }

    /// The untracked files under these paths that Git's ignore rules hide from `git status`.
    pub fn ignored_paths(&self, paths: &[&str]) -> Result<Vec<String>, String> {
        let mut args = vec![
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--",
        ];
        args.extend_from_slice(paths);
        let r = self.git(&args);
        if !r.ok {
            return Err(r.error);
        }
        Ok(r.out
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect())
    }

    /// Each path that differs from HEAD, staged or not. Files in an untracked folder are
    /// listed one by one.
    pub fn changed_paths(&self) -> Result<Vec<String>, String> {
        self.changed_under(&[])
    }

    pub(super) fn changed_under(&self, paths: &[&str]) -> Result<Vec<String>, String> {
        let mut args = vec![
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=all",
            "--",
        ];
        args.extend_from_slice(paths);
        let r = self.git(&args);
        if !r.ok {
            return Err(r.error);
        }
        Ok(r.out
            .split('\0')
            .filter(|s| s.len() > 3)
            .map(|e| e[3..].to_owned())
            .collect())
    }

    /// Restore only generated paths after the caller has set aside any
    /// uncommitted files. A staged new path has no worktree version in HEAD.
    pub(super) fn restore_generated(&self, paths: &[String]) -> bool {
        if paths.is_empty() {
            return true;
        }
        if self.recover_commit().is_err() {
            return false;
        }
        let files: Vec<_> = paths.iter().map(String::as_str).collect();
        let mut args = vec!["reset", "--quiet", "--"];
        args.extend(&files);
        if !self.git(&args).ok {
            return false;
        }
        let Ok(tracked) = self.tracked_paths(&files) else {
            return false;
        };
        if tracked.is_empty() {
            return true;
        }
        let mut args = vec!["restore", "--worktree", "--source=HEAD", "--"];
        args.extend(tracked.iter().map(String::as_str));
        self.git(&args).ok
    }

    /// Recover exact (binary) ciphertexts from the commit recorded in
    /// the device's private receipt. Never resolve a path supplied by Git.
    pub(super) fn restore_activity(&self, commit: &str, paths: &[String]) -> bool {
        if !(super::is_hex(commit, 40) || super::is_hex(commit, 64)) || paths.is_empty() {
            return false;
        }
        let source = format!("--source={commit}");
        let mut args = vec!["restore", "--worktree", &source, "--"];
        args.extend(paths.iter().map(String::as_str));
        self.git(&args).ok
    }

    /// Check the bytes *in the commit*, independently of Git's index,
    /// ignored paths, filters and the worktree's cached timestamps.
    pub(super) fn committed_files(&self, paths: &[String]) -> bool {
        if paths.is_empty() {
            return true;
        }
        let mut args = vec!["ls-tree", "-z", "HEAD", "--"];
        args.extend(paths.iter().map(String::as_str));
        let tree = self.git(&args);
        if !tree.ok {
            return false;
        }
        let objects: std::collections::HashMap<_, _> = tree
            .out
            .split('\0')
            .filter_map(|e| {
                let (meta, path) = e.split_once('\t')?;
                Some((path, meta.strip_prefix("100644 blob ")?))
            })
            .collect();
        if objects.len() != paths.len()
            || paths.iter().any(|p| {
                !objects.contains_key(p.as_str())
                    || !self
                        .dir
                        .join(p)
                        .symlink_metadata()
                        .is_ok_and(|m| m.is_file())
            })
        {
            return false;
        }
        let mut args = vec!["hash-object", "--no-filters", "--"];
        args.extend(paths.iter().map(String::as_str));
        let raw = self.git(&args);
        let mut hashes = raw.out.split_whitespace();
        raw.ok
            && paths
                .iter()
                .all(|p| objects.get(p.as_str()).copied() == hashes.next())
    }

    pub fn fetch(&self) -> Remote {
        self.fetch_refs(None)
    }

    /// Require the server to advertise the branch. A wildcard fetch can
    /// otherwise leave a stale tracking ref that looks like a fresh decision.
    pub(super) fn fetch_branch(&self) -> Remote {
        self.fetch_refs(self.branch().as_deref())
    }

    fn fetch_refs(&self, branch: Option<&str>) -> Remote {
        let Some(remote) = self.remote_name() else {
            return Remote::fail("NO_REMOTE", "no git remote configured");
        };
        if let Err(error) = self.recover_commit() {
            return Remote::fail("REMOTE_UNREACHABLE", error);
        }
        let tracking = branch.map(|b| format!("+refs/heads/{b}:refs/remotes/{remote}/{b}"));
        let mut args = vec!["fetch", "--quiet", &remote];
        args.extend(tracking.as_deref());
        let r = self.net(&args, &remote);
        if !r.ok {
            return Remote::fail("REMOTE_UNREACHABLE", r.error);
        }
        Remote {
            ok: true,
            ..Remote::default()
        }
    }

    pub fn divergence(&self) -> Result<Divergence, String> {
        let (Some(branch), Some(remote)) = (self.branch(), self.remote_name()) else {
            return Err("no branch or remote".into());
        };
        let r = self.git(&[
            "rev-list",
            "--left-right",
            "--count",
            &format!("{remote}/{branch}...HEAD"),
        ]);
        if !r.ok {
            return Err(r.error);
        }
        let mut n = r.out.split_whitespace().map(|n| n.parse().unwrap_or(0));
        let behind = n.next().unwrap_or(0);
        let ahead = n.next().unwrap_or(0);
        Ok(Divergence { ahead, behind })
    }

    pub fn remote_head(&self) -> Option<String> {
        let (branch, remote) = (self.branch()?, self.remote_name()?);
        let r = self.git(&["rev-parse", &format!("{remote}/{branch}")]);
        r.ok.then_some(r.out)
    }

    /// Read a committed regular file from `at` without touching the working
    /// tree. Refuses symlinks and oversized blobs.
    pub(super) fn committed_file(
        &self,
        at: &str,
        rel: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        let ls = self.git(&["ls-tree", at, "--", rel]);
        if !ls.ok || !(ls.out.starts_with("100644 blob ") || ls.out.starts_with("100755 blob ")) {
            return Err(format!("Committed {rel} is missing or not a regular file"));
        }
        // Read the same object we checked even if the branch moves.
        let object = ls
            .out
            .split_ascii_whitespace()
            .nth(2)
            .filter(|id| matches!(id.len(), 40 | 64) && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| "Invalid Git object name".to_owned())?;
        let size = self.git(&["cat-file", "-s", object]);
        if !size.ok {
            return Err(size.error);
        }
        let bytes_len: usize = size
            .out
            .trim()
            .parse()
            .map_err(|_| "Invalid Git object size".to_owned())?;
        if bytes_len > max_bytes {
            return Err(format!("Committed {rel} exceeds size limit"));
        }
        let mut bytes = Vec::new();
        let show = run_capture(
            &self.dir,
            &["cat-file", "blob", object],
            LOCAL,
            &[],
            Some(&mut bytes),
        );
        if !show.ok {
            return Err(show.error);
        }
        if bytes.len() != bytes_len {
            return Err("Incomplete Git object".into());
        }
        Ok(bytes)
    }

    pub(super) fn rev_file(
        &self,
        rev: &str,
        rel: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        self.committed_file(rev, rel, max_bytes)
    }

    /// Read a committed regular file from the fetched remote-tracking branch
    /// without touching the working tree. Refuses symlinks and oversized blobs.
    pub(super) fn remote_file(&self, rel: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        let (Some(branch), Some(remote)) = (self.branch(), self.remote_name()) else {
            return Err("no branch or remote".into());
        };
        self.committed_file(&format!("{remote}/{branch}"), rel, max_bytes)
    }

    /// List regular filenames directly inside `dir` on the fetched remote
    /// tracking branch without touching the working tree.
    pub(super) fn remote_list_dir(&self, dir: &str) -> Result<Vec<String>, String> {
        let (Some(branch), Some(remote)) = (self.branch(), self.remote_name()) else {
            return Err("no branch or remote".into());
        };
        let remote_ref = format!("{remote}/{branch}");
        let prefix = format!("{dir}/");
        let ls = self.git(&["ls-tree", "--name-only", "-z", &remote_ref, "--", &prefix]);
        if !ls.ok {
            return Err(ls.error);
        }
        Ok(ls
            .out
            .split('\0')
            .filter_map(|p| p.strip_prefix(&prefix))
            .filter(|name| !name.is_empty() && !name.contains('/'))
            .map(str::to_owned)
            .collect())
    }

    pub(super) fn merge_base(&self, a: &str, b: &str) -> Result<String, String> {
        let r = self.git(&["merge-base", a, b]);
        if r.ok && !r.out.is_empty() {
            Ok(r.out)
        } else {
            Err(r.error)
        }
    }

    pub(super) fn diff_paths(&self, from: &str, to: &str) -> Result<Vec<String>, String> {
        let r = self.git(&["diff", "--name-only", "-z", from, to]);
        if !r.ok {
            return Err(r.error);
        }
        Ok(r.out
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect())
    }

    pub(super) fn touches_control_files(&self, from: &str, to: &str) -> Result<bool, String> {
        let r = self.git(&[
            "diff",
            "--quiet",
            from,
            to,
            "--",
            super::MARKER,
            super::AUTHORITY,
            "recipients.txt",
        ]);
        if r.ok {
            Ok(false)
        } else {
            // Confirm both revs are valid so we distinguish a real diff from a bad rev.
            let check = self.git(&["rev-parse", "--verify", from]);
            let check2 = self.git(&["rev-parse", "--verify", to]);
            if check.ok && check2.ok {
                Ok(true)
            } else {
                Err(r.error)
            }
        }
    }

    /// Unregister only the stale Git worktree entry whose `gitdir` points at
    /// `path/.git`. Never runs `git worktree prune`, which would also drop
    /// unrelated worktrees created outside VaultOS.
    pub(super) fn unregister_detached(&self, path: &Path) -> Result<(), String> {
        check_staging_checkout(path)?;
        let common = self.git(&["rev-parse", "--git-common-dir"]);
        if !common.ok || common.out.is_empty() {
            return Err(common.error);
        }
        let common_dir = if Path::new(&common.out).is_absolute() {
            PathBuf::from(&common.out)
        } else {
            self.dir.join(&common.out)
        };
        let worktrees = common_dir.join("worktrees");
        let meta = match std::fs::symlink_metadata(&worktrees) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("Cannot inspect Git worktrees: {e}")),
        };
        if !meta.file_type().is_dir() {
            return Err("Git worktrees path is not a directory".into());
        }
        let expected = normalize_path(&path.join(".git"));
        let entries =
            std::fs::read_dir(&worktrees).map_err(|e| format!("Cannot read Git worktrees: {e}"))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("Cannot read Git worktree entry: {e}"))?;
            let entry_path = entry.path();
            let Ok(entry_meta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if !entry_meta.file_type().is_dir() {
                continue;
            }
            let Ok(bytes) = vaultos_core::fs_safe::read_regular(&entry_path.join("gitdir"), 4096)
            else {
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            let raw = text.trim_end_matches(['\r', '\n']);
            if raw.is_empty() {
                continue;
            }
            let candidate = if Path::new(raw).is_absolute() {
                PathBuf::from(raw)
            } else {
                let base =
                    std::fs::canonicalize(&entry_path).unwrap_or_else(|_| entry_path.clone());
                base.join(raw)
            };
            if normalize_path(&candidate) == expected {
                #[cfg(unix)]
                locks::recover(&entry_path, path, None)?;
                if path.join(".git").is_file() && self.remove_detached(path).is_ok() {
                    continue;
                }
                std::fs::remove_dir_all(&entry_path)
                    .map_err(|e| format!("Cannot unregister stale sync worktree: {e}"))?;
            }
        }
        Ok(())
    }

    /// Build a control commit off the live branch. Even a crash during
    /// rotation or commit cannot strand the branch on a private fork.
    pub(super) fn add_detached(&self, path: &Path, base: &str) -> Result<(), String> {
        check_staging_checkout(path)?;
        self.recover_commit()?;
        self.unregister_detached(path)?;
        let dir = path.to_str().ok_or("Invalid staging path")?;
        let result = self.git(&["worktree", "add", "--quiet", "--detach", "--", dir, base]);
        if result.ok {
            Ok(())
        } else {
            Err(result.error)
        }
    }

    fn remove_detached(&self, path: &Path) -> Result<(), String> {
        check_staging_checkout(path)?;
        let dir = path.to_str().ok_or("Invalid staging path")?;
        let result = self.git(&["worktree", "remove", "--force", "--force", "--", dir]);
        if result.ok {
            Ok(())
        } else {
            Err(result.error)
        }
    }

    pub(super) fn contains(&self, tip: &str, commit: &str) -> Result<bool, String> {
        let base = self.git(&["merge-base", tip, commit]);
        if base.ok {
            Ok(base.out == commit)
        } else {
            Err(base.error)
        }
    }

    pub(super) fn control_state(
        &self,
        base: &str,
        commit: Option<&str>,
    ) -> Result<ControlState, String> {
        let tip = self.remote_head().ok_or("Missing remote sync branch")?;
        if tip == base {
            return Ok(ControlState::Pending);
        }
        if let Some(commit) = commit {
            if self.contains(&tip, commit)? {
                return Ok(ControlState::Delivered(tip));
            }
        }
        if self.contains(&tip, base)? {
            Ok(ControlState::Advanced)
        } else {
            Err("The remote no longer contains the verified control base".into())
        }
    }

    pub(super) fn fast_forward(&self, commit: &str) -> Result<(), String> {
        self.recover_commit()?;
        let result = self.git(&["merge", "--quiet", "--ff-only", commit]);
        if result.ok {
            Ok(())
        } else {
            Err(result.error)
        }
    }

    /// Reset a clean checkout back to a previously verified ancestor commit
    /// when the remote withdraws an unverified fast-forwarded commit.
    pub(super) fn reset_hard(&self, commit: &str) -> Result<(), String> {
        self.recover_commit()?;
        let result = self.git(&["reset", "--quiet", "--hard", commit]);
        if result.ok {
            Ok(())
        } else {
            Err(result.error)
        }
    }

    /// A signed policy must be delivered exactly as reviewed, never
    /// rebased. Read back even after a lost push response. A later push
    /// may already have advanced the branch beyond our commit.
    pub(super) fn push_control(&self, base: &str, commit: &str) -> Remote {
        let (Some(branch), Some(remote)) = (self.branch(), self.remote_name()) else {
            return Remote::fail("NO_REMOTE", "no git remote configured");
        };
        let refspec = format!("{commit}:refs/heads/{branch}");
        let sent = self.net(&["push", "--quiet", &remote, &refspec], &remote);
        let fetched = self.fetch();
        if !fetched.ok {
            return fetched;
        }
        match self.control_state(base, Some(commit)) {
            Ok(ControlState::Delivered(tip)) => Remote {
                ok: true,
                remote_sha: Some(tip),
                ..Remote::default()
            },
            Ok(ControlState::Advanced) => Remote::fail("REMOTE_CHANGED", super::control::RETRY),
            Ok(ControlState::Pending) if !sent.ok => Remote::fail("PUSH_REJECTED", sent.error),
            Ok(ControlState::Pending) => {
                Remote::fail("RECEIPT_UNVERIFIED", "Could not verify remote receipt")
            }
            Err(e) => Remote::fail("GIT_HISTORY_DIVERGED", e),
        }
    }

    /// Commits `paths` as they are in the working tree, and removes `untrack` from the
    /// repository while leaving those files on disk.
    pub fn commit_paths(&self, paths: &[String], message: &str, untrack: &[String]) -> Commit {
        let all: Vec<&str> = paths.iter().chain(untrack).map(String::as_str).collect();
        let done = |committed| Commit {
            ok: true,
            committed,
            sha: self.head(),
            error: String::new(),
        };
        // With no paths, `git add --` adds nothing but `git reset --` would unstage everything.
        if all.is_empty() {
            return done(false);
        }
        let fail_plain = |error: String| Commit {
            ok: false,
            committed: false,
            sha: None,
            error,
        };
        if let Err(error) = self.recover_commit() {
            return fail_plain(error);
        }
        let pre = self.git(&["diff", "--cached", "--no-renames", "--name-status", "-z"]);
        if !pre.ok {
            return fail_plain(pre.error);
        }
        // With renames disabled Git gives a status and one literal path per change.
        // An interrupted add may already have removed a path from the index. Adding
        // that missing path again fails with "pathspec did not match any files".
        let mut deleted = BTreeSet::new();
        let mut unrelated = Vec::new();
        let mut fields = pre.out.split_terminator('\0');
        while let Some(status) = fields.next() {
            let Some(f) = fields.next() else {
                return fail_plain("Incomplete list of staged files".into());
            };
            if !all
                .iter()
                .any(|p| f == *p || f.strip_prefix(p).is_some_and(|r| r.starts_with('/')))
            {
                unrelated.push(f);
                if unrelated.len() == 3 {
                    break;
                }
            }
            if status == "D"
                && self
                    .dir
                    .join(f)
                    .symlink_metadata()
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                deleted.insert(f);
            }
        }
        if !unrelated.is_empty() {
            return fail_plain(format!(
                "Unrelated staged files; refusing to commit: {}",
                unrelated.join(", ")
            ));
        }
        // A failure after `git add` unstages the paths again. Left staged, they made the next
        // commit of other paths refuse, and Git does not rebase over staged changes.
        let fail = |error: String| {
            let mut args = vec!["reset", "--quiet", "--"];
            args.extend_from_slice(&all);
            self.git(&args);
            fail_plain(error)
        };
        if !paths.is_empty() {
            let mut args = vec!["add", "--"];
            args.extend(
                paths
                    .iter()
                    .map(String::as_str)
                    .filter(|p| !deleted.contains(p)),
            );
            if args.len() > 2 {
                let r = self.git(&args);
                if !r.ok {
                    return fail(r.error);
                }
            }
            match self.converted(paths) {
                Ok(c) if c.is_empty() => {}
                Ok(c) => {
                    return fail(format!(
                        "Git would change the bytes of {} (a .gitattributes, info/attributes or line-ending rule); refusing to commit",
                        c.join(", ")
                    ))
                }
                Err(e) => return fail(e),
            }
        }
        if !untrack.is_empty() {
            let mut args = vec!["rm", "--cached", "--quiet", "--ignore-unmatch", "-r", "--"];
            args.extend(untrack.iter().map(String::as_str));
            let r = self.git(&args);
            if !r.ok {
                return fail(r.error);
            }
        }
        let staged = self.git(&["diff", "--cached", "--name-only"]);
        if !staged.ok {
            return fail(staged.error);
        }
        if staged.out.is_empty() {
            return done(false);
        }
        let identity = self.fallback_identity_env();
        let c = run(
            &self.dir,
            &["commit", "--quiet", "-m", message],
            LOCAL,
            &identity,
        );
        if !c.ok {
            return fail(c.error);
        }
        done(true)
    }

    fn fallback_identity_env(&self) -> Vec<(String, String)> {
        let mut env = Vec::new();
        let has_name = self.git(&["config", "--get", "user.name"]);
        if !has_name.ok || has_name.out.trim().is_empty() {
            if std::env::var_os("GIT_AUTHOR_NAME").is_none() {
                env.push(("GIT_AUTHOR_NAME".into(), "VaultOS Sync".into()));
            }
            if std::env::var_os("GIT_COMMITTER_NAME").is_none() {
                env.push(("GIT_COMMITTER_NAME".into(), "VaultOS Sync".into()));
            }
        }
        let has_email = self.git(&["config", "--get", "user.email"]);
        if !has_email.ok || has_email.out.trim().is_empty() {
            if std::env::var_os("GIT_AUTHOR_EMAIL").is_none() {
                env.push(("GIT_AUTHOR_EMAIL".into(), "sync@vaultos.local".into()));
            }
            if std::env::var_os("GIT_COMMITTER_EMAIL").is_none() {
                env.push(("GIT_COMMITTER_EMAIL".into(), "sync@vaultos.local".into()));
            }
        }
        env
    }

    /// Of `paths`, the files whose staged content is not their bytes on disk: an attribute,
    /// filter or line-ending rule changed them on the way into Git, so a digest signed over
    /// the file would not match what peers receive.
    fn converted(&self, paths: &[String]) -> Result<Vec<String>, String> {
        let files: Vec<&str> = paths
            .iter()
            .map(String::as_str)
            .filter(|p| self.dir.join(p).is_file())
            .collect();
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let mut args = vec!["hash-object", "--no-filters", "--"];
        args.extend(&files);
        let raw = self.git(&args);
        if !raw.ok {
            return Err(raw.error);
        }
        let mut args = vec!["ls-files", "--stage", "-z", "--"];
        args.extend(&files);
        let staged = self.git(&args);
        if !staged.ok {
            return Err(staged.error);
        }
        // `<mode> <object> <stage>\t<path>` per entry.
        let index: std::collections::HashMap<&str, &str> = staged
            .out
            .split('\0')
            .filter_map(|e| {
                let (meta, path) = e.split_once('\t')?;
                Some((path, meta.split_whitespace().nth(1)?))
            })
            .collect();
        Ok(files
            .iter()
            .zip(raw.out.split_whitespace())
            .filter(|(f, object)| index.get(*f) != Some(object))
            .map(|(f, _)| (*f).to_owned())
            .collect())
    }

    fn rebase_on_remote(&self) -> Remote {
        if let Err(error) = self.recover_commit() {
            return Remote::fail("COMMIT_FAILED", error);
        }
        let (Some(branch), Some(remote)) = (self.branch(), self.remote_name()) else {
            return Remote::fail("GIT_HISTORY_DIVERGED", "no branch or remote");
        };
        // Replaying even a cleanly merging new file across a scope change
        // would publish ciphertext encrypted for the old set in Git history.
        // Every scope rotation also changes the marker, even on empty projects.
        let upstream = format!("{remote}/{branch}");
        let base = self.git(&["merge-base", "HEAD", &upstream]);
        if !base.ok
            || [&upstream[..], "HEAD"].iter().any(|tip| {
                !self
                    .git(&[
                        "diff",
                        "--quiet",
                        &base.out,
                        tip,
                        "--",
                        super::MARKER,
                        super::AUTHORITY,
                        "recipients.txt",
                    ])
                    .ok
            })
        {
            return Remote::fail("GIT_HISTORY_DIVERGED",
                "Cannot rebase across a sync format, scope or recipient change. Preserve local edits and review docs/SYNC.md");
        }
        // Git refuses to rebase over uncommitted changes to tracked files. That is a dirty
        // checkout, not diverged history, and is reported as one.
        let tracked = self.git(&["status", "--porcelain=v1", "--untracked-files=no"]);
        if tracked.ok && !tracked.out.is_empty() {
            let files: Vec<&str> = tracked
                .out
                .lines()
                .take(3)
                .map(|l| l.get(3..).unwrap_or(l))
                .collect();
            return Remote::fail(
                "LOCAL_SYNC_REPO_DIRTY",
                format!("uncommitted changes block the rebase: {}", files.join(", ")),
            );
        }
        let identity = self.fallback_identity_env();
        let r = run(
            &self.dir,
            &["rebase", "--quiet", &format!("{remote}/{branch}")],
            LOCAL,
            &identity,
        );
        if r.ok {
            return Remote {
                ok: true,
                changed: true,
                ..Remote::default()
            };
        }
        self.git(&["rebase", "--abort"]);
        Remote::fail("GIT_HISTORY_DIVERGED", r.error)
    }

    /// Pushes HEAD and fetches again to confirm the remote holds this commit.
    /// Never blindly rebases onto unverified remote commits or across access changes:
    /// a lost race reports `REMOTE_CHANGED` so the caller verifies the remote first
    /// and regenerates local ciphertext for the current recipient set.
    pub fn push(&self) -> Remote {
        let (Some(branch), Some(remote)) = (self.branch(), self.remote_name()) else {
            return Remote::fail("NO_REMOTE", "no git remote configured");
        };
        let refspec = format!("HEAD:{branch}");
        let r = self.net(&["push", "--quiet", &remote, &refspec], &remote);
        if !r.ok {
            let f = self.fetch();
            if !f.ok {
                return Remote::fail("REMOTE_UNREACHABLE", f.error);
            }
            if self.divergence().is_ok_and(|d| d.behind > 0) {
                return Remote::fail(
                    "REMOTE_CHANGED",
                    "The remote has newer commits. Pull and verify before pushing.",
                );
            }
            return Remote::fail("PUSH_REJECTED", r.error);
        }
        let readback = self.net(&["fetch", "--quiet", &remote], &remote);
        let head = self.head();
        if !readback.ok || head.is_none() || self.remote_head() != head {
            return Remote::fail("RECEIPT_UNVERIFIED", "Could not verify remote receipt");
        }
        Remote {
            ok: true,
            remote_sha: head,
            ..Remote::default()
        }
    }

    /// Brings the checkout up to the already-fetched remote tracking branch:
    /// fast-forward, or rebase this device's own commits on top.
    pub fn merge_fetched(&self) -> Remote {
        if let Err(error) = self.recover_commit() {
            return Remote::fail("COMMIT_FAILED", error);
        }
        let div = match self.divergence() {
            Ok(d) => d,
            Err(e) => return Remote::fail("GIT_HISTORY_DIVERGED", e),
        };
        if div.behind == 0 {
            return Remote {
                ok: true,
                ..Remote::default()
            };
        }
        if div.ahead > 0 {
            return self.rebase_on_remote();
        }
        let (Some(branch), Some(remote)) = (self.branch(), self.remote_name()) else {
            return Remote::fail("GIT_HISTORY_DIVERGED", "no branch or remote");
        };
        let r = self.git(&[
            "merge",
            "--quiet",
            "--ff-only",
            &format!("{remote}/{branch}"),
        ]);
        if !r.ok {
            return Remote::fail("GIT_HISTORY_DIVERGED", r.error);
        }
        Remote {
            ok: true,
            changed: true,
            ..Remote::default()
        }
    }

    /// Brings the checkout up to the remote: fast-forward, or rebase this device's own
    /// commits on top.
    pub fn pull_ff(&self) -> Remote {
        let f = self.fetch_branch();
        if !f.ok {
            return f;
        }
        self.merge_fetched()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_add_respects_recreated_files_and_unrelated_staged_deletions() {
        let root = tempfile::tempdir().expect("checkout");
        let git = GitRepo::new(root.path());
        for args in [
            &["init", "-q", "-b", "main"][..],
            &["config", "user.email", "test@example.invalid"],
            &["config", "user.name", "Test"],
        ] {
            assert!(git.git(args).ok);
        }
        let paths = ["one".to_owned(), "two".to_owned()];
        for name in &paths {
            std::fs::write(root.path().join(name), b"before").expect("fixture");
        }
        assert!(git.commit_paths(&paths, "initial", &[]).committed);
        assert!(git.git(&["rm", "--", "one", "two"]).ok);
        std::fs::write(root.path().join("one"), b"new").expect("recreated");
        assert!(!git.commit_paths(&paths[..1], "refuse unrelated", &[]).ok);
        assert!(git.tracked_paths(&["."]).expect("index").is_empty());
        assert!(git.commit_paths(&paths, "resume", &[]).committed);
        assert!(git.git(&["show", "HEAD:one"]).out == "new");
        assert!(!git.git(&["show", "HEAD:two"]).ok);
        assert!(git.git(&["rm", "--", "one"]).ok);
        assert!(
            git.commit_paths(&paths[..1], "last deletion", &[])
                .committed
        );
        assert!(git.changed_paths().expect("clean").is_empty());
    }

    #[test]
    fn errors_never_carry_url_credentials() {
        let e = "fatal: unable to access 'https://user:synthetic-pass@git.example.invalid/r.git?token=synthetic-token': Could not resolve host";
        let s = scrub_urls(e);
        assert!(
            !s.contains("synthetic-pass") && !s.contains("synthetic-token"),
            "{s}"
        );
        assert!(
            s.contains("https://***@git.example.invalid/r.git?***'"),
            "{s}"
        );
        assert_eq!(
            scrub_urls("ssh://git.example.invalid/r.git and git@host:r.git"),
            "ssh://git.example.invalid/r.git and git@host:r.git"
        );
    }

    #[test]
    fn commits_without_local_identity_and_preserves_user_identity() {
        let root = tempfile::tempdir().expect("tempdir");
        let repo = root.path().join("cloned");
        assert!(Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-q", "-b", "main"])
            .arg(&repo)
            .status()
            .expect("git init")
            .success());
        let git = GitRepo::new(&repo);
        std::fs::write(repo.join("one"), b"first").expect("write");
        let first = git.commit_paths(&["one".into()], "first", &[]);
        assert!(first.committed, "{:?}", first.error);
        // Never mutate local .git/config to inject a fallback identity.
        assert!(!git.git(&["config", "--local", "--get", "user.name"]).ok);
        assert!(!git.git(&["config", "--local", "--get", "user.email"]).ok);

        // When the user configured an identity, keep it untouched.
        assert!(git.git(&["config", "user.name", "Custom User"]).ok);
        assert!(
            git.git(&["config", "user.email", "custom@example.invalid"])
                .ok
        );
        std::fs::write(repo.join("two"), b"second").expect("write");
        let second = git.commit_paths(&["two".into()], "second", &[]);
        assert!(second.committed, "{:?}", second.error);
        let author = git.git(&["log", "-1", "--format=%an <%ae>"]);
        assert!(author.ok);
        assert_eq!(author.out, "Custom User <custom@example.invalid>");
    }
}
