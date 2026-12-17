//! A killed Git can leave a lock before replacing the index or updating HEAD.
//! The lock is scratch space. Never install its contents, reset the index or
//! move a ref. Git will stage the verified files and do the commit again.

use nix::fcntl::{Flock, FlockArg};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vaultos_core::fs_safe::{read_regular, regular_file};
use zeroize::Zeroize;

const BUSY: &str = "Git may still be updating the sync checkout. Let it finish and retry sync.";
const START_TIME_MARGIN: Duration = Duration::from_millis(500);
const STALE_UNINSPECTABLE_AGE: Duration = Duration::from_secs(60);
/// How long to let a finishing Git command, or a process that only briefly
/// inherited our descriptors, go away before calling the lock busy.
const IDLE_RETRIES: [u64; 4] = [50, 100, 250, 500];
const IDLE_LIMIT: Duration = Duration::from_secs(5);

struct ZeroizingArgv(Vec<String>);

impl Drop for ZeroizingArgv {
    fn drop(&mut self) {
        for arg in &mut self.0 {
            arg.zeroize();
        }
    }
}

struct GitProc {
    pid: u32,
    uid: u32,
    comm: String,
}

struct ProcInfo {
    start_time: Option<SystemTime>,
    cwd: Option<PathBuf>,
    argv: Option<ZeroizingArgv>,
    open_in_repo: Option<bool>,
}

struct RepoPaths {
    targets: Vec<PathBuf>,
}

impl RepoPaths {
    fn new(dir: &Path, checkout: &Path) -> Self {
        let mut targets = Vec::new();
        for p in [dir, checkout] {
            let norm = normalize_path(p);
            if !targets.contains(&norm) {
                targets.push(norm);
            }
            if let Ok(canon) = fs::canonicalize(p) {
                if !targets.contains(&canon) {
                    targets.push(canon);
                }
            }
        }
        Self { targets }
    }

    fn matches_path(&self, path: &Path) -> bool {
        let norm = normalize_path(path);
        if self.targets.iter().any(|t| norm.starts_with(t)) {
            return true;
        }
        if let Ok(canon) = fs::canonicalize(path) {
            if self.targets.iter().any(|t| canon.starts_with(t)) {
                return true;
            }
        }
        false
    }

    fn matches_argv(&self, argv: &[String], cwd: Option<&Path>) -> bool {
        for arg in argv.iter().skip(1) {
            let candidates = [
                Some(arg.as_str()),
                arg.split_once('=').map(|(_, rhs)| rhs),
                arg.strip_prefix("-C").filter(|rest| !rest.is_empty()),
            ];
            for raw in candidates.into_iter().flatten() {
                if raw.is_empty() || raw.starts_with('-') {
                    continue;
                }
                let p = Path::new(raw);
                let resolved = if p.is_absolute() {
                    p.to_path_buf()
                } else if let Some(base) = cwd {
                    base.join(p)
                } else {
                    continue;
                };
                if self.matches_path(&resolved) {
                    return true;
                }
            }
        }
        false
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Long-lived Git helpers that never acquire index or ref locks.
fn is_harmless_helper(comm: &str, argv: Option<&[String]>) -> bool {
    if comm == "git-fsmonitor--daemon" || comm == "git-credential-cache--daemon" {
        return true;
    }
    let Some(args) = argv else {
        return false;
    };
    if comm == "git-cat-file" {
        return args
            .iter()
            .skip(1)
            .any(|a| a == "--batch" || a.starts_with("--batch-") || a.starts_with("--batch="));
    }
    // Find the Git subcommand past top-level flags (e.g. `-C <path>`, `--git-dir <path>`, `-c k=v`).
    let mut i = 1usize;
    let mut subcommand: Option<&str> = None;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(
            a,
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--config-env"
        ) {
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        subcommand = Some(a);
        i += 1;
        break;
    }
    match subcommand {
        Some("fsmonitor--daemon" | "credential-cache--daemon") => true,
        Some("cat-file") => args[i..]
            .iter()
            .any(|a| a == "--batch" || a.starts_with("--batch-") || a.starts_with("--batch=")),
        _ => false,
    }
}

fn git_processes() -> Result<Vec<GitProc>, String> {
    let mut ps = Command::new("/bin/ps");
    ps.stdin(Stdio::null())
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-A", "-ww", "-o", "pid=,uid=,stat=,comm="]);
    let list = super::capture(ps, Duration::from_secs(2), None);
    if !list.ok || list.out.is_empty() {
        return Err(BUSY.into());
    }
    let mut running = Vec::new();
    for row in list.out.lines() {
        let (pid, rest) = row
            .trim_start()
            .split_once(char::is_whitespace)
            .ok_or(BUSY)?;
        let (uid, rest) = rest
            .trim_start()
            .split_once(char::is_whitespace)
            .ok_or(BUSY)?;
        let (state, command) = rest
            .trim_start()
            .split_once(char::is_whitespace)
            .ok_or(BUSY)?;
        let name = command.trim().rsplit('/').next().ok_or(BUSY)?;
        if !state.starts_with('Z') && (name == "git" || name.starts_with("git-")) {
            running.push(GitProc {
                pid: pid.parse().map_err(|_| BUSY)?,
                uid: uid.parse().map_err(|_| BUSY)?,
                comm: name.to_owned(),
            });
        }
    }
    Ok(running)
}

fn process_alive(pid: u32) -> bool {
    let Ok(raw) = nix::libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: kill(pid, 0) only probes process existence and sends no signal.
    let rc = unsafe { nix::libc::kill(raw, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(nix::libc::EPERM)
}

#[cfg(target_os = "linux")]
fn inspect_process(pid: u32, repo: &RepoPaths) -> ProcInfo {
    let start_time = linux_start_time(pid);
    let cwd = fs::read_link(format!("/proc/{pid}/cwd")).ok();
    let argv = fs::read(format!("/proc/{pid}/cmdline")).ok().map(|raw| {
        let mut raw = zeroize::Zeroizing::new(raw);
        while raw.last() == Some(&0) {
            raw.pop();
        }
        let args = if raw.is_empty() {
            Vec::new()
        } else {
            raw.split(|&b| b == 0)
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect()
        };
        ZeroizingArgv(args)
    });
    let open_in_repo = fs::read_dir(format!("/proc/{pid}/fd")).ok().map(|entries| {
        for entry in entries.flatten() {
            if let Ok(target) = fs::read_link(entry.path()) {
                if repo.matches_path(&target) {
                    return true;
                }
            }
        }
        false
    });
    ProcInfo {
        start_time,
        cwd,
        argv,
        open_in_repo,
    }
}

#[cfg(target_os = "linux")]
fn linux_start_time(pid: u32) -> Option<SystemTime> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after_comm = stat.rsplit_once(')')?.1;
    // Field 22 (starttime) is index 19 after the closing ')' (field 3 = index 0).
    let ticks: u64 = after_comm.split_whitespace().nth(19)?.parse().ok()?;
    // SAFETY: sysconf(_SC_CLK_TCK) is a read-only POSIX query.
    let hz = unsafe { nix::libc::sysconf(nix::libc::_SC_CLK_TCK) };
    if hz <= 0 {
        return None;
    }
    let hz = hz as u64;
    let boot = fs::read_to_string("/proc/stat").ok()?;
    let btime: u64 = boot
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    let secs = btime.checked_add(ticks / hz)?;
    let nanos = ((ticks % hz) * 1_000_000_000 / hz) as u32;
    Some(UNIX_EPOCH + Duration::new(secs, nanos))
}

#[cfg(target_os = "macos")]
fn inspect_process(pid: u32, _repo: &RepoPaths) -> ProcInfo {
    let Ok(raw_pid) = nix::libc::pid_t::try_from(pid) else {
        return ProcInfo {
            start_time: None,
            cwd: None,
            argv: None,
            open_in_repo: None,
        };
    };
    let start_time = macos_start_time(raw_pid);
    let cwd = macos_cwd(raw_pid);
    let argv = macos_argv(raw_pid);
    ProcInfo {
        start_time,
        cwd,
        argv,
        open_in_repo: None,
    }
}

#[cfg(target_os = "macos")]
fn macos_start_time(pid: nix::libc::pid_t) -> Option<SystemTime> {
    let mut info = std::mem::MaybeUninit::<nix::libc::proc_bsdinfo>::uninit();
    let len = std::mem::size_of::<nix::libc::proc_bsdinfo>() as nix::libc::c_int;
    // SAFETY: PROC_PIDTBSDINFO writes a proc_bsdinfo record into the supplied buffer.
    let got = unsafe {
        nix::libc::proc_pidinfo(
            pid,
            nix::libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            len,
        )
    };
    if got != len {
        return None;
    }
    // SAFETY: proc_pidinfo populated the entire struct above.
    let info = unsafe { info.assume_init() };
    let nanos = u32::try_from(info.pbi_start_tvusec.saturating_mul(1000)).unwrap_or(0);
    Some(UNIX_EPOCH + Duration::new(info.pbi_start_tvsec, nanos))
}

#[cfg(target_os = "macos")]
fn macos_cwd(pid: nix::libc::pid_t) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let mut info = std::mem::MaybeUninit::<nix::libc::proc_vnodepathinfo>::uninit();
    let len = std::mem::size_of::<nix::libc::proc_vnodepathinfo>() as nix::libc::c_int;
    // SAFETY: PROC_PIDVNODEPATHINFO writes a proc_vnodepathinfo record into the supplied buffer.
    let got = unsafe {
        nix::libc::proc_pidinfo(
            pid,
            nix::libc::PROC_PIDVNODEPATHINFO,
            0,
            info.as_mut_ptr().cast(),
            len,
        )
    };
    if got != len {
        return None;
    }
    // SAFETY: proc_pidinfo populated the entire struct above.
    let info = unsafe { info.assume_init() };
    let bytes: Vec<u8> = info
        .pvi_cdir
        .vip_path
        .iter()
        .flatten()
        .map(|&c| c as u8)
        .take_while(|&b| b != 0)
        .collect();
    if bytes.is_empty() {
        return None;
    }
    Some(PathBuf::from(OsString::from_vec(bytes)))
}

#[cfg(target_os = "macos")]
fn macos_argv(pid: nix::libc::pid_t) -> Option<ZeroizingArgv> {
    let mut mib = [nix::libc::CTL_KERN, nix::libc::KERN_PROCARGS2, pid];
    let mut size: nix::libc::size_t = 0;
    // SAFETY: First sysctl call queries the required buffer size with null output pointer.
    if unsafe {
        nix::libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as nix::libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || size < 4
    {
        return None;
    }
    let mut buf = zeroize::Zeroizing::new(vec![0u8; size]);
    // SAFETY: Buffer has `size` writable bytes matching `size` passed to sysctl.
    if unsafe {
        nix::libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as nix::libc::c_uint,
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || size < 4
    {
        return None;
    }
    let data = &buf[..size];
    let argc = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
    if argc <= 0 {
        return None;
    }
    let mut pos = 4usize;
    // Skip exec_path and trailing NUL padding before argv[0].
    while pos < data.len() && data[pos] != 0 {
        pos += 1;
    }
    while pos < data.len() && data[pos] == 0 {
        pos += 1;
    }
    let mut args = Vec::with_capacity((argc as usize).min(64));
    for _ in 0..argc {
        if pos >= data.len() {
            break;
        }
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        args.push(String::from_utf8_lossy(&data[start..pos]).into_owned());
        if pos < data.len() {
            pos += 1;
        }
    }
    Some(ZeroizingArgv(args))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn inspect_process(_pid: u32, _repo: &RepoPaths) -> ProcInfo {
    ProcInfo {
        start_time: None,
        cwd: None,
        argv: None,
        open_in_repo: None,
    }
}

/// Only a Git process that could plausibly own THIS repository's lock may block recovery.
/// Arguments are inspected transiently in memory and never logged, stored or returned.
fn could_own_lock(
    proc: &GitProc,
    euid: u32,
    repo: &RepoPaths,
    newest_lock: SystemTime,
    lock_is_old: bool,
) -> bool {
    if proc.uid != euid && proc.uid != 0 {
        return false;
    }
    if is_harmless_helper(&proc.comm, None) {
        return false;
    }
    let info = inspect_process(proc.pid, repo);
    if !process_alive(proc.pid) {
        return false;
    }
    if let Some(start) = info.start_time {
        if let Ok(after) = start.duration_since(newest_lock) {
            if after > START_TIME_MARGIN {
                return false;
            }
        }
    }
    let argv_slice = info.argv.as_ref().map(|a| a.0.as_slice());
    if is_harmless_helper(&proc.comm, argv_slice) {
        return false;
    }
    if info.cwd.as_deref().is_some_and(|c| repo.matches_path(c)) {
        return true;
    }
    if info.open_in_repo == Some(true) {
        return true;
    }
    if argv_slice.is_some_and(|a| repo.matches_argv(a, info.cwd.as_deref())) {
        return true;
    }
    let inspected = info.argv.is_some() && (info.cwd.is_some() || info.open_in_repo.is_some());
    if inspected {
        return false;
    }
    // Uninspectable process (e.g. another user's or EPERM): never block forever
    // once the lock is clearly old and nothing tied to this repository is alive.
    !lock_is_old
}

fn blocking_git_pids(
    repo: &RepoPaths,
    newest_lock: SystemTime,
    lock_is_old: bool,
) -> Result<BTreeSet<u32>, String> {
    let euid = vaultos_core::session::euid();
    let procs = git_processes()?;
    let mut owners = BTreeSet::new();
    for proc in procs {
        if could_own_lock(&proc, euid, repo, newest_lock, lock_is_old) {
            owners.insert(proc.pid);
        }
    }
    Ok(owners)
}

fn ensure_no_repo_git(
    dir: &Path,
    checkout: &Path,
    newest_lock: SystemTime,
    oldest_lock_age: Duration,
) -> Result<(), String> {
    let repo = RepoPaths::new(dir, checkout);
    let lock_is_old = oldest_lock_age >= STALE_UNINSPECTABLE_AGE;
    // A Git process that started after we opened the lock cannot have
    // created it. Give short-lived processes (including an orphaned child
    // finishing the interrupted command) a chance to exit.
    let mut owners = blocking_git_pids(&repo, newest_lock, lock_is_old)?;
    for delay in [10, 40, 100, 250] {
        if owners.is_empty() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(delay));
        let active = blocking_git_pids(&repo, newest_lock, lock_is_old)?;
        owners.retain(|pid| active.contains(pid));
    }
    if owners.is_empty() {
        Ok(())
    } else {
        Err(BUSY.into())
    }
}

struct Candidate {
    path: PathBuf,
    file: Flock<File>,
    modified: SystemTime,
}

impl Candidate {
    fn open(path: PathBuf) -> Result<Option<Self>, String> {
        if regular_file(&path, true, u64::MAX)
            .map_err(|_| BUSY)?
            .is_none()
        {
            return Ok(None);
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&path)
            .map_err(|_| BUSY)?;
        // Serialize two simultaneous recovery attempts on the same inode.
        // Git itself uses exclusive creation, not this advisory lock.
        let file = Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|_| BUSY)?;
        let modified = file
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or_else(|_| SystemTime::now());
        Ok(Some(Self {
            path,
            file,
            modified,
        }))
    }

    // Check only this lock and checkout. Giving lsof the lock as stdin
    // and the checkout as cwd supplies a positive control for each lookup.
    // In particular, never interpret empty output as proof of abandonment.
    fn ensure_idle(&self, checkout: &Path) -> Result<(), String> {
        let started = Instant::now();
        for delay in IDLE_RETRIES {
            if self.check_idle(checkout).is_ok() {
                return Ok(());
            }
            if started.elapsed() > IDLE_LIMIT {
                break;
            }
            std::thread::sleep(Duration::from_millis(delay));
        }
        self.check_idle(checkout)
    }

    fn check_idle(&self, checkout: &Path) -> Result<(), String> {
        let lsof = if cfg!(target_os = "macos") {
            "/usr/sbin/lsof"
        } else {
            "/usr/bin/lsof"
        };
        if !Path::new(lsof).is_file() {
            // Minimal servers may lack lsof. The mandatory process check
            // below still applies to every lock.
            return Ok(());
        }
        let mut cmd = Command::new(lsof);
        cmd.env_clear()
            .env("LC_ALL", "C")
            .current_dir(checkout)
            .stdin(Stdio::from(self.file.try_clone().map_err(|_| BUSY)?))
            .args(["-nP", "-Fpcft", "--"])
            .arg(checkout)
            .arg(&self.path);
        let list = super::capture(cmd, Duration::from_secs(5), None);
        if list.ok && idle_report(&list.out, std::process::id()) {
            Ok(())
        } else {
            Err(BUSY.into())
        }
    }

    fn remove(self) -> Result<(), String> {
        let opened = self.file.metadata().map_err(|_| BUSY)?;
        let Some(current) = regular_file(&self.path, true, u64::MAX).map_err(|_| BUSY)? else {
            return Ok(());
        };
        if current.uid() != vaultos_core::session::euid()
            || (opened.dev(), opened.ino()) != (current.dev(), current.ino())
        {
            return Err(BUSY.into());
        }
        fs::remove_file(&self.path).map_err(|_| BUSY.into())
    }
}

/// Only an open regular file can be the lock. A directory descriptor
/// alone (for example, a file watcher) is harmless. Git in this checkout
/// still counts as a possible writer after it closes the file.
fn idle_report(report: &str, our_pid: u32) -> bool {
    let mut us = false;
    let mut probe = false;
    let mut lock = false;
    let mut checkout = false;
    let mut complete = false;
    for line in report.lines() {
        if let Some(id) = line.strip_prefix('p') {
            let Ok(pid) = id.parse::<u32>() else {
                return false;
            };
            us = pid == our_pid;
            probe = false;
            lock = false;
            checkout = false;
        } else if let Some(name) = line.strip_prefix('c') {
            let name = name.rsplit('/').next().unwrap_or_default();
            probe = name == "lsof";
            if name == "git" || name.starts_with("git-") {
                return false;
            }
        } else if probe {
            lock |= line == "f0";
            checkout |= line == "fcwd";
            complete |= lock && checkout;
        } else if !us && line == "tREG" {
            return false;
        }
    }
    complete
}

/// `remote` names the remote whose tracking ref a killed fetch or push may have
/// left locked.
pub(super) fn recover(dir: &Path, checkout: &Path, remote: Option<&str>) -> Result<(), String> {
    // A private staging checkout has a .git pointer file and is rebuilt
    // separately. Never follow that pointer or a symlink to remove a lock.
    if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Ok(());
    }
    let mut paths = vec![dir.join("index.lock"), dir.join("HEAD.lock")];
    if let Ok(head) = read_regular(&dir.join("HEAD"), 4096) {
        if let Some(branch) = std::str::from_utf8(&head)
            .ok()
            .and_then(|s| s.trim_end().strip_prefix("ref: refs/heads/"))
        {
            let tracking = remote.map(|r| Path::new("refs/remotes").join(r));
            for parent in std::iter::once(Path::new("refs/heads").to_path_buf()).chain(tracking) {
                let mut path = dir.to_path_buf();
                for part in parent.join(branch).components() {
                    let Component::Normal(name) = part else {
                        return Err(BUSY.into());
                    };
                    path.push(name);
                    if path.symlink_metadata().is_ok_and(|m| m.is_symlink()) {
                        return Err(BUSY.into());
                    }
                }
                path.as_mut_os_string().push(".lock");
                paths.push(path);
            }
        }
    }
    let mut candidates = Vec::new();
    for path in paths {
        if let Some(file) = Candidate::open(path)? {
            candidates.push(file);
        }
    }
    let target_checkout = if checkout.is_dir() { checkout } else { dir };
    for candidate in &candidates {
        candidate.ensure_idle(target_checkout)?;
    }
    if !candidates.is_empty() {
        let now = SystemTime::now();
        let newest_lock = candidates.iter().map(|c| c.modified).max().unwrap_or(now);
        let min_lock_age = candidates
            .iter()
            .map(|c| now.duration_since(c.modified).unwrap_or_default())
            .min()
            .unwrap_or_default();
        // A prepared `git --git-dir … update-ref --stdin` transaction can
        // be alive outside this checkout with every lock descriptor closed.
        // Even a successful lsof lookup cannot rule out such a writer.
        ensure_no_repo_git(dir, target_checkout, newest_lock, min_lock_age)?;
        for candidate in candidates {
            candidate.remove()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::symlink;
    use std::process::Child;

    struct LiveHelper {
        child: Child,
    }

    impl Drop for LiveHelper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    fn init_repo(path: &Path) {
        assert!(Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-q", "-b", "main"])
            .arg(path)
            .status()
            .expect("init")
            .success());
    }

    fn spawn_unrelated_cat_file(repo: &Path) -> LiveHelper {
        let child = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start unrelated git cat-file --batch");
        LiveHelper { child }
    }

    fn maybe_spawn_unrelated_fsmonitor(repo: &Path) -> Option<LiveHelper> {
        let check = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["fsmonitor--daemon", "status"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let stderr = String::from_utf8_lossy(&check.stderr);
        if stderr.contains("not a git command") || stderr.contains("not supported") {
            return None;
        }
        let mut child = Command::new("git")
            .current_dir(repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["fsmonitor--daemon", "run"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        std::thread::sleep(Duration::from_millis(50));
        if child.try_wait().ok().flatten().is_some() {
            return None;
        }
        Some(LiveHelper { child })
    }

    #[test]
    fn prepared_transaction_outside_checkout_owns_closed_locks_until_exit() {
        let root = tempfile::tempdir().expect("temporary root");
        let repo = root.path().join("checkout");
        let dir = repo.join(".git");
        init_repo(&repo);
        let status = root.path().join("transaction");
        let mut child = Command::new("git")
            .current_dir(root.path())
            .env("HOME", root.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("--git-dir")
            .arg(&dir)
            .args(["update-ref", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(File::create(&status).expect("status"))
            .spawn()
            .expect("start external Git");
        // Asking Git to verify an unborn branch acquires its lock without
        // changing it. Keep the pipe open so it waits for commit or abort.
        child
            .stdin
            .as_mut()
            .expect("pipe")
            .write_all(b"start\nverify HEAD\nprepare\n")
            .expect("prepare");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !fs::read_to_string(&status)
            .expect("status")
            .contains("prepare: ok")
        {
            assert!(child.try_wait().expect("Git status").is_none() && Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
        }
        let branch = dir.join("refs/heads/main.lock");
        let protected = recover(&dir, &repo, Some("origin")).is_err() && branch.is_file();
        child.kill().expect("kill Git");
        child.wait().expect("Git status");
        assert!(protected, "a live transaction retained its lock");
        recover(&dir, &repo, Some("origin")).expect("recover abandoned transaction");
        assert!(!branch.exists() && !dir.join("HEAD.lock").exists());
    }

    #[test]
    fn unrelated_long_lived_git_helpers_do_not_block_recovery() {
        let root = tempfile::tempdir().expect("temporary root");
        let other = root.path().join("unrelated-repo");
        let repo = root.path().join("sync-checkout");
        let dir = repo.join(".git");
        init_repo(&other);
        init_repo(&repo);

        // Start unrelated long-lived Git processes BEFORE the abandoned lock is created.
        let _cat = spawn_unrelated_cat_file(&other);
        let _fsmon = maybe_spawn_unrelated_fsmonitor(&other);
        // Also keep a live non-helper transaction running in the OTHER repository.
        let other_status = root.path().join("other-tx");
        let mut other_tx = Command::new("git")
            .current_dir(root.path())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .arg("--git-dir")
            .arg(other.join(".git"))
            .args(["update-ref", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(File::create(&other_status).expect("other status"))
            .spawn()
            .expect("start other repo update-ref");
        other_tx
            .stdin
            .as_mut()
            .expect("pipe")
            .write_all(b"start\nverify HEAD\nprepare\n")
            .expect("prepare other");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !fs::read_to_string(&other_status)
            .expect("status")
            .contains("prepare: ok")
        {
            assert!(
                other_tx.try_wait().expect("other status").is_none() && Instant::now() < deadline
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let _other_guard = LiveHelper { child: other_tx };

        // Wait briefly so the lock is unambiguously newer than the unrelated helpers.
        std::thread::sleep(Duration::from_millis(20));
        let index_lock = dir.join("index.lock");
        fs::write(&index_lock, b"").expect("plant abandoned lock");

        // Recovery on THIS repository must succeed immediately on the first retry.
        recover(&dir, &repo, Some("origin"))
            .expect("unrelated git processes must not block recovery");
        assert!(!index_lock.exists());
    }

    #[test]
    fn helper_and_repo_path_matching_rules() {
        assert!(is_harmless_helper("git-fsmonitor--daemon", None));
        assert!(is_harmless_helper("git-credential-cache--daemon", None));
        assert!(is_harmless_helper(
            "git",
            Some(&[
                "git".into(),
                "-C".into(),
                "/tmp/other".into(),
                "fsmonitor--daemon".into(),
                "run".into(),
            ])
        ));
        assert!(is_harmless_helper(
            "git",
            Some(&["git".into(), "cat-file".into(), "--batch-check".into(),])
        ));
        assert!(!is_harmless_helper(
            "git",
            Some(&[
                "git".into(),
                "cat-file".into(),
                "blob".into(),
                "HEAD:a".into()
            ])
        ));
        assert!(!is_harmless_helper(
            "git",
            Some(&[
                "git".into(),
                "--git-dir".into(),
                "/tmp/r/.git".into(),
                "update-ref".into(),
                "--stdin".into(),
            ])
        ));

        let root = tempfile::tempdir().expect("tempdir");
        let repo = root.path().join("checkout");
        let dir = repo.join(".git");
        fs::create_dir_all(&dir).expect("mkdir");
        let matcher = RepoPaths::new(&dir, &repo);
        assert!(matcher.matches_argv(
            &[
                "git".into(),
                "--git-dir".into(),
                dir.to_string_lossy().into_owned(),
                "update-ref".into(),
                "--stdin".into(),
            ],
            Some(root.path()),
        ));
        assert!(matcher.matches_argv(
            &[
                "git".into(),
                format!("--git-dir={}", dir.to_string_lossy()),
                "status".into(),
            ],
            None,
        ));
        assert!(matcher.matches_argv(
            &[
                "git".into(),
                "--git-dir".into(),
                "checkout/.git".into(),
                "update-ref".into(),
            ],
            Some(root.path()),
        ));
        assert!(!matcher.matches_argv(
            &[
                "git".into(),
                "--git-dir".into(),
                root.path()
                    .join("other/.git")
                    .to_string_lossy()
                    .into_owned(),
                "update-ref".into(),
            ],
            Some(root.path()),
        ));
    }

    #[test]
    fn require_both_lookups_and_refuse_open_files_or_git_between_close_and_rename() {
        let sample = "p10\nclsof\nfcwd\ntDIR\nf0\ntREG\n";
        assert!(!idle_report("", 1));
        assert!(!idle_report("p10\nclsof\nfcwd\ntDIR\n", 1));
        assert!(idle_report(&format!("{sample}p11\ncwatcher\nf4\ntDIR"), 1));
        assert!(!idle_report(&format!("{sample}p11\ncwriter\nf7\ntREG"), 1));
        assert!(!idle_report(&format!("{sample}p11\ncgit\nfcwd\ntDIR"), 1));
        assert!(idle_report(&format!("{sample}p1\ncvaultos\nf4\ntREG"), 1));
    }

    #[test]
    fn a_lock_held_open_for_a_moment_is_recovered_and_one_still_held_is_not() {
        for (seconds, recovered) in [("0.2", true), ("30", false)] {
            let root = tempfile::tempdir().expect("root");
            init_repo(root.path());
            let dir = root.path().join(".git");
            let lock = dir.join("index.lock");
            fs::write(&lock, b"").expect("plant lock");
            let mut holder = LiveHelper {
                child: Command::new("sleep")
                    .arg(seconds)
                    .stdin(File::open(&lock).expect("open lock"))
                    .spawn()
                    .expect("holder"),
            };
            let result = recover(&dir, root.path(), None);
            assert_eq!(result.is_ok(), recovered, "held for {seconds}s: {result:?}");
            assert_eq!(lock.exists(), !recovered);
            let _ = holder.child.kill();
            let _ = holder.child.wait();
        }
    }

    #[test]
    fn only_the_opened_lock_is_eligible_for_removal() {
        let root = tempfile::tempdir().expect("checkout");
        let lock = root.path().join("index.lock");
        fs::write(&lock, b"").expect("lock");
        let first = Candidate::open(lock.clone())
            .expect("inspect")
            .expect("lock");
        assert!(
            Candidate::open(lock.clone()).is_err(),
            "another recovery holds the inode"
        );
        fs::rename(&lock, root.path().join("previous")).expect("retire");
        fs::write(&lock, b"replacement").expect("replace");
        assert!(first.remove().is_err());
        assert!(fs::read(&lock).expect("preserved") == b"replacement");
    }

    #[test]
    fn refuses_links_and_leaves_other_branches_alone() {
        let root = tempfile::tempdir().expect("checkout");
        let repo = root.path();
        let dir = repo.join(".git");
        let heads = dir.join("refs/heads");
        fs::create_dir_all(&heads).expect("refs");
        fs::write(dir.join("HEAD"), b"ref: refs/heads/feature/test\n").expect("HEAD");
        let other = heads.join("other.lock");
        fs::write(&other, b"").expect("other");
        let outside = repo.join("outside");
        fs::create_dir(&outside).expect("other directory");
        fs::write(outside.join("test.lock"), b"").expect("outside lock");
        let branch = heads.join("feature");
        symlink(&outside, &branch).expect("link");
        assert!(recover(&dir, repo, Some("origin")).is_err());
        assert!(outside.join("test.lock").exists());
        fs::remove_file(&branch).expect("unlink");
        fs::create_dir(&branch).expect("branch directory");
        let current = branch.join("test.lock");
        fs::write(&current, b"").expect("branch lock");
        let index = dir.join("index.lock");
        symlink(&other, &index).expect("index link");
        assert!(recover(&dir, repo, Some("origin")).is_err());
        assert!(index.is_symlink() && current.exists());
        fs::remove_file(index).expect("unlink");
        recover(&dir, repo, Some("origin")).expect("recover");
        assert!(!current.exists() && other.exists());
    }

    #[test]
    fn write_paths_recover_abandoned_locks() {
        let root = tempfile::tempdir().expect("checkout");
        let bare = root.path().join("remote.git");
        assert!(Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["init", "-q", "--bare", "-b", "main"])
            .arg(&bare)
            .status()
            .expect("bare")
            .success());
        let repo = root.path().join("checkout");
        super::super::prepare(&repo, bare.to_str().expect("url"), false).expect("prepare");
        let git = super::super::GitRepo::new(&repo);
        fs::create_dir_all(repo.join("audit")).expect("audit dir");
        fs::write(repo.join("audit/one.json"), b"v1").expect("v1");
        assert!(
            git.commit_paths(&["audit/one.json".into()], "first", &[])
                .committed
        );
        let first = git.head().expect("first");
        assert!(git.push().ok);
        fs::write(repo.join("audit/one.json"), b"v2").expect("v2");
        assert!(
            git.commit_paths(&["audit/one.json".into()], "second", &[])
                .committed
        );
        let second = git.head().expect("second");
        assert!(git.push().ok);

        let plant = |lock: &str| {
            fs::write(repo.join(".git").join(lock), b"").expect("plant lock");
        };

        // 1. restore_generated (#105 activity recovery) recovers abandoned index.lock
        fs::write(repo.join("audit/one.json"), b"damaged").expect("damage");
        plant("index.lock");
        assert!(git.restore_generated(&["audit".into()]));
        assert_eq!(
            fs::read(repo.join("audit/one.json")).expect("read restored"),
            b"v2"
        );

        // 2. reset_hard (core recorded checkout rewind) recovers HEAD.lock and branch lock
        plant("HEAD.lock");
        plant("refs/heads/main.lock");
        git.reset_hard(&first).expect("reset_hard");
        assert_eq!(git.head().as_deref(), Some(first.as_str()));

        // 3. fast_forward (core control checkout advance) recovers index.lock and branch lock
        plant("index.lock");
        plant("refs/heads/main.lock");
        git.fast_forward(&second).expect("fast_forward");
        assert_eq!(git.head().as_deref(), Some(second.as_str()));

        // 4. merge_fetched (core pull checkout move) recovers index.lock and HEAD.lock
        git.reset_hard(&first).expect("back to first");
        plant("index.lock");
        plant("HEAD.lock");
        assert!(git.merge_fetched().ok);
        assert_eq!(git.head().as_deref(), Some(second.as_str()));

        // A fetch or push killed while it updates the tracking ref leaves its lock too.
        // Git only takes that lock when the ref has to move, so put it behind first.
        let tracking = "refs/remotes/origin/main";
        for fetch in [
            super::super::GitRepo::fetch,
            super::super::GitRepo::fetch_branch,
        ] {
            assert!(git.git(&["update-ref", tracking, &first]).ok);
            plant("refs/remotes/origin/main.lock");
            let fetched = fetch(&git);
            assert!(fetched.ok, "{:?}", fetched.error);
            assert_eq!(git.remote_head().as_deref(), Some(second.as_str()));
        }

        // 5. temporary detached worktree add + unregister recovers locks in main repo and worktree
        let stage = root
            .path()
            .join("sync-control-0123456789abcdef0123456789abcdef")
            .join("checkout");
        fs::create_dir_all(stage.parent().expect("stage parent")).expect("stage dir");
        plant("index.lock");
        git.add_detached(&stage, &second)
            .expect("add_detached recovers main index.lock");
        let wt_entry = fs::read_dir(repo.join(".git/worktrees"))
            .expect("worktrees")
            .next()
            .expect("wt entry")
            .expect("entry")
            .path();
        fs::write(wt_entry.join("index.lock"), b"").expect("plant worktree lock");
        fs::write(wt_entry.join("HEAD.lock"), b"").expect("plant worktree HEAD.lock");
        git.unregister_detached(&stage)
            .expect("unregister_detached recovers abandoned worktree locks");
        assert!(!wt_entry.exists());
    }
}
