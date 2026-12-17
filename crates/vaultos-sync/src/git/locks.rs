//! A killed Git can leave a lock before replacing the index or updating HEAD.
//! The lock is scratch space. Never install its contents, reset the index or
//! move a ref. Git will stage the verified files and do the commit again.

use nix::fcntl::{Flock, FlockArg};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use vaultos_core::fs_safe::{read_regular, regular_file};

const BUSY: &str = "Git may still be updating the sync checkout. Let it finish and retry sync.";

// Git can close its descriptor before renaming the lock. An open-file test,
// flock or a timeout alone cannot establish that its owner has exited. Check
// executable names only, never command lines (which may contain credentials).
fn git_processes() -> Result<BTreeSet<u32>, String> {
    let mut ps = Command::new("/bin/ps");
    ps.stdin(Stdio::null())
        .env_clear()
        .env("LC_ALL", "C")
        .args(["-A", "-ww", "-o", "pid=,stat=,comm="]);
    let list = super::capture(ps, Duration::from_secs(2), None);
    if !list.ok || list.out.is_empty() {
        return Err(BUSY.into());
    }
    let mut running = BTreeSet::new();
    for row in list.out.lines() {
        let (pid, rest) = row
            .trim_start()
            .split_once(char::is_whitespace)
            .ok_or(BUSY)?;
        let (state, command) = rest
            .trim_start()
            .split_once(char::is_whitespace)
            .ok_or(BUSY)?;
        let name = command.trim().rsplit('/').next().ok_or(BUSY)?;
        if !state.starts_with('Z') && (name == "git" || name.starts_with("git-")) {
            running.insert(pid.parse().map_err(|_| BUSY)?);
        }
    }
    Ok(running)
}

fn ensure_no_git() -> Result<(), String> {
    // A Git process that started after we opened the lock cannot have
    // created it. Give short-lived processes (including an orphaned child
    // finishing the interrupted command) a chance to exit.
    let mut owners = git_processes()?;
    for delay in [10, 40, 100, 250] {
        if owners.is_empty() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(delay));
        let active = git_processes()?;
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
        Ok(Some(Self { path, file }))
    }

    // Check only this lock and checkout. Giving lsof the lock as stdin
    // and the checkout as cwd supplies a positive control for each lookup.
    // In particular, never interpret empty output as proof of abandonment.
    fn ensure_idle(&self, checkout: &Path) -> Result<(), String> {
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

pub(super) fn recover(dir: &Path, checkout: &Path) -> Result<(), String> {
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
            let mut path = dir.to_path_buf();
            for part in Path::new("refs/heads").join(branch).components() {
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
    let mut candidates = Vec::new();
    for path in paths {
        if let Some(file) = Candidate::open(path)? {
            candidates.push(file);
        }
    }
    for candidate in &candidates {
        candidate.ensure_idle(if checkout.is_dir() { checkout } else { dir })?;
    }
    if !candidates.is_empty() {
        // A prepared `git --git-dir … update-ref --stdin` transaction can
        // be alive outside this checkout with every lock descriptor closed.
        // Even a successful lsof lookup cannot rule out such a writer.
        ensure_no_git()?;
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
    use std::time::Instant;

    // A prepared external transaction deliberately blocks all other
    // abandonments. Do not run it beside a test expecting a quiet process list.
    static RECOVERY: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn prepared_transaction_outside_checkout_owns_closed_locks_until_exit() {
        let _guard = RECOVERY.lock().expect("test guard");
        let root = tempfile::tempdir().expect("temporary root");
        let repo = root.path().join("checkout");
        let dir = repo.join(".git");
        assert!(Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .arg(&repo)
            .env("HOME", root.path())
            .status()
            .expect("init")
            .success());
        let status = root.path().join("transaction");
        let mut child = Command::new("git")
            .current_dir(root.path())
            .env("HOME", root.path())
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
        let protected = recover(&dir, &repo).is_err() && branch.is_file();
        child.kill().expect("kill Git");
        child.wait().expect("Git status");
        assert!(protected, "a live transaction retained its lock");
        recover(&dir, &repo).expect("recover abandoned transaction");
        assert!(!branch.exists() && !dir.join("HEAD.lock").exists());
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
        let _guard = RECOVERY.lock().expect("test guard");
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
        assert!(recover(&dir, repo).is_err());
        assert!(outside.join("test.lock").exists());
        fs::remove_file(&branch).expect("unlink");
        fs::create_dir(&branch).expect("branch directory");
        let current = branch.join("test.lock");
        fs::write(&current, b"").expect("branch lock");
        let index = dir.join("index.lock");
        symlink(&other, &index).expect("index link");
        assert!(recover(&dir, repo).is_err());
        assert!(index.is_symlink() && current.exists());
        fs::remove_file(index).expect("unlink");
        recover(&dir, repo).expect("recover");
        assert!(!current.exists() && other.exists());
    }

    #[test]
    fn write_paths_recover_abandoned_locks() {
        let _guard = RECOVERY.lock().expect("test guard");
        let root = tempfile::tempdir().expect("checkout");
        let bare = root.path().join("remote.git");
        assert!(Command::new("git")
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
    }
}
