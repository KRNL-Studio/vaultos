//! File rules shared with the JavaScript app: private directories, regular unlinked files
//! only, atomic replacement with fsync, and the same pid lock files (`owner.lock`,
//! `write.lock`) so the two implementations never write a vault at the same time.

use crate::crypto::{hex, random_array};
use crate::error::{Error, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

pub const MAX_VAULT_BYTES: u64 = 64 * 1024 * 1024;

pub fn private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).map_err(Error::io("cannot create the data directory"))?;
    let meta = fs::symlink_metadata(dir).map_err(Error::io("cannot read the data directory"))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Error::invalid(
            "The data directory must be a real directory, not a link",
        ));
    }
    #[cfg(unix)]
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(Error::io("cannot make the data directory private"))?;
    Ok(())
}

/// Refuses links, hard-linked files and oversized files, as `fs-safe.js` does.
pub fn regular_file(file: &Path, optional: bool, max: u64) -> Result<Option<fs::Metadata>> {
    let meta = match fs::symlink_metadata(file) {
        Ok(m) => m,
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::Io {
                context: "cannot read a vault file",
                source: e,
            })
        }
    };
    #[cfg(unix)]
    let links = meta.nlink();
    #[cfg(not(unix))]
    let links = 1;
    if !meta.is_file() || meta.file_type().is_symlink() || links != 1 {
        return Err(Error::invalid("Expected a regular, unlinked file"));
    }
    if meta.len() > max {
        return Err(Error::invalid("File exceeds the allowed size"));
    }
    Ok(Some(meta))
}

/// Descriptor checks shared by the startup reader and headless password rotation.
/// Only a credential loaded by systemd may be read-only.
#[cfg(unix)]
pub fn open_unlock_file(path: &Path, credential: bool) -> Result<File> {
    if !path.is_absolute() {
        return Err(Error::Invalid(
            "Unlock password path must be absolute".into(),
        ));
    }
    // Check the descriptor we will read, not an earlier observation of the path.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(Error::io("cannot open the unlock password"))?;
    let meta = file
        .metadata()
        .map_err(Error::io("cannot inspect the unlock password"))?;
    let mode = meta.mode() & 0o7777;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != crate::session::euid()
        || !(mode == 0o600 || credential && mode == 0o400)
    {
        return Err(Error::Invalid(
            "Expected a private, user-owned regular file (0600, or 0400 for a systemd credential)"
                .into(),
        ));
    }
    Ok(file)
}

/// One version of a file, known without reading it: device, inode, size, and modification
/// and change times. Every save renames a new file over the vault, so a save by any process
/// changes it; an in-place rewrite changes the change time, which no program can set back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileId {
    /// `None` when the file system keeps whole-second times (both nanosecond parts are
    /// zero): two writes within a second could look the same, so callers compare contents.
    #[cfg(unix)]
    pub(crate) fn of(m: &fs::Metadata) -> Option<FileId> {
        if m.mtime_nsec() == 0 && m.ctime_nsec() == 0 {
            return None;
        }
        Some(FileId {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        })
    }

    /// Elsewhere there is no inode, so callers fall back to comparing contents.
    #[cfg(not(unix))]
    pub(crate) fn of(_: &fs::Metadata) -> Option<FileId> {
        None
    }
}

/// The current version of `file`, or `None` if it does not exist.
pub fn file_id(file: &Path) -> Result<Option<FileId>> {
    Ok(regular_file(file, true, MAX_VAULT_BYTES)?.and_then(|m| FileId::of(&m)))
}

/// Reads `file` and identifies the version read, from the same open handle.
pub fn read_with_id(file: &Path, max: u64) -> Result<(Vec<u8>, Option<FileId>)> {
    regular_file(file, false, max)?;
    let f = File::open(file).map_err(Error::io("cannot open a vault file"))?;
    let id = f.metadata().ok().and_then(|m| FileId::of(&m));
    Ok((read_open(f, max)?, id))
}

pub fn read_regular(file: &Path, max: u64) -> Result<Vec<u8>> {
    regular_file(file, false, max)?;
    read_open(
        File::open(file).map_err(Error::io("cannot open a vault file"))?,
        max,
    )
}

fn read_open(f: File, max: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut out)
        .map_err(Error::io("cannot read a vault file"))?;
    if out.len() as u64 > max {
        return Err(Error::invalid("File exceeds the allowed size"));
    }
    Ok(out)
}

/// Writes to a private temporary file beside `file`, fsyncs, renames over it and fsyncs the
/// directory, so a crash leaves either the old or the new file, never a mix.
///
/// Any error before the rename leaves the old file. If only the final directory flush fails,
/// the new file is already in place and the error is [`Error::Unconfirmed`]: the caller must
/// treat the write as done.
pub fn atomic_write(file: &Path, bytes: &[u8]) -> Result<()> {
    StagedWrite::new(file, bytes)?.commit()
}

/// A private, flushed replacement. Dropping it without committing preserves the
/// original. Rotation can prepare its startup credential before changing the vault.
#[derive(Debug)]
pub struct StagedWrite {
    target: PathBuf,
    temporary: PathBuf,
    file: File,
    installed: bool,
}

// Only enabled by the sync crate's dev-dependency in debug builds; compiled
// out of every release build. A probe gets no paths or bytes, is scoped to
// one test thread, and cannot alter I/O results.
#[cfg(all(feature = "test-io", debug_assertions))]
pub mod test_io {
    use std::cell::Cell;
    type Probe = fn(&'static str);
    thread_local! {
        static PROBE: Cell<Option<Probe>> = const { Cell::new(None) };
    }

    pub fn observe(probe: Option<Probe>) {
        PROBE.set(probe);
    }

    pub fn step(name: &'static str) {
        if let Some(probe) = PROBE.get() {
            probe(name);
        }
    }
}

impl StagedWrite {
    const RANDOM_BYTES: usize = 12;

    /// Recognize only names generated by `new` for this target. Callers must
    /// exclude concurrent writers and check the directory entry before removal.
    pub fn is_temporary_for(name: &std::ffi::OsStr, target: &str) -> bool {
        let Some((base, suffix)) = name
            .to_str()
            .and_then(|s| s.strip_prefix('.'))
            .and_then(|s| s.rsplit_once('.'))
        else {
            return false;
        };
        base == target
            && suffix.len() == 2 * Self::RANDOM_BYTES
            && suffix
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    #[cfg(unix)]
    fn lock_temporary(file: &File) -> bool {
        // SAFETY: the borrowed File keeps the descriptor open throughout flock.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
    }

    /// Best-effort cleanup for shared sync folders. Keep a live writer's
    /// file even if its clock is slow. Refuse links and recheck the inode
    /// after taking the same advisory lock as the writer.
    #[cfg(unix)]
    pub fn prune_temporary(path: &Path, target: &str) {
        if !path
            .file_name()
            .is_some_and(|n| Self::is_temporary_for(n, target))
        {
            return;
        }
        let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        else {
            return;
        };
        if !Self::lock_temporary(&file) {
            return;
        }
        let (Ok(held), Ok(Some(named))) =
            (file.metadata(), regular_file(path, true, MAX_VAULT_BYTES))
        else {
            return;
        };
        if held.dev() == named.dev()
            && held.ino() == named.ino()
            && held.uid() == crate::session::euid()
            && held.mode() & 0o7777 == 0o600
            && held
                .modified()
                .ok()
                .and_then(|m| m.elapsed().ok())
                .is_some_and(|age| age.as_secs() >= 3600)
        {
            let _ = fs::remove_file(path);
        }
    }

    pub fn new(file: &Path, bytes: &[u8]) -> Result<Self> {
        regular_file(file, true, u64::MAX)?;
        let dir = file.parent().unwrap_or(Path::new("."));
        let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("vault");
        let tmp = dir.join(format!(
            ".{name}.{}",
            hex(&random_array::<{ Self::RANDOM_BYTES }>())
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let file_handle = opts
            .open(&tmp)
            .map_err(Error::io("cannot create a temporary file"))?;
        // Cleanup of old sync temporaries can skip this file while
        // its writer is alive. Unsupported locks never prevent a save.
        #[cfg(unix)]
        Self::lock_temporary(&file_handle);
        #[cfg(all(feature = "test-io", debug_assertions))]
        test_io::step("create");
        let mut staged = Self {
            target: file.to_owned(),
            temporary: tmp,
            file: file_handle,
            installed: false,
        };
        staged
            .file
            .write_all(bytes)
            .map_err(Error::io("cannot write the vault"))?;
        #[cfg(all(feature = "test-io", debug_assertions))]
        test_io::step("write");
        staged
            .file
            .sync_all()
            .map_err(Error::io("cannot flush the vault to disk"))?;
        #[cfg(all(feature = "test-io", debug_assertions))]
        test_io::step("flush");
        Ok(staged)
    }

    pub fn commit(mut self) -> Result<()> {
        // Never publish a different file, or one that is no longer private.
        #[cfg(unix)]
        {
            let held = self
                .file
                .metadata()
                .map_err(Error::io("cannot inspect the staged file"))?;
            let named = fs::symlink_metadata(&self.temporary)
                .map_err(Error::io("cannot find the staged file"))?;
            if held.dev() != named.dev()
                || held.ino() != named.ino()
                || held.nlink() != 1
                || held.uid() != crate::session::euid()
                || held.mode() & 0o7777 != 0o600
            {
                return Err(Error::invalid("The staged file changed or is not private"));
            }
        }
        regular_file(&self.target, true, u64::MAX)?;
        fs::rename(&self.temporary, &self.target)
            .map_err(Error::io("cannot replace the vault file"))?;
        #[cfg(all(feature = "test-io", debug_assertions))]
        test_io::step("rename");
        self.installed = true;
        sync_dir(self.target.parent().unwrap_or(Path::new("."))).map_err(|e| match e {
            Error::Io { source, .. } => Error::Unconfirmed(source),
            other => other,
        })
    }
}

impl Drop for StagedWrite {
    fn drop(&mut self) {
        if !self.installed {
            let _ = fs::remove_file(&self.temporary);
        }
    }
}

/// Flushes a directory, so a file just created or renamed in it survives a power loss. File
/// systems that cannot sync a directory (they report it as unsupported) are accepted; any
/// other failure is an error, because the caller would otherwise report a save that may not
/// last.
pub fn sync_dir(dir: &Path) -> Result<()> {
    let d = File::open(dir).map_err(Error::io("cannot open a directory to flush it"))?;
    match d.sync_all() {
        Ok(()) => Ok(()),
        #[cfg(unix)]
        Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOTSUP)) => Ok(()),
        Err(e) => Err(Error::Io {
            context: "cannot flush a directory to disk",
            source: e,
        }),
    }
}

/// A held lock: the pid file the JavaScript app understands, and (on Unix) an exclusive
/// `flock` on a companion file that is never deleted. The kernel drops the `flock` when the
/// process exits, so two Rust processes can never both take over a stale pid file.
/// Dropping it removes the pid file if it still names this process, then releases the
/// `flock`.
#[derive(Debug)]
pub struct LockFile {
    path: PathBuf,
    pid: u32,
    #[cfg(unix)]
    guard: File,
}

impl Drop for LockFile {
    fn drop(&mut self) {
        // A forked child must never release its parent's lock.
        if self.pid != std::process::id() {
            return;
        }
        if fs::read_to_string(&self.path).is_ok_and(|s| s == self.pid.to_string()) {
            let _ = fs::remove_file(&self.path);
        }
        // Closing our descriptor alone can leave the flock held by an unrelated
        // child between fork and exec, preventing an immediate owner handoff.
        #[cfg(unix)]
        // SAFETY: the guard still owns the descriptor on which we took the lock.
        unsafe {
            libc::flock(self.guard.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub fn pid_alive(pid: i32) -> bool {
    #[cfg(unix)]
    {
        // SAFETY: kill with signal 0 only checks whether the process exists.
        let r = unsafe { libc::kill(pid, 0) };
        r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        true
    }
}

/// Takes the exclusive `flock` on `dir/.NAME.flock` without waiting.
#[cfg(unix)]
fn flock_guard(dir: &Path, name: &str) -> Result<File> {
    let path = dir.join(format!(".{name}.flock"));
    regular_file(&path, true, 0)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    opts.mode(0o600);
    let f = opts
        .open(&path)
        .map_err(Error::io("cannot open a lock file"))?;
    // SAFETY: flock on a descriptor this function owns; no memory is involved.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            Error::Busy
        } else {
            Error::Io {
                context: "cannot take a lock",
                source: e,
            }
        });
    }
    Ok(f)
}

/// Takes over a stale lock as `session.js` does: renames it aside, and removes it only if it
/// still holds `held` (the dead process's pid). A lock created meanwhile by another process
/// is put back and the claim fails, so a takeover never deletes a live lock.
fn take_over(path: &Path, held: &[u8]) -> Result<()> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("lock");
    let aside = path.with_file_name(format!("{name}.stale-{}", hex(&random_array::<6>())));
    match fs::rename(path, &aside) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::io("cannot take over a stale lock")(e)),
    }
    let current = fs::read(&aside).ok();
    if current.as_deref() != Some(held) {
        // Put the live lock back with a link, which never replaces a file. A lock is never
        // deleted unless it is back in place: if the link fails (a newer lock took the name,
        // or the file system has no links), it stays aside.
        if fs::hard_link(&aside, path).is_ok() {
            let _ = fs::remove_file(&aside);
        }
        return Err(Error::Busy);
    }
    let _ = fs::remove_file(&aside);
    Ok(())
}

/// Claims `dir/name` the way `session.js` does: create-exclusive with our pid, and take over
/// only a lock whose process no longer exists. Rust processes also hold the `flock`, so two
/// of them never race; a JavaScript process racing a takeover finds the lock renamed aside
/// and put back rather than deleted (see `take_over`).
pub fn claim(dir: &Path, name: &str) -> Result<LockFile> {
    #[cfg(unix)]
    let guard = flock_guard(dir, name)?;
    let path = dir.join(name);
    let pid = std::process::id();
    for _ in 0..2 {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&path) {
            Ok(mut f) => {
                let lock = LockFile {
                    path,
                    pid,
                    #[cfg(unix)]
                    guard,
                };
                write!(f, "{pid}").map_err(Error::io("cannot write a lock file"))?;
                #[cfg(all(feature = "test-io", debug_assertions))]
                test_io::step("lock");
                return Ok(lock);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let held = read_regular(&path, 128)?;
                let other: i32 = std::str::from_utf8(&held)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .filter(|p| *p > 0)
                    .ok_or_else(|| {
                        Error::invalid("Invalid lock file; inspect it before removing it")
                    })?;
                if pid_alive(other) {
                    return Err(Error::Busy);
                }
                take_over(&path, &held)?;
            }
            Err(e) => {
                return Err(Error::Io {
                    context: "cannot create a lock file",
                    source: e,
                })
            }
        }
    }
    Err(Error::Busy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_and_stays_private() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("vault.enc");
        atomic_write(&f, b"one").unwrap();
        atomic_write(&f, b"two").unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_dir(d.path()).unwrap().count(),
            1,
            "no temporary files left"
        );
    }

    #[test]
    fn staged_changes_are_private_and_discarded_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("credential");
        atomic_write(&target, b"old").unwrap();
        let stage = || StagedWrite::new(&target, b"new").unwrap();
        drop(stage());
        assert!(fs::read(&target).unwrap() == b"old");
        let pending = stage();
        fs::set_permissions(&pending.temporary, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(pending.commit().is_err());
        let pending = stage();
        fs::remove_file(&pending.temporary).unwrap();
        atomic_write(&pending.temporary, b"other").unwrap();
        assert!(pending.commit().is_err());
        let pending = stage();
        let other = dir.path().join("link");
        fs::hard_link(&target, &other).unwrap();
        assert!(pending.commit().is_err());
        assert!(fs::read(&target).unwrap() == b"old");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn a_stale_lock_is_taken_over_but_a_live_one_is_put_back() {
        let d = tempfile::tempdir().unwrap();
        let lock = d.path().join("owner.lock");
        // A pid that cannot be running.
        fs::write(&lock, b"2147483646").unwrap();
        let held = claim(d.path(), "owner.lock").unwrap();
        assert_eq!(
            fs::read_to_string(&lock).unwrap(),
            std::process::id().to_string()
        );
        drop(held);
        assert!(!lock.exists());

        // Another process replaced the stale lock between our read and the takeover.
        fs::write(&lock, b"1").unwrap();
        assert!(matches!(take_over(&lock, b"2147483646"), Err(Error::Busy)));
        assert_eq!(fs::read(&lock).unwrap(), b"1", "the live lock is back");
        let aside = fs::read_dir(d.path())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .is_ok_and(|e| e.file_name().to_string_lossy().contains(".stale-"))
            })
            .count();
        assert_eq!(aside, 0, "nothing left aside");
    }

    #[cfg(unix)]
    #[test]
    fn links_are_refused() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        fs::write(&real, b"x").unwrap();
        let link = d.path().join("vault.enc");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_regular(&link, 10).is_err());
        assert!(atomic_write(&link, b"y").is_err());
        let hard = d.path().join("hard");
        fs::hard_link(&real, &hard).unwrap();
        assert!(read_regular(&hard, 10).is_err());
    }

    #[test]
    fn locks_exclude_live_holders_and_recover_dead_ones() {
        let d = tempfile::tempdir().unwrap();
        let held = claim(d.path(), "write.lock").unwrap();
        assert!(matches!(claim(d.path(), "write.lock"), Err(Error::Busy)));
        drop(held);
        assert!(!d.path().join("write.lock").exists());
        // A lock left by a process that no longer exists is taken over.
        fs::write(d.path().join("write.lock"), "999999999").unwrap();
        let _again = claim(d.path(), "write.lock").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_owner_can_restart_before_a_concurrent_child_execs() {
        let d = tempfile::tempdir().unwrap();
        let acquire = || claim(d.path(), "owner.lock");
        let owner = acquire().unwrap();
        // A child between fork and exec has a copy of the same open file description.
        let inherited = owner.guard.try_clone().unwrap();
        assert!(matches!(acquire(), Err(Error::Busy)));
        drop(owner);
        let replacement = acquire().unwrap();
        drop(inherited);
        assert!(matches!(acquire(), Err(Error::Busy)));
        drop(replacement);
    }

    #[cfg(unix)]
    #[test]
    fn a_stale_pid_file_is_taken_over_by_one_process_only() {
        let d = tempfile::tempdir().unwrap();
        let held = claim(d.path(), "write.lock").unwrap();
        // The pid file disappears (as if its owner died and someone removed it), but the
        // flock still excludes a second Rust claimant.
        fs::write(d.path().join("write.lock"), "999999999").unwrap();
        assert!(matches!(claim(d.path(), "write.lock"), Err(Error::Busy)));
        drop(held);
        assert!(claim(d.path(), "write.lock").is_ok());
    }
}
