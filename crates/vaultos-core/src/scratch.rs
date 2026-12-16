//! The one folder VaultOS writes short-lived secret files to, so they are never left in a
//! project, the temp folder or anywhere an agent picked.
//!
//! For the standard vault it is `~/Library/Caches/VaultOS-Preview/secrets` on macOS and
//! `$XDG_RUNTIME_DIR/VaultOS-Preview/secrets` (else `~/.cache/VaultOS-Preview/secrets`) on
//! Linux; a vault in another folder (`VAULTOS_DATA_DIR`) uses `<that folder>-secrets` beside
//! it. The folder is 0700. Each use gets its own 0700 folder in it, named
//! `<expiry, unix seconds>-<random>`, holding 0600 files. [`sweep`] removes a use's folder once
//! it has expired, unless a `pid` file in it names a process that is still running (a command
//! that needs its key file until it finishes).

use crate::crypto::{hex, random_array};
use crate::error::{Error, Result};
use crate::paths::APP_DIR;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

/// The folder's own name under the platform's cache or runtime folder.
pub const DIR_NAME: &str = "secrets";

/// The name of the file that keeps a use's folder while its process runs.
const PID_FILE: &str = "pid";

/// Bound the one-use exec transfer at both ends.
pub const MAX_EXEC_BYTES: usize = 4 * 1024 * 1024;

/// Both the owner and the shell client can clean up a file-based exec. In
/// particular, losing the client connection releases the owner's guard.
#[derive(Debug)]
pub struct ExecDir(PathBuf);

impl ExecDir {
    pub fn create(base: &Path, pid: u32) -> Result<Self> {
        let dir = Self(new_use_dir(base, Duration::from_secs(60))?);
        hold(&dir.0, pid)?;
        Ok(dir)
    }

    pub fn open(base: &Path, dir: &Path) -> Result<Self> {
        let pid = dir.join(PID_FILE);
        if use_dir_of(base, &pid).is_none()
            || !crate::session::private_to_us(dir)
            || crate::fs_safe::read_regular(&pid, 32)? != std::process::id().to_string().as_bytes()
        {
            return Err(Error::invalid(
                "Expected this command's private VaultOS secrets folder",
            ));
        }
        Ok(Self(dir.to_owned()))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ExecDir {
    fn drop(&mut self) {
        remove(&self.0);
    }
}

/// The secrets folder for the vault in `data_dir`.
pub fn secrets_dir(data_dir: &Path) -> PathBuf {
    secrets_dir_from(
        data_dir,
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
        std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from),
        cfg!(target_os = "macos"),
    )
}

fn secrets_dir_from(
    data_dir: &Path,
    home: Option<PathBuf>,
    xdg_config: Option<PathBuf>,
    xdg_runtime: Option<PathBuf>,
    xdg_cache: Option<PathBuf>,
    macos: bool,
) -> PathBuf {
    let standard = crate::paths::standard_data_dir(xdg_config, home.clone(), macos).ok();
    let abs = |p: Option<PathBuf>| p.filter(|p| p.is_absolute());
    match home.filter(|h| h.is_absolute()) {
        Some(home) if standard.as_deref() == Some(data_dir) => {
            let base = if macos {
                home.join("Library/Caches")
            } else {
                abs(xdg_runtime)
                    .or_else(|| abs(xdg_cache))
                    .unwrap_or_else(|| home.join(".cache"))
            };
            base.join(APP_DIR).join(DIR_NAME)
        }
        _ => {
            let mut name = data_dir.file_name().unwrap_or_default().to_os_string();
            name.push("-secrets");
            data_dir.with_file_name(name)
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Creates `base` (0700) if needed and a new 0700 folder in it for one use, to be removed
/// after `ttl`.
pub fn new_use_dir(base: &Path, ttl: Duration) -> Result<PathBuf> {
    crate::fs_safe::private_dir(base)?;
    let name = format!(
        "{}-{}",
        now().saturating_add(ttl.as_secs()),
        hex(&random_array::<12>())
    );
    let dir = base.join(name);
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(&dir)
        .map_err(Error::io("cannot create a folder for secret files"))?;
    Ok(dir)
}

/// Writes `bytes` to a new 0600 file `name` in a use's folder.
pub fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    if name.is_empty()
        || name.contains(['/', '\0'])
        || name == "."
        || name == ".."
        || name == PID_FILE
    {
        return Err(Error::invalid("Invalid secret file name"));
    }
    let file = dir.join(name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(&file)
        .map_err(Error::io("cannot create a secret file"))?;
    f.write_all(bytes)
        .map_err(Error::io("cannot write a secret file"))?;
    Ok(file)
}

/// Keeps `dir` past its expiry while process `pid` runs.
pub fn hold(dir: &Path, pid: u32) -> Result<()> {
    let tmp = dir.join(format!(".{PID_FILE}.{}", hex(&random_array::<6>())));
    write_new(
        dir,
        tmp.file_name().and_then(|n| n.to_str()).unwrap_or(""),
        pid.to_string().as_bytes(),
    )?;
    fs::rename(&tmp, dir.join(PID_FILE)).map_err(Error::io("cannot mark a secret folder in use"))
}

/// The use's folder `file` is in, if it is directly in a use's folder in `base`.
pub fn use_dir_of(base: &Path, file: &Path) -> Option<PathBuf> {
    let dir = file.parent()?;
    let canon = |p: &Path| fs::canonicalize(p).ok();
    (canon(dir.parent()?)? == canon(base)? && is_use_name(dir.file_name()?.to_str()?))
        .then(|| dir.to_path_buf())
}

fn is_use_name(name: &str) -> bool {
    name.split_once('-').is_some_and(|(t, r)| {
        !t.is_empty()
            && t.bytes().all(|b| b.is_ascii_digit())
            && r.len() == 24
            && r.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

fn expired(dir: &Path, now: u64) -> bool {
    let Some(expiry) = dir
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.split_once('-'))
        .and_then(|(t, _)| t.parse::<u64>().ok())
    else {
        return false;
    };
    if expiry > now {
        return false;
    }
    let pid = fs::read_to_string(dir.join(PID_FILE))
        .ok()
        .and_then(|p| p.trim().parse::<i32>().ok())
        .filter(|p| *p > 0);
    !pid.is_some_and(crate::fs_safe::pid_alive)
}

/// Removes every expired use's folder in `base`. Returns how many remain.
pub fn sweep(base: &Path) -> usize {
    sweep_at(base, now())
}

fn sweep_at(base: &Path, now: u64) -> usize {
    let Ok(entries) = fs::read_dir(base) else {
        return 0;
    };
    let mut left = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        let ours = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_use_name);
        if !is_dir || !ours {
            continue;
        }
        if expired(&path, now) {
            if fs::remove_dir_all(&path).is_err() {
                left += 1;
            }
        } else {
            left += 1;
        }
    }
    left
}

/// Removes a use's folder now.
pub fn remove(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn the_folder_is_fixed_per_platform() {
        let home = Some(PathBuf::from("/home/u"));
        let mac_vault = Path::new("/home/u/Library/Application Support/VaultOS-Preview");
        assert_eq!(
            secrets_dir_from(mac_vault, home.clone(), None, None, None, true),
            PathBuf::from("/home/u/Library/Caches/VaultOS-Preview/secrets")
        );
        let linux_vault = Path::new("/home/u/.config/VaultOS-Preview");
        assert_eq!(
            secrets_dir_from(
                linux_vault,
                home.clone(),
                None,
                Some("/run/user/1".into()),
                None,
                false
            ),
            PathBuf::from("/run/user/1/VaultOS-Preview/secrets")
        );
        assert_eq!(
            secrets_dir_from(
                linux_vault,
                home.clone(),
                None,
                Some("rel".into()),
                None,
                false
            ),
            PathBuf::from("/home/u/.cache/VaultOS-Preview/secrets")
        );
        // Another vault keeps its secrets beside it, never inside its data.
        assert_eq!(
            secrets_dir_from(Path::new("/x/vault"), home, None, None, None, true),
            PathBuf::from("/x/vault-secrets")
        );
    }

    #[test]
    fn uses_are_private_and_swept_when_expired_and_unheld() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("secrets");
        let gone = new_use_dir(&base, Duration::ZERO).unwrap();
        let file = write_new(&gone, "KEY", b"synthetic").unwrap();
        assert_eq!(
            (mode(&base), mode(&gone), mode(&file)),
            (0o700, 0o700, 0o600)
        );
        assert!(
            write_new(&gone, "KEY", b"again").is_err(),
            "never overwrites"
        );
        assert!(write_new(&gone, "../x", b"x").is_err());
        assert_eq!(use_dir_of(&base, &file), Some(gone.clone()));
        assert_eq!(use_dir_of(tmp.path(), &file), None);

        let held = new_use_dir(&base, Duration::ZERO).unwrap();
        hold(&held, std::process::id()).unwrap();
        let dead = new_use_dir(&base, Duration::ZERO).unwrap();
        hold(&dead, i32::MAX as u32).unwrap();
        let fresh = new_use_dir(&base, Duration::from_secs(600)).unwrap();
        fs::create_dir(base.join("not-ours")).unwrap();

        assert_eq!(sweep_at(&base, now() + 1), 2);
        assert!(!gone.exists() && !dead.exists());
        assert!(held.exists() && fresh.exists() && base.join("not-ours").exists());
        assert_eq!(sweep_at(&base, now() + 601), 1, "only the held one is left");
    }
}
