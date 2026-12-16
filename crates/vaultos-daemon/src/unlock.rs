//! Explicit, one-shot startup unlock for the standalone owner.
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use vaultos_core::{fs_safe, session::euid, Error, SecretString, Store};
use zeroize::Zeroizing;

const MAX_PASSWORD: usize = 8192;
const BLOCK: &str = "server-locked";

#[derive(Debug)]
pub enum Source {
    Credential(String),
    PasswordFile(PathBuf),
}

impl Source {
    fn read(&self) -> Result<SecretString, Error> {
        match self {
            Self::PasswordFile(path) => read_password(path, false),
            Self::Credential(name) => {
                let dir = std::env::var_os("CREDENTIALS_DIRECTORY")
                    .map(PathBuf::from)
                    .ok_or_else(|| Error::Invalid("CREDENTIALS_DIRECTORY is unset".into()))?;
                read_credential(&dir, name)
            }
        }
    }

    pub(crate) fn unlock(&self, store: &mut Store) -> Result<(), Error> {
        // Respect both a headless manual lock and the desktop's independent block.
        for marker in [BLOCK, "locked"] {
            match fs::symlink_metadata(store.data_dir().join(marker)) {
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                _ => {
                    eprintln!("vaultosd: unattended unlock blocked by manual lock");
                    return Ok(());
                }
            }
        }
        store.unlock(&self.read()?, None)
    }
}

// Called under the store lock only after a successful owner request. A restart must
// never undo a deliberate lock. The desktop alone can clear its own block.
pub(crate) fn manual_lock(dir: &Path, locked: bool) -> Result<(), Error> {
    let marker = dir.join(BLOCK);
    if locked {
        fs_safe::atomic_write(&marker, b"locked\n")
    } else {
        match fs::remove_file(marker) {
            Ok(()) => fs_safe::sync_dir(dir),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::io("cannot clear the manual lock")(e)),
        }
    }
}

fn read_credential(dir: &Path, name: &str) -> Result<SecretString, Error> {
    if name.is_empty() || matches!(name, "." | "..") || name.contains('/') || !dir.is_absolute() {
        return Err(Error::Invalid(
            "Invalid systemd credential name or directory".into(),
        ));
    }
    read_password(&dir.join(name), true)
}

fn read_password(path: &Path, credential: bool) -> Result<SecretString, Error> {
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
        || meta.uid() != euid()
        || !(mode == 0o600 || credential && mode == 0o400)
    {
        return Err(Error::Invalid(
            "Expected a private, user-owned regular file (0600, or 0400 for a systemd credential)"
                .into(),
        ));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD + 1));
    file.take(MAX_PASSWORD as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(Error::io("cannot read the unlock password"))?;
    let invalid = || {
        Error::Invalid("Expected a single nonempty UTF-8 password line (8192 bytes maximum)".into())
    };
    if bytes.len() > MAX_PASSWORD {
        return Err(invalid());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let password = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if password.is_empty() || password.contains(['\r', '\n', '\0']) {
        return Err(invalid());
    }
    Ok(SecretString::new(password))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn credentials_are_named_private_and_bounded() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test");
        fs::write(&path, b"  synthetic  \r\n")?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400))?;
        let read = |name| read_credential(dir.path(), name);
        assert!(read("test").is_ok_and(|v| v.expose() == "  synthetic  "));
        for name in ["", ".", "..", "missing", "../test", "/test", "test/"] {
            assert!(read(name).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        for bad in [
            &b""[..],
            b"\n",
            b"a\nb",
            b"\xff",
            b"a\0b",
            &[1; MAX_PASSWORD + 1],
        ] {
            fs::write(&path, bad)?;
            assert!(read("test").is_err());
        }
        Ok(())
    }

    #[test]
    fn fallback_requires_exact_mode_and_rejects_links() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test");
        fs::write(&path, b"synthetic")?;
        let source = Source::PasswordFile(path.clone());
        for mode in [0o400, 0o640, 0o604, 0o700, 0o4600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            assert!(source.read().is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        assert!(source.read().is_ok());
        let link = dir.path().join("link");
        symlink(&path, &link)?;
        assert!(read_password(&link, false).is_err());
        fs::hard_link(&path, dir.path().join("other"))?;
        assert!(source.read().is_err());
        Ok(())
    }
}
