//! The directory handle lives for the entire watch. A later replacement of the
//! directory with a symlink cannot redirect a render, rename or cleanup.
use nix::errno::Errno;
use nix::fcntl::{openat, renameat, OFlag};
use nix::sys::stat::Mode;
use nix::unistd::{unlinkat, UnlinkatFlags};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(super) struct Output {
    folder: PathBuf,
    name: OsString,
    dir: File,
}

pub(super) struct Stage<'a> {
    output: &'a Output,
    name: String,
    file: File,
    installed: bool,
}

fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

impl Output {
    pub fn open(path: &Path, template: &Path) -> io::Result<Self> {
        let folder = path
            .parent()
            .ok_or_else(|| io::Error::other("Invalid output folder"))?
            .to_owned();
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other("Invalid file name"))?
            .to_owned();
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW).bits())
            .open(&folder)?;
        let output = Self { folder, name, dir };
        output.check()?;
        if let Some(current) = output.existing(&output.name)? {
            if same(&current.metadata()?, &fs::metadata(template)?) {
                return Err(io::Error::other(
                    "Use a different output file from the template",
                ));
            }
        }
        Ok(output)
    }

    fn check(&self) -> io::Result<()> {
        if !same(&self.dir.metadata()?, &fs::symlink_metadata(&self.folder)?)
            || fs::canonicalize(&self.folder)? != self.folder
        {
            return Err(io::Error::other("The output directory changed"));
        }
        Ok(())
    }

    fn existing(&self, name: &OsStr) -> io::Result<Option<File>> {
        let flags = OFlag::O_RDONLY | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
        let file = match openat(&self.dir, name, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::ENOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 || meta.uid() != vaultos_core::session::euid() {
            return Err(io::Error::other("Expected your own regular, unlinked file"));
        }
        Ok(Some(file))
    }

    pub fn stage(&self, bytes: &[u8]) -> io::Result<Option<Stage<'_>>> {
        self.check()?;
        if let Some(file) = self.existing(&self.name)? {
            let meta = file.metadata()?;
            if meta.len() == bytes.len() as u64 {
                let mut old = Zeroizing::new(Vec::with_capacity(bytes.len() + 1));
                (&file).take(meta.len() + 1).read_to_end(&mut old)?;
                if old.as_slice() == bytes {
                    if meta.mode() & 0o7777 != 0o600 {
                        file.set_permissions(Permissions::from_mode(0o600))?;
                    }
                    return Ok(None);
                }
            }
        }
        let name = format!(".vaultos-render-{}", vaultos_core::crypto::random_id());
        let flags =
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW;
        let file = File::from(openat(
            &self.dir,
            name.as_str(),
            flags,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )?);
        let mut stage = Stage {
            output: self,
            name,
            file,
            installed: false,
        };
        stage.file.set_permissions(Permissions::from_mode(0o600))?;
        stage.file.write_all(bytes)?;
        stage.file.sync_all()?;
        Ok(Some(stage))
    }
}

impl Stage<'_> {
    pub fn commit(mut self) -> io::Result<()> {
        let output = self.output;
        output.check()?;
        output.existing(&output.name)?;
        let named = output
            .existing(OsStr::new(&self.name))?
            .ok_or_else(|| io::Error::other("Staged output is missing"))?
            .metadata()?;
        if named.mode() & 0o7777 != 0o600 || !same(&self.file.metadata()?, &named) {
            return Err(io::Error::other("Staged output changed"));
        }
        renameat(
            &output.dir,
            self.name.as_str(),
            &output.dir,
            output.name.as_os_str(),
        )?;
        self.installed = true;
        if let Err(e) = output.dir.sync_all() {
            eprintln!("vaultos: file replaced but directory flush failed ({e})");
        }
        Ok(())
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        if !self.installed {
            let _ = unlinkat(
                &self.output.dir,
                self.name.as_str(),
                UnlinkatFlags::NoRemoveDir,
            );
        }
    }
}
