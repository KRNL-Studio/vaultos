//! Recovery is restricted to this device's generated files. Never sweep
//! a peer's activity, unrelated edits or an unsigned orphan into a commit.
use super::*;
use archive::Archive;
use publish::unavailable;

impl Sync {
    // An earlier writer could commit a checkpoint without one of its
    // ciphertexts. Publish a leftover only if the committed, signed
    // checkpoint names its exact digest and the audience is still current.
    fn repair_orphans(&self, keys: &Keys, paths: &mut Vec<String>) -> Result<()> {
        let header = SignedHead::path(&keys.machine_id);
        if paths.contains(&header) || !self.git.committed_files(&[header]) {
            return Ok(());
        }
        let auth = self.authority(keys)?;
        auth.require_member(keys)?;
        let archive = Archive::load(&self.data_dir, keys)?;
        let pin = archive.published.as_ref().map(|s| &s.head);
        let signed = self
            .activity_head(&auth, &auth.devices[&keys.machine_id], pin)
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        let tracked = self.git.tracked_paths(&[DIR]).map_err(|_| unavailable())?;
        let mut repair = Vec::new();
        for part in &signed.head.parts {
            let path = part.path(&keys.machine_id);
            if paths.contains(&path)
                && !tracked.contains(&path)
                && part.authority == auth.head()
                && part.read(&self.rel(&path)).is_ok()
            {
                repair.push(path);
            }
        }
        if !repair.is_empty()
            && self
                .git
                .commit_paths(&repair, "recover signed activity", &[])
                .ok
            && self.git.committed_files(&repair)
        {
            paths.retain(|path| !repair.contains(path));
        }
        Ok(())
    }

    /// An interrupted round can leave an arbitrary subset of the new window,
    /// possibly staged. Never promote it to a checkpoint. Preserve just this
    /// writer's generated paths, restore HEAD, and regenerate from the log.
    /// This cleanup must never be a precondition for syncing secrets.
    pub(crate) fn recover_activity(&self, keys: &Keys) {
        if real_dir(&self.dir(DIR)).is_err() {
            return;
        }
        let id = &keys.machine_id;
        let head = SignedHead::path(id);
        let prefix = format!("{DIR}/{id}-");
        let mut paths = self.git.changed_under(&[DIR]).unwrap_or_default();
        paths.extend(self.git.ignored_paths(&[DIR]).unwrap_or_default());
        paths.retain(|p| {
            p == &head
                || p.strip_prefix(&prefix)
                    .is_some_and(|name| named(name, 16, ".age"))
        });
        if paths.is_empty() {
            return;
        }
        let _ = self.repair_orphans(keys, &mut paths);
        if paths.is_empty() {
            return;
        }
        let tag = format!("activity-interrupted-{}", hex(&random_array::<8>()));
        let backup = self.data_dir.join(&tag);
        let _ = private_mkdir(&backup);
        for path in &paths {
            let file = self.rel(path);
            if let Some(name) = file.file_name() {
                if std::fs::rename(&file, backup.join(name)).is_err() {
                    // Also works across filesystems or when making the
                    // private directory failed. This name is never staged.
                    let fallback = self
                        .dir(DIR)
                        .join(format!(".{tag}-{}", name.to_string_lossy()));
                    let _ = std::fs::rename(&file, fallback);
                }
            }
        }
        let _ = self.git.restore_generated(&paths);
    }
}
