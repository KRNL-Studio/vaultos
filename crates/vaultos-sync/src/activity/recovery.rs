//! Restore the optional tree before Git can refuse a merge or rebase.
//! Only this writer's signed, digest-matching orphans may enter a commit.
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
            .activity_head(&auth, &auth.devices[&keys.machine_id], pin, None)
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

    /// An unpushed commit may have disappeared from the branch, or
    /// a remote commit may have put an older window back. Recover the
    /// exact ciphertexts, never re-encrypt a range an owner could have
    /// accepted. Refuse to replace any newer signed checkpoint.
    pub(super) fn restore_published(
        &self,
        keys: &Keys,
        auth: &Authority,
        archive: &Archive,
    ) -> Result<()> {
        let pin = archive.published.as_ref().ok_or_else(unavailable)?;
        let commit = archive
            .published_commit
            .as_deref()
            .ok_or_else(unavailable)?;
        let device = auth.devices.get(&keys.machine_id).ok_or_else(unavailable)?;
        if !pin.verify(device, auth.root()) || real_dir(&self.dir(DIR)).is_err() {
            return Err(unavailable());
        }
        let current = self.activity_head(auth, device, None, None).ok().flatten();
        if let Some(current) = &current {
            pin.head
                .check_order(Some(&current.head))
                .map_err(|_| unavailable())?;
        }
        let mut paths = Vec::new();
        let mut older_audience = false;
        if current.as_ref() != Some(pin) {
            paths.push(SignedHead::path(&keys.machine_id));
        }
        for part in &pin.head.parts {
            let path = part.path(&keys.machine_id);
            if part.read(&self.rel(&path)).is_err() {
                older_audience |= part.authority != auth.head();
                paths.push(path);
            }
        }
        // Never introduce a previously undelivered ciphertext after
        // a recipient change. Previously public Git objects are safe
        // to put back only after verifying the exact pinned bytes.
        if paths.is_empty()
            || (older_audience
                && !self
                    .git
                    .remote_head()
                    .is_some_and(|tip| self.git.contains(&tip, commit).unwrap_or(false)))
        {
            return Err(unavailable());
        }
        if !self.git.restore_activity(commit, &paths)
            || self
                .activity_head(auth, device, None, None)
                .ok()
                .flatten()
                .as_ref()
                != Some(pin)
            || !self.check_parts(&pin.head).is_empty()
            || !self
                .git
                .commit_paths(&paths, "restore signed activity", &[])
                .ok
            || !self.git.committed_files(&pin.head.paths())
        {
            self.recover_activity(keys);
            return Err(unavailable());
        }
        Ok(())
    }

    /// Move a generated file, never its link target. Keep a fallback on
    /// the checkout's filesystem, outside the tree being restored.
    pub(super) fn quarantine_activity(&self, files: &BTreeSet<PathBuf>) -> Result<()> {
        let tag = format!("activity-interrupted-{}", hex(&random_array::<8>()));
        let backup = self.data_dir.join(&tag);
        let _ = private_mkdir(&backup);
        let mut failed = false;
        for file in files {
            let Some(name) = file.file_name() else {
                continue;
            };
            if let Err(e) = std::fs::rename(file, backup.join(name)) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    let fallback = self
                        .repo
                        .join(format!(".{tag}-{}", hex(&random_array::<8>())));
                    failed |= std::fs::rename(file, fallback).is_err();
                }
            }
        }
        if failed {
            Err(unavailable())
        } else {
            Ok(())
        }
    }

    /// When `prepare_ff` or a rewind drops this device's own unpushed commits
    /// past `base`, roll `archive.published` and `archive.published_commit`
    /// back to `base`'s committed own checkpoint (preserving `received`,
    /// `reports`, `acknowledged`, and `problems`) so the next push re-publishes
    /// those entries for the new owners with no false gap or restart. Best-effort:
    /// an activity archive issue must never block secrets from syncing.
    pub(crate) fn rollback_unpushed_activity(&self, keys: &Keys, base: &str) {
        let Ok(mut archive) = Archive::load(&self.data_dir, keys) else {
            return;
        };
        let needs_rollback = match archive.published_commit.as_deref() {
            Some(commit) => !self.git.contains(base, commit).unwrap_or(false),
            None => archive.published.is_some(),
        };
        if !needs_rollback {
            return;
        }
        let header = SignedHead::path(&keys.machine_id);
        let at_base = self
            .git
            .rev_file(base, &header, MAX_HEAD as usize)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<SignedHead>(&bytes).ok())
            .filter(|signed| {
                let h = &signed.head;
                h.device == keys.machine_id
                    && keys.group.as_deref().is_none_or(|g| h.group == g)
                    && verify_signed(
                        &keys.signing_public(),
                        CONTEXT,
                        &json!(h),
                        &signed.signature,
                    )
            });
        match at_base {
            Some(signed) => {
                archive.published = Some(signed);
                archive.published_commit = Some(base.to_owned());
            }
            None => {
                archive.published = None;
                archive.published_commit = None;
            }
        }
        let _ = archive.save(self, keys);
    }

    /// Git needs every writer's files clean, including deletions and staged
    /// changes. Only move immediate children, so a substituted directory
    /// link can never redirect a rename outside the checkout.
    pub(crate) fn recover_activity(&self, keys: &Keys) {
        let root = self.dir(DIR);
        let mut paths = self.git.changed_under(&[DIR]).unwrap_or_default();
        paths.extend(self.git.ignored_paths(&[DIR]).unwrap_or_default());
        if paths.is_empty() {
            return;
        }
        let files = if real_dir(&root).is_err() {
            BTreeSet::from([root])
        } else {
            let _ = self.repair_orphans(keys, &mut paths);
            if paths.is_empty() {
                return;
            }
            paths
                .iter()
                .filter_map(|p| {
                    let path = Path::new(p).strip_prefix(DIR).ok()?;
                    match path.components().next()? {
                        std::path::Component::Normal(name) => Some(root.join(name)),
                        _ => None,
                    }
                })
                .collect()
        };
        let _ = self.quarantine_activity(&files);
        let _ = self.git.restore_generated(&[DIR.to_owned()]);
    }
}
