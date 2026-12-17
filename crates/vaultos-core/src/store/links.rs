//! A link is one hop. The destination stores an opaque pointer, the source approves that
//! exact destination. Copies of the destination alone can never resolve or repoint it.

use super::*;
use crate::environments::{Environment, Link, LinkSource, MatchingEnvironment, Share};

pub(super) const MAX_SHARES: usize = 256;

fn unavailable() -> Error {
    Error::Conflict("Linked value unavailable on this device. Check project sharing, the source key and its approval.".into())
}

impl State {
    /// Change the names on a device's existing history once, from the original
    /// names. Applying renames sequentially would also rename the wrong entries
    /// on a swap, or when a peer has already reused the original key.
    pub(super) fn rename_key_history(
        &mut self,
        mut renames: std::collections::BTreeMap<(String, String), String>,
    ) {
        for entry in self.history.iter_mut().rev() {
            if renames.is_empty() {
                break;
            }
            let (Some(project), Some(key)) = (&entry.project, &entry.key) else {
                continue;
            };
            let old = (project.clone(), key.clone());
            let Some(new) = renames.get(&old) else {
                continue;
            };
            if entry.size != 0 {
                entry.size = entry
                    .size
                    .saturating_sub(json!(key).to_string().len() as u64)
                    .saturating_add(json!(new).to_string().len() as u64);
            }
            entry.key = Some(new.clone());
            self.sealed_history = None;
            if entry.action == "create_secret" {
                renames.remove(&old);
            }
        }
    }

    /// A device with the source alone sees only opaque destination IDs. Count
    /// unmatched approvals too, without persisting a foreign key name.
    fn link_warnings(&self, selected: impl Fn(&Project, &Item) -> bool) -> Vec<String> {
        let mut approvals = std::collections::HashSet::new();
        for p in &self.projects {
            for i in p.items.iter().filter(|i| selected(p, i)) {
                for s in &i.meta.shares {
                    let link = Link::new(&p.id, &i.id, &s.approval);
                    approvals.insert((&s.project_id, &s.item_id, link.approval));
                }
            }
        }
        let mut names = Vec::new();
        for p in &self.projects {
            for i in &p.items {
                if let Some(link) = &i.meta.link {
                    if approvals.remove(&(&p.id, &i.id, link.opaque().approval)) {
                        names.push(format!("{}/{}", p.meta.name, i.meta.key));
                    }
                }
            }
        }
        names.sort();
        if !approvals.is_empty() {
            names.push(format!(
                "Link approvals without a matching alias on this device: {}",
                approvals.len()
            ));
        }
        names
    }

    pub(super) fn link_approval(
        &self,
        project: &str,
        alias: &str,
        link: &Link,
    ) -> Option<(&Project, &Item, &Share)> {
        let mut found = None;
        let expected = link.opaque();
        for p in &self.projects {
            for i in &p.items {
                for s in &i.meta.shares {
                    if s.project_id == project
                        && s.item_id == alias
                        && Link::new(&p.id, &i.id, &s.approval) == expected
                    {
                        if found.is_some() {
                            return None;
                        }
                        found = Some((p, i, s));
                    }
                }
            }
        }
        found
    }

    /// After a permanent purge, retire only the approval for that exact alias.
    /// Trashing the alias keeps its approval so restoring it is lossless.
    pub(super) fn retire_link(
        &mut self,
        project: &str,
        alias: &str,
        link: &Link,
        now: &str,
    ) -> Result<()> {
        let expected = link.opaque();
        for p in &mut self.projects {
            for i in &mut p.items {
                let len = i.meta.shares.len();
                i.meta.shares.retain(|s| {
                    s.project_id != project
                        || s.item_id != alias
                        || Link::new(&p.id, &i.id, &s.approval) != expected
                });
                if i.meta.shares.len() != len {
                    bump_approval(i, now)?;
                    p.meta.updated_at = now.to_owned();
                    p.sealed_meta = None;
                }
            }
        }
        Ok(())
    }

    /// Upgrade the original preview's aliases in memory. Preserve the edit
    /// time so every device computes the same new revision. Only a confirmed
    /// deletion retires a share; an absent project may be out of scope.
    pub(super) fn reconcile_links(&mut self) -> Result<()> {
        let mut removed: std::collections::HashSet<_> = self
            .meta
            .tombstones
            .iter()
            .map(|t| t.reference.as_str())
            .collect();
        let mut live = std::collections::HashSet::new();
        for p in &self.projects {
            live.insert(format!("project:{}", p.id));
            for i in &p.items {
                if i.meta.link.is_some() {
                    live.insert(format!("{}:{}", p.id, i.id));
                }
            }
        }
        removed.retain(|r| !live.contains(*r));
        for p in &mut self.projects {
            for i in &mut p.items {
                if let Some(link) = i.meta.link.as_mut().filter(|l| !l.project_id.is_empty()) {
                    *link = link.opaque();
                    i.rev = i.rev.checked_add(1).ok_or(Error::Integrity)?;
                    i.sealed_meta = None;
                }
                let count = i.meta.shares.len();
                i.meta.shares.retain(|s| {
                    !removed.contains(format!("project:{}", s.project_id).as_str())
                        && !removed.contains(format!("{}:{}", s.project_id, s.item_id).as_str())
                });
                if count != i.meta.shares.len() {
                    // The local receipt time of a remote tombstone differs on
                    // every device. Keep automatic cleanup deterministic.
                    i.rev = i.rev.checked_add(1).ok_or(Error::Integrity)?;
                    i.sealed_meta = None;
                }
            }
        }
        Ok(())
    }

    /// Keep the source half only in the human's sealed local undo entry.
    pub(super) fn retire_destination(&mut self, pid: &str) -> Result<Value> {
        let now = now_iso();
        let mut retired = Vec::new();
        for p in &mut self.projects {
            for i in &mut p.items {
                let old = i.meta.shares.len();
                i.meta.shares.retain(|s| {
                    if s.project_id == pid {
                        retired.push((p.id.clone(), i.id.clone(), s.clone()));
                        false
                    } else {
                        true
                    }
                });
                if i.meta.shares.len() != old {
                    bump_approval(i, &now)?;
                    p.meta.updated_at.clone_from(&now);
                    p.sealed_meta = None;
                }
            }
        }
        Ok(json!(retired))
    }

    pub(super) fn restore_destination(&mut self, restored: &Project, value: Value) -> Result<()> {
        let approvals: Vec<(String, String, Share)> =
            serde_json::from_value(value).map_err(|_| Error::Integrity)?;
        let now = now_iso();
        for (pid, iid, share) in approvals {
            let expected = Link::new(&pid, &iid, &share.approval);
            if share.project_id != restored.id
                || !restored.items.iter().any(|i| {
                    i.id == share.item_id
                        && i.meta.link.as_ref().map(Link::opaque) == Some(expected.clone())
                })
            {
                continue;
            }
            let Some(p) = self.projects.iter_mut().find(|p| p.id == pid) else {
                continue;
            };
            let Some(i) = p
                .items
                .iter_mut()
                .find(|i| i.id == iid && i.meta.link.is_none())
            else {
                continue;
            };
            if i.meta.shares.len() >= MAX_SHARES
                || i.meta.shares.iter().any(|s| s.approval == share.approval)
            {
                continue;
            }
            i.meta.shares.push(share);
            bump_approval(i, &now)?;
            p.meta.updated_at.clone_from(&now);
            p.sealed_meta = None;
        }
        Ok(())
    }

    pub(super) fn link_target<'a>(
        &'a self,
        p: &Project,
        i: &Item,
        link: &Link,
        requested: Option<&Environment>,
    ) -> Result<(&'a Project, &'a Item, Option<&'a Environment>)> {
        let approved = self.approved_link(p, i, link, requested)?;
        if !approved.1.meta.trashed_at.is_empty() {
            return Err(unavailable());
        }
        Ok(approved)
    }

    /// A watch may recover a source restored from Trash under its original
    /// identity. A changed approval or environment always needs fresh consent.
    pub(super) fn approved_link<'a>(
        &'a self,
        p: &Project,
        i: &Item,
        link: &Link,
        requested: Option<&Environment>,
    ) -> Result<(&'a Project, &'a Item, Option<&'a Environment>)> {
        // Exact id comparison is important. A project or key *named* like a deleted id
        // must never take over its links. Fail identically for every unavailable source.
        let (source, target, grant) = self
            .link_approval(&p.id, &i.id, link)
            .ok_or_else(unavailable)?;
        if p.id == source.id
            || self.meta.excluded_link_projects.contains(&source.id)
            || self.meta.excluded_link_projects.contains(&p.id)
            || target.meta.link.is_some()
            || !target.meta.inject_approved
            || target.meta.archived
        {
            return Err(unavailable());
        }
        let matched = if let Some(env) = requested {
            let same = source.environments().iter().find(|e| e.name == env.name);
            let approved = grant.environments.iter().find(|e| e.name == env.name);
            match (same, approved) {
                (Some(s), Some(a)) if a.source == s.id && a.destination == env.id => Some(s),
                (None, None) => None,
                // Human review is required for a new mapping, even a matching name.
                _ => return Err(unavailable()),
            }
        } else {
            None
        };
        Ok((source, target, matched))
    }
}

impl Store {
    /// Create an owner-approved alias, or explicitly replace an existing link. A normal
    /// item is never converted. Updating both projects and the history is one save.
    pub fn link_item(
        &mut self,
        project: &str,
        key: &str,
        from: &str,
        source_key: &str,
        replace: bool,
        actor: &str,
    ) -> Result<Saved> {
        forbidden_unless_human(actor, "Creating or changing links")?;
        validate::key_name(key)?;
        let st = self.state()?;
        let pi = st.project(project)?;
        let si = st.project(from)?;
        if pi == si {
            return Err(Error::invalid("Choose a source in a different project"));
        }
        let p = &st.projects[pi];
        let source = &st.projects[si];
        let target = &source.items[st.item(si, source_key)?];
        if target.meta.link.is_some() {
            return Err(Error::invalid("Links cannot point to other links"));
        }
        if !target.meta.inject_approved
            || target.meta.archived
            || !target.meta.trashed_at.is_empty()
            || (!target.meta.has_value && target.meta.override_ids.is_empty())
            || st.meta.excluded_link_projects.contains(&p.id)
            || st.meta.excluded_link_projects.contains(&source.id)
        {
            return Err(unavailable());
        }
        let existing = st.item(pi, key).ok().map(|ii| &p.items[ii]);
        let (alias_id, old) = match existing {
            Some(i) if i.meta.link.is_some() && replace && i.meta.trashed_at.is_empty() && i.meta.key == key =>
                (i.id.clone(), i.meta.link.clone()),
            Some(_) => return Err(Error::Conflict("Key already exists. Only an active link can be replaced, with explicit confirmation.".into())),
            None if replace => return Err(Error::not_found("No existing link to replace")),
            None => (random_id(), None),
        };
        let grant = Share {
            project_id: p.id.clone(),
            item_id: alias_id.clone(),
            approval: crate::crypto::hex(&crate::crypto::random_array::<16>()),
            environments: p
                .environments()
                .iter()
                .filter_map(|d| {
                    let s = source.environments().iter().find(|s| s.name == d.name)?;
                    Some(MatchingEnvironment {
                        name: s.name.clone(),
                        source: s.id.clone(),
                        destination: d.id.clone(),
                    })
                })
                .collect(),
        };
        let source_item = target.id.clone();
        let link = Link::new(&source.id, &source_item, &grant.approval);
        let detail = format!(
            "{}/{} from {}/{}",
            p.meta.name, key, source.meta.name, target.meta.key
        );
        self.audit("link", &detail, actor)?;
        self.mutate(|k, st| {
            let now = now_iso();
            // Retire the former approval, including when reviewing the same mapping again.
            if let Some(old) = &old {
                st.retire_link(&grant.project_id, &alias_id, old, &now)?;
            }
            let source = &mut st.projects[si];
            let target = source
                .items
                .iter_mut()
                .find(|i| i.id == source_item)
                .ok_or(Error::Integrity)?;
            if target.meta.shares.len() >= MAX_SHARES {
                return Err(Error::invalid("Too many links to one key"));
            }
            target.meta.shares.push(grant);
            bump_approval(target, &now)?;
            source.meta.updated_at.clone_from(&now);
            source.sealed_meta = None;

            let p = &mut st.projects[pi];
            let mut alias = Record::default();
            alias.id.clone_from(&alias_id);
            alias.key = key.to_owned();
            alias.link = Some(link);
            alias.inject_approved = true;
            alias.owner = HUMAN.to_owned();
            alias.created_by = HUMAN.to_owned();
            alias.modified_by = HUMAN.to_owned();
            alias.created_at.clone_from(&now);
            alias.updated_at.clone_from(&now);
            alias.rev = 1;
            if let Some(ii) = p.items.iter().position(|i| i.id == alias_id) {
                alias.created_at.clone_from(&p.items[ii].meta.created_at);
                alias.rev = p.items[ii].rev.checked_add(1).ok_or(Error::Integrity)?;
                p.items[ii] = k.item_from_record(p, &alias)?;
            } else {
                p.items.push(k.item_from_record(p, &alias)?);
            }
            p.meta.updated_at = now;
            p.sealed_meta = None;
            let pname = p.meta.name.clone();
            // Link approvals are explicit decisions. Undo must not restore old approvals.
            k.history_entry(
                st,
                actor,
                "link_secret",
                Some(&pname),
                Some(key),
                Payload::default(),
                None,
            )?;
            Ok(Saved {
                id: alias_id,
                key: key.to_owned(),
                provider: String::new(),
                owner: HUMAN.to_owned(),
                inject_approved: true,
            })
        })
    }

    /// Resolve names only for the owner. An unavailable source leaves no
    /// cached project name or key name in the destination.
    pub fn link_source(&self, project: &str, key: &str, actor: &str) -> Result<Option<LinkSource>> {
        forbidden_unless_human(actor, "Inspecting a link")?;
        let state = self.state()?;
        let pi = state.project(project)?;
        let p = &state.projects[pi];
        let i = &p.items[state.item(pi, key)?];
        let Some(link) = &i.meta.link else {
            return Ok(None);
        };
        Ok(state
            .link_target(p, i, link, None)
            .ok()
            .map(|(source, item, _)| LinkSource {
                project_id: source.id.clone(),
                project: source.meta.name.clone(),
                item_id: item.id.clone(),
                key: item.meta.key.clone(),
            }))
    }

    /// Names for a human deletion warning. Never called by the agent API.
    pub fn linked_from(
        &self,
        project: &str,
        key: Option<&str>,
        actor: &str,
    ) -> Result<Vec<String>> {
        forbidden_unless_human(actor, "Listing links")?;
        let st = self.state()?;
        let pi = st.project(project)?;
        let id = key
            .map(|key| st.item(pi, key).map(|ii| &st.projects[pi].items[ii].id))
            .transpose()?;
        Ok(st.link_warnings(|p, i| p.id == st.projects[pi].id && id.is_none_or(|id| *id == i.id)))
    }

    pub fn linked_from_trash(&self, actor: &str) -> Result<Vec<String>> {
        forbidden_unless_human(actor, "Listing links")?;
        Ok(self
            .state()?
            .link_warnings(|_, i| !i.meta.trashed_at.is_empty()))
    }

    /// Rename by stable identity, retaining overrides, source approvals and backlinks.
    pub fn rename_item(
        &mut self,
        project: &str,
        key: &str,
        new_key: &str,
        actor: &str,
    ) -> Result<()> {
        forbidden_unless_human(actor, "Renaming keys")?;
        validate::key_name(new_key)?;
        self.mutate(|k, st| {
            let pi = st.project(project)?;
            let ii = st.item(pi, key)?;
            if st.item(pi, new_key).is_ok() {
                return Err(Error::Conflict("Key already exists".into()));
            }
            let p = &mut st.projects[pi];
            let item = &mut p.items[ii];
            if !item.meta.trashed_at.is_empty() {
                return Err(Error::invalid("Restore this key from the Trash first"));
            }
            let now = now_iso();
            let before = std::mem::replace(&mut item.meta.key, new_key.to_owned());
            bump_approval(item, &now)?;
            p.meta.updated_at = now;
            p.sealed_meta = None;
            let pname = p.meta.name.clone();
            st.rename_key_history([((pname.clone(), before.clone()), new_key.to_owned())].into());
            k.history_entry(
                st,
                actor,
                "rename_secret",
                Some(&pname),
                Some(new_key),
                Payload {
                    before: Some(json!(before)),
                    after: Some(json!(new_key)),
                },
                None,
            )?;
            Ok(())
        })
    }
}

fn bump_approval(item: &mut Item, now: &str) -> Result<()> {
    item.rev = item.rev.checked_add(1).ok_or(Error::Integrity)?;
    item.meta.updated_at = now.to_owned();
    item.meta.modified_by = HUMAN.to_owned();
    item.sealed_meta = None;
    Ok(())
}
