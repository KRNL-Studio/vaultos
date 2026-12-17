//! Three-way merge of encrypted project catalogs and individual value slots.
//! A merge never changes which identity an agent or a link was granted.
use super::*;
use vaultos_core::crypto::Sealed;
use vaultos_core::environments::{Catalog, Environment, NORMAL};

/// Keep only device-keyed fingerprints of the last repository versions. The
/// entire table (including which items even have overrides) is sealed inside
/// the authenticated index. Bind each row to the existing whole-record base.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub(super) struct Parts {
    whole: String,
    normal: String,
    overrides: BTreeMap<String, String>,
}

impl Parts {
    pub(super) fn new(keys: &Keys, hash: &str, r: &Record) -> Self {
        // These fields change on edits to *either* kind of value.
        let mut normal = r.clone();
        normal.rev = 1;
        normal.updated_at.clear();
        normal.secret_changed_at.clear();
        normal.modified_by.clear();
        normal.overrides.clear();
        let key = keys.index_key("override");
        Self {
            whole: keys.keyed(hash),
            normal: keys.keyed(&record_hash(&normal)),
            overrides: r
                .overrides
                .iter()
                .map(|v| (v.id.clone(), hex(&hmac_sha256(&key, v.value.as_bytes()))))
                .collect(),
        }
    }
}

type Bases = BTreeMap<String, Parts>;

impl Index {
    fn bases(&self, keys: &Keys) -> Result<Bases> {
        let Some(sealed) = &self.value_bases else {
            return Ok(BTreeMap::new());
        };
        let plain = sealed.open(
            &keys.index_key("project-values"),
            keys.machine_id.as_bytes(),
        )?;
        serde_json::from_slice(plain.expose())
            .map_err(|_| SyncError::plain("Invalid encrypted sync merge bases"))
    }

    pub(super) fn remember_values<'a>(
        &mut self,
        keys: &Keys,
        records: impl Iterator<Item = (&'a String, &'a String, &'a Record)> + Clone,
    ) -> Result<()> {
        let projects: BTreeSet<_> = records
            .clone()
            .filter_map(|(pid, _, r)| r.environment_catalog.as_ref().map(|_| pid))
            .collect();
        let mut existing = self.bases(keys)?;
        let mut bases = Bases::new();
        let mut changed = false;
        for (pid, hash, r) in records {
            if !projects.contains(pid) || r.environment_catalog.is_some() {
                continue;
            }
            let name = opaque(&format!("{pid}:{}", r.id));
            let whole = keys.keyed(hash);
            if self.records.get(&name) == Some(&whole) {
                // Most pulls are unchanged. Avoid hashing the values again.
                let parts = existing
                    .remove(&name)
                    .filter(|p| p.whole == whole)
                    .unwrap_or_else(|| {
                        changed = true;
                        Parts::new(keys, hash, r)
                    });
                bases.insert(name, parts);
            }
        }
        if bases.is_empty() {
            self.value_bases = None;
        } else if changed || !existing.is_empty() {
            let plain = Zeroizing::new(
                serde_json::to_vec(&bases)
                    .map_err(|_| SyncError::plain("Cannot save sync merge bases"))?,
            );
            self.value_bases = Some(Sealed::seal(
                &keys.index_key("project-values"),
                keys.machine_id.as_bytes(),
                &plain,
            ));
        }
        Ok(())
    }

    pub(super) fn restore_value_bases(
        &mut self,
        keys: &Keys,
        updates: &BTreeMap<String, Option<Parts>>,
    ) -> Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        if self.value_bases.is_none() && updates.values().all(Option::is_none) {
            return Ok(());
        }
        let mut bases = self.bases(keys)?;
        let mut changed = false;
        for (name, parts) in updates {
            match parts {
                Some(p) if self.records.get(name) == Some(&p.whole) => {
                    if bases.get(name) != Some(p) {
                        bases.insert(name.clone(), p.clone());
                        changed = true;
                    }
                }
                _ => {
                    changed |= bases.remove(name).is_some();
                }
            }
        }
        if bases.is_empty() {
            self.value_bases = None;
        } else if changed {
            let plain = Zeroizing::new(
                serde_json::to_vec(&bases)
                    .map_err(|_| SyncError::plain("Cannot save sync merge bases"))?,
            );
            self.value_bases = Some(Sealed::seal(
                &keys.index_key("project-values"),
                keys.machine_id.as_bytes(),
                &plain,
            ));
        }
        Ok(())
    }
}

fn invalid() -> SyncError {
    SyncError::plain("Inconsistent project environment identities")
}

fn next_rev(rev: u64) -> Result<u64> {
    rev.checked_add(1).ok_or_else(invalid)
}

/// Concurrent creations of one name converge on one stable ID. Retain the
/// losing IDs for offline devices, so removing that name also retires them.
fn combine(project: &str, left: &Catalog, right: &Catalog) -> Result<Catalog> {
    let mut ids = BTreeMap::new();
    let mut retired = BTreeSet::new();
    for catalog in [left, right] {
        retired.extend(catalog.retired.keys());
        for (id, name) in catalog
            .environments
            .iter()
            .map(|e| (&e.id, &e.name))
            .chain(&catalog.merged)
            .chain(&catalog.retired)
        {
            if ids.insert(id, name).is_some_and(|old| old != name) {
                return Err(invalid());
            }
        }
    }
    // A retirement wins for every identity in that generation. A subsequently
    // re-created environment of the same name has an unrelated ID. Each
    // side has at most one active generation per name. Revisit the first
    // in case it overlapped the second via an offline predecessor.
    for catalog in [left, right, left] {
        for e in &catalog.environments {
            let generation = || {
                std::iter::once(&e.id).chain(
                    catalog
                        .merged
                        .iter()
                        .filter_map(|(id, n)| (n == &e.name).then_some(id)),
                )
            };
            if generation().any(|id| retired.contains(id)) {
                retired.extend(generation());
            }
        }
    }
    let mut out = Catalog {
        rev: next_rev(left.rev.max(right.rev))?,
        updated_at: std::cmp::max(&left.updated_at, &right.updated_at).clone(),
        environments: Vec::new(),
        merged: BTreeMap::new(),
        retired: BTreeMap::new(),
    };
    let mut generations = BTreeMap::<_, Vec<_>>::new();
    for (id, name) in ids {
        if retired.contains(id) {
            out.retired.insert(id.clone(), name.clone());
        } else {
            generations.entry(name).or_default().push(id);
        }
    }
    for (name, ids) in generations {
        let protected = left
            .environments
            .iter()
            .chain(&right.environments)
            .any(|e| &e.name == name && !retired.contains(&e.id) && e.protected);
        // Reuse the identity if one device already knows the full generation.
        // Otherwise create a new deterministic identity. Keeping either old
        // one could extend its local grants to the other device's values.
        let active: Vec<_> = ids
            .iter()
            .copied()
            .filter(|id| !left.merged.contains_key(*id) && !right.merged.contains_key(*id))
            .collect();
        let canonical = match active.as_slice() {
            [one] => (*one).clone(),
            [_, _] => sha256_hex(
                canonical_json(&json!([
                    "vaultos/v4/merged-environment",
                    project,
                    name,
                    ids
                ]))
                .as_bytes(),
            ),
            _ => return Err(invalid()),
        };
        for id in ids.into_iter().filter(|id| **id != canonical) {
            out.merged.insert(id.clone(), name.clone());
        }
        out.environments.push(Environment {
            id: canonical,
            name: name.clone(),
            protected,
        });
    }
    Ok(out)
}

pub(super) struct Merge<'a> {
    keys: &'a Keys,
    index: &'a Index,
    bases: Bases,
    pub(super) catalogs: BTreeMap<String, Catalog>,
    // Both choices include every independent edit. Only disputed slots differ.
    pub(super) choices: BTreeMap<String, (Record, Record)>,
}

impl<'a> Merge<'a> {
    pub(super) fn new(
        keys: &'a Keys,
        index: &'a Index,
        local: &BTreeMap<String, SyncRecord>,
        remote: &BTreeMap<String, Payload>,
    ) -> Result<Self> {
        let mut catalogs: BTreeMap<_, _> = local
            .values()
            .filter_map(|r| {
                r.record
                    .environment_catalog
                    .clone()
                    .map(|c| (r.project_id.clone(), c))
            })
            .collect();
        for (reference, rp) in remote {
            let Some(right) = &rp.record.environment_catalog else {
                continue;
            };
            let catalog = match local.get(reference) {
                None => right.clone(),
                Some(lo) => {
                    let left = lo.record.environment_catalog.as_ref().ok_or_else(invalid)?;
                    let base = index.records.get(&opaque(reference));
                    if lo.hash == rp.hash
                        || (base == Some(&keys.keyed(&lo.hash)) && right.rev > left.rev)
                    {
                        right.clone()
                    } else if base == Some(&keys.keyed(&rp.hash)) && left.rev > right.rev {
                        left.clone()
                    } else {
                        combine(&rp.project_id, left, right)?
                    }
                }
            };
            catalogs.insert(rp.project_id.clone(), catalog);
        }
        Ok(Self {
            keys,
            index,
            bases: index.bases(keys)?,
            catalogs,
            choices: BTreeMap::new(),
        })
    }

    fn base(&mut self, store: &Store, lo: &SyncRecord, reference: &str) -> Result<Option<Parts>> {
        let name = opaque(reference);
        let Some(whole) = self.index.records.get(&name) else {
            return Ok(None);
        };
        if let Some(parts) = self.bases.remove(&name).filter(|p| p.whole == *whole) {
            return Ok(Some(parts));
        }
        let old = store.sync_ancestor(lo, |hash| self.keys.keyed(hash) == *whole)?;
        Ok(old.map(|r| Parts::new(self.keys, &record_hash(&r), &r)))
    }

    /// Called for records changed on both sides, after the ordinary
    /// whole-record fast paths and signed tombstone checks.
    pub(super) fn concurrent(
        &mut self,
        store: &Store,
        lo: &SyncRecord,
        rp: &Payload,
        remote_wins: bool,
        plan: &mut Plan,
    ) -> Result<bool> {
        if rp.record.environment_catalog.is_some() {
            let catalog = self.catalogs.get(&rp.project_id).ok_or_else(invalid)?;
            let mut merged = rp.clone();
            merged.record.environment_catalog = Some(catalog.clone());
            merged.record.rev = catalog.rev;
            merged.record.updated_at.clone_from(&catalog.updated_at);
            merged.hash = record_hash(&merged.record);
            check_record(&merged.record)?;
            plan.updated.push(merged);
            return Ok(true);
        }
        if (lo.record.overrides.is_empty() && rp.record.overrides.is_empty())
            || lo.record.link.is_some()
            || rp.record.link.is_some()
        {
            return Ok(false);
        }
        let base = self.base(store, lo, &rp.reference)?;
        let catalog = self.catalogs.get(&rp.project_id).ok_or_else(invalid)?;
        let mut left = lo.record.clone();
        let mut right = rp.record.clone();
        remap(&mut left, catalog)?;
        remap(&mut right, catalog)?;
        let a = Parts::new(self.keys, &lo.hash, &left);
        let b = Parts::new(self.keys, &rp.hash, &right);
        let (take_right, clash) = choose(
            &a.normal,
            &b.normal,
            base.as_ref().map(|p| &p.normal),
            remote_wins,
        );
        let initial = plan.conflicts.len();
        if clash {
            plan.conflicts
                .push(dispute(lo, rp, NORMAL, remote_wins, "normal", "normal"));
        }
        let mut here = if !clash && take_right {
            right.clone()
        } else {
            left.clone()
        };
        let mut there = if !clash && !take_right {
            left.clone()
        } else {
            right.clone()
        };
        here.overrides.clear();
        there.overrides.clear();
        for e in &catalog.environments {
            let l = a.overrides.get(&e.id);
            let r = b.overrides.get(&e.id);
            let ancestor = base.as_ref().map(|p| {
                p.overrides.iter().find_map(|(id, fingerprint)| {
                    (id == &e.id || catalog.merged.get(id) == Some(&e.name)).then_some(fingerprint)
                })
            });
            let (use_right, disputed) = choose(&l, &r, ancestor.as_ref(), remote_wins);
            if disputed {
                let state = |present| if present { "override" } else { "missing" };
                plan.conflicts.push(dispute(
                    lo,
                    rp,
                    &e.name,
                    remote_wins,
                    state(l.is_some()),
                    state(r.is_some()),
                ));
            }
            for (result, prefer_right) in [(&mut here, false), (&mut there, true)] {
                let take = if disputed { prefer_right } else { use_right };
                let winner = if take { &right } else { &left };
                if let Some(v) = winner.overrides.iter().find(|v| v.id == e.id) {
                    result.overrides.push(v.clone());
                }
            }
        }
        for (id, name) in &catalog.retired {
            let l = a.overrides.get(id);
            let r = b.overrides.get(id);
            if l == r {
                continue;
            }
            let old = base.as_ref().map(|p| p.overrides.get(id));
            if old != Some(l.or(r)) {
                plan.conflicts.push(removal(lo, rp, name, l.is_some()));
                for (side, original) in [(&mut here, &left), (&mut there, &right)] {
                    if let Some(v) = original.overrides.iter().find(|v| &v.id == id) {
                        side.overrides.push(v.clone());
                    }
                }
            }
        }
        for side in [&mut here, &mut there] {
            side.overrides.sort_by(|a, b| a.id.cmp(&b.id));
            // An approval for a complete record cannot authorize slots imported
            // from an unapproved version of the other side.
            if side.overrides != right.overrides {
                side.retain_pending_author(&left);
            }
            if side.overrides != left.overrides {
                side.retain_pending_author(&right);
            }
        }
        let mut result = if remote_wins {
            there.clone()
        } else {
            here.clone()
        };
        if plan.conflicts.len() != initial {
            self.choices.insert(rp.reference.clone(), (here, there));
            result
                .overrides
                .retain(|v| !catalog.retired.contains_key(&v.id));
        }
        let mut merged = rp.clone();
        if result == rp.record && rp.record.rev > lo.record.rev {
            plan.updated.push(merged);
        } else if result == lo.record && lo.record.rev > rp.record.rev {
            plan.unchanged += 1;
        } else {
            result.rev = next_rev(left.rev.max(right.rev))?;
            result.updated_at = std::cmp::max(&left.updated_at, &right.updated_at).clone();
            result.secret_changed_at =
                std::cmp::max(&left.secret_changed_at, &right.secret_changed_at).clone();
            merged.record = result;
            merged.hash = record_hash(&merged.record);
            plan.updated.push(merged);
        }
        Ok(true)
    }

    /// Also normalize single-sided updates, new keys and retained local
    /// records. A concurrent addition in a removed environment needs review.
    pub(super) fn reconcile(
        &mut self,
        local: &BTreeMap<String, SyncRecord>,
        remote: &BTreeMap<String, Payload>,
        plan: &mut Plan,
    ) -> Result<()> {
        let mut considered: BTreeSet<_> = plan.deleted.iter().cloned().collect();
        for p in plan.added.iter_mut().chain(&mut plan.updated) {
            considered.insert(p.reference.clone());
            let Some(c) = self.catalogs.get(&p.project_id) else {
                continue;
            };
            if !needs_remap(&p.record, c) {
                continue;
            }
            let original = local
                .get(&p.reference)
                .cloned()
                .unwrap_or_else(|| as_local(p));
            reconcile_row(
                p,
                &original,
                c,
                false,
                &mut plan.conflicts,
                &mut self.choices,
            )?;
        }
        for (reference, lo) in local {
            let Some(c) = self.catalogs.get(&lo.project_id) else {
                continue;
            };
            if considered.contains(reference) || !needs_remap(&lo.record, c) {
                continue;
            }
            let mut p = remote.get(reference).cloned().unwrap_or_else(|| Payload {
                reference: reference.clone(),
                project_id: lo.project_id.clone(),
                project_name: lo.project_name.clone(),
                record: lo.record.clone(),
                hash: lo.hash.clone(),
                pushed_by: self.keys.machine_id.clone(),
                pushed_at: lo.record.updated_at.clone(),
            });
            p.record = lo.record.clone();
            reconcile_row(&mut p, lo, c, true, &mut plan.conflicts, &mut self.choices)?;
            plan.updated.push(p);
        }
        Ok(())
    }
}

impl super::Merge {
    /// Recovering a concurrently removed environment must never re-enable
    /// grants or links to its old identity.
    pub(super) fn restore_selected_environments(&mut self) -> Result<()> {
        let mut restored = BTreeMap::new();
        let mut changed = BTreeSet::new();
        for item in self.plan.added.iter_mut().chain(&mut self.plan.updated) {
            if item.record.overrides.is_empty() {
                continue;
            }
            let c = self
                .catalogs
                .get_mut(&item.project_id)
                .ok_or_else(invalid)?;
            if !needs_remap(&item.record, c) {
                continue;
            }
            remap(&mut item.record, c)?;
            for slot in &mut item.record.overrides {
                let Some(name) = c.retired.get(&slot.id) else {
                    continue;
                };
                let key = (item.project_id.clone(), slot.id.clone());
                let id = restored.entry(key).or_insert_with(|| {
                    let id = vaultos_core::crypto::random_id();
                    let mut recovered = name.clone();
                    for n in 1.. {
                        if !c.environments.iter().any(|e| e.name == recovered) {
                            break;
                        }
                        let suffix = format!("-recovered-{n}");
                        recovered =
                            format!("{}{}", &name[..name.len().min(48 - suffix.len())], suffix);
                    }
                    c.environments.push(Environment {
                        id: id.clone(),
                        name: recovered,
                        protected: true,
                    });
                    changed.insert(item.project_id.clone());
                    id
                });
                slot.id.clone_from(id);
            }
            item.record.overrides.sort_by(|a, b| a.id.cmp(&b.id));
            item.hash = record_hash(&item.record);
        }
        for pid in changed {
            let mut catalog = self.catalogs.remove(&pid).ok_or_else(invalid)?;
            catalog.rev = next_rev(catalog.rev)?;
            catalog.updated_at = vaultos_core::model::now_iso();
            let update = self
                .plan
                .updated
                .iter_mut()
                .chain(&mut self.plan.added)
                .find(|p| p.project_id == pid && p.record.environment_catalog.is_some());
            let payload = if let Some(p) = update {
                p
            } else {
                let (reference, original) = self
                    .local
                    .iter()
                    .find(|(_, r)| r.project_id == pid && r.record.environment_catalog.is_some())
                    .ok_or_else(invalid)?;
                self.plan.updated.push(Payload {
                    reference: reference.clone(),
                    project_id: pid.clone(),
                    project_name: original.project_name.clone(),
                    record: original.record.clone(),
                    hash: original.hash.clone(),
                    pushed_by: self.keys.machine_id.clone(),
                    pushed_at: catalog.updated_at.clone(),
                });
                self.plan.updated.last_mut().ok_or_else(invalid)?
            };
            payload.record.rev = catalog.rev;
            payload.record.updated_at.clone_from(&catalog.updated_at);
            payload.record.environment_catalog = Some(catalog);
            check_record(&payload.record)?;
            payload.hash = record_hash(&payload.record);
        }
        Ok(())
    }
}

fn as_local(p: &Payload) -> SyncRecord {
    SyncRecord {
        project_id: p.project_id.clone(),
        project_name: p.project_name.clone(),
        record: p.record.clone(),
        hash: p.hash.clone(),
    }
}

fn needs_remap(r: &Record, c: &Catalog) -> bool {
    r.overrides
        .iter()
        .any(|v| c.merged.contains_key(&v.id) || c.retired.contains_key(&v.id))
}

fn remap(r: &mut Record, c: &Catalog) -> Result<()> {
    let mut ids = BTreeSet::new();
    for v in &mut r.overrides {
        if let Some(name) = c.merged.get(&v.id) {
            let active = c
                .environments
                .iter()
                .find(|e| &e.name == name)
                .ok_or_else(invalid)?;
            v.id.clone_from(&active.id);
        }
        if (!c.environments.iter().any(|e| e.id == v.id) && !c.retired.contains_key(&v.id))
            || !ids.insert(v.id.clone())
        {
            return Err(invalid());
        }
    }
    r.overrides.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(())
}

fn reconcile_row(
    p: &mut Payload,
    lo: &SyncRecord,
    c: &Catalog,
    local_value: bool,
    conflicts: &mut Vec<Value>,
    choices: &mut BTreeMap<String, (Record, Record)>,
) -> Result<()> {
    remap(&mut p.record, c)?;
    let before = p.record.clone();
    for name in p
        .record
        .overrides
        .iter()
        .filter_map(|v| c.retired.get(&v.id))
    {
        conflicts.push(removal(lo, p, name, local_value));
    }
    p.record
        .overrides
        .retain(|v| !c.retired.contains_key(&v.id));
    if before.overrides != p.record.overrides {
        let after = p.record.clone();
        choices.insert(
            p.reference.clone(),
            if local_value {
                (before, after)
            } else {
                (after, before)
            },
        );
    }
    p.record.rev = next_rev(p.record.rev.max(lo.record.rev))?;
    p.hash = record_hash(&p.record);
    Ok(())
}

/// (use remote, needs review). Unknown ancestry must never silently choose
/// between different values, including between a value and an absent override.
fn choose<T: PartialEq>(left: &T, right: &T, base: Option<&T>, remote_wins: bool) -> (bool, bool) {
    if left == right {
        (remote_wins, false)
    } else if base == Some(left) {
        (true, false)
    } else if base == Some(right) {
        (false, false)
    } else {
        (remote_wins, true)
    }
}

fn removal(lo: &SyncRecord, rp: &Payload, name: &str, local_value: bool) -> Value {
    let (l, r) = if local_value {
        ("override", "removed")
    } else {
        ("removed", "override")
    };
    dispute(lo, rp, name, local_value, l, r)
}

fn dispute(
    lo: &SyncRecord,
    rp: &Payload,
    name: &str,
    remote_wins: bool,
    left: &str,
    right: &str,
) -> Value {
    json!({
        "ref": rp.reference, "project": lo.project_name, "key": lo.record.key,
        "environment": name, "localState": left, "remoteState": right,
        "localRev": lo.record.rev, "remoteRev": rp.record.rev,
        "localUpdatedAt": lo.record.updated_at, "remoteUpdatedAt": rp.record.updated_at,
        "resolution": if remote_wins { "remote" } else { "local" },
    })
}
