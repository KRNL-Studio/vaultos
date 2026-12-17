//! Review and restore one historical value. Links, approvals and other
//! environments cannot be changed by restoring an old snapshot.
use super::*;
use crate::crypto::{hex, hmac_sha256};

struct Prepared {
    pi: usize,
    ii: Option<usize>,
    before: Option<Record>,
    next: Record,
    review: Value,
}

fn prepare(keys: &Keys, state: &State, history_id: &str, lookup: &Lookup) -> Result<Prepared> {
    let entry = state
        .history
        .iter()
        .find(|e| e.id == history_id)
        .ok_or_else(|| Error::not_found("History entry not found"))?;
    let payload = history::open_payload(&keys.vk, &keys.vault_id, entry)?;
    let version: Record = match entry.action.as_str() {
        "delete_secret" => payload.before,
        "create_secret" | "update_secret" | "move_secret" | "conflict_version" => payload.after,
        _ => None,
    }
    .and_then(|v| serde_json::from_value(v).ok())
    .ok_or_else(|| Error::invalid("This change has no version to restore"))?;
    let found = state.projects.iter().enumerate().find_map(|(pi, p)| {
        p.items
            .iter()
            .position(|i| i.id == version.id)
            .map(|ii| (pi, ii))
    });
    let (pi, ii) = match found {
        Some((pi, ii)) => (pi, Some(ii)),
        None => {
            let pi = entry
                .project
                .as_deref()
                .and_then(|n| state.project_index(n))
                .ok_or_else(|| Error::not_found("The item's project no longer exists"))?;
            if state.item(pi, &version.key).is_ok() {
                return Err(Error::Conflict(
                    "A different item already uses this key".into(),
                ));
            }
            (pi, None)
        }
    };
    let p = &state.projects[pi];
    let target = p.lookup(lookup)?;
    let before = ii.map(|idx| keys.record(p, &p.items[idx])).transpose()?;
    if version.link.is_some() || before.as_ref().is_some_and(|r| r.link.is_some()) {
        return Err(Error::invalid("Use Change link to review a linked key"));
    }
    if before.as_ref().is_some_and(|r| !r.trashed_at.is_empty()) {
        return Err(Error::invalid("Restore this item from the Trash first"));
    }
    if (target.is_some() || !version.overrides.is_empty())
        && entry.project.as_deref() != Some(&p.meta.name)
    {
        return Err(Error::invalid("This version belongs to another project"));
    }

    let mut affected = Vec::new();
    let mut fields = Vec::new();
    let mut next = before.as_ref().unwrap_or(&version).clone();
    let action = match (&before, target) {
        (Some(cur), Some(env)) => {
            next.overrides.retain(|v| v.id != env.id);
            let old = version
                .overrides
                .iter()
                .find(|v| v.id == env.id)
                .or_else(|| {
                    // A rejected conflict version can contain a concurrently
                    // retired slot. Only a reviewed restore can move that exact
                    // value to a freshly created environment of the same name.
                    let c = p.meta.environment_catalog.as_ref()?;
                    version.overrides.iter().find(|v| {
                        c.merged.get(&v.id) == Some(&env.name)
                            || (entry.action == "conflict_version"
                                && c.retired.get(&v.id) == Some(&env.name))
                    })
                });
            if let Some(v) = old {
                let mut restored = v.clone();
                restored.id.clone_from(&env.id);
                next.overrides.push(restored);
                next.overrides.sort_by(|a, b| a.id.cmp(&b.id));
                if cur.overrides == next.overrides {
                    "This override is already current.".to_owned()
                } else {
                    format!("Restore only the {} override.", env.name)
                }
            } else if cur.overrides == next.overrides {
                format!("Neither version has a {} override.", env.name)
            } else if env.protected || cur.value.is_empty() {
                format!(
                    "Remove the {} override. This key will have no value in {}.",
                    env.name, env.name
                )
            } else {
                format!(
                    "Remove the {} override. Lookups in {} will fall back to normal unless strict.",
                    env.name, env.name
                )
            }
        }
        (Some(cur), None) => {
            next.value.clone_from(&version.value);
            // Keep the original version behavior for ordinary items and for
            // typed credentials with no environment-selectable value.
            if p.meta.environment_catalog.is_none()
                || (cur.value.is_empty()
                    && version.value.is_empty()
                    && cur.overrides.is_empty()
                    && version.overrides.is_empty())
            {
                macro_rules! restore_field {
                    ($field:ident, $label:literal) => {
                        if cur.$field != version.$field {
                            next.$field.clone_from(&version.$field);
                            fields.push($label);
                        }
                    };
                }
                restore_field!(password, "password");
                restore_field!(username, "username");
                restore_field!(email, "email");
                restore_field!(url, "URL");
                restore_field!(provider, "provider");
                restore_field!(kind, "item type");
                restore_field!(permission, "permission");
                restore_field!(note, "note");
                restore_field!(expires_at, "expiry");
                restore_field!(tags, "tags");
                restore_field!(favorite, "favorite");
                restore_field!(archived, "archive status");
                restore_field!(fields, "custom fields");
            }
            if cur.value != next.value {
                fields.insert(0, "normal value");
                for env in p
                    .environments()
                    .iter()
                    .filter(|e| !e.protected && !cur.overrides.iter().any(|v| v.id == e.id))
                {
                    affected.push(&env.name);
                }
            }
            if fields.is_empty() {
                "This normal version is already current.".to_owned()
            } else if next.value.is_empty() && !cur.value.is_empty() {
                "Remove the normal value. This version had none.".to_owned()
            } else if fields.len() == 1 && fields[0] == "normal value" {
                "Restore only the normal value.".to_owned()
            } else {
                "Restore these normal item fields.".to_owned()
            }
        }
        (None, None) if version.overrides.is_empty() && version.shares.is_empty() => {
            // Pre-Trash history can contain a restorable, deleted plain item.
            next.trashed_at.clear();
            next.attachments.clear();
            "Recreate this deleted item without attachments.".to_owned()
        }
        _ => return Err(Error::invalid("Restore the original item first")),
    };
    // Restoring a historical agent edit must not release an unreviewed value.
    next.retain_pending_author(&version);
    // The binding also detects same-revision concurrent edits. Never send
    // a raw hash of a secret or its old value to the renderer.
    let identity = json!([
        "vaultos/v4/preview-version",
        history_id,
        p.id,
        next.id,
        p.meta.environment_catalog,
        lookup,
        before.as_ref().map(record_hash),
        record_hash(&next)
    ]);
    let binding = hex(&hmac_sha256(&keys.mac, identity.to_string().as_bytes()));
    let review = json!({
        "project":p.meta.name, "projectId":p.id, "key":next.key,
        "environment":lookup.environment, "protected":target.is_some_and(|e| e.protected),
        "historyId":history_id, "timestamp":entry.ts,
        "binding":binding, "action":action, "fields":fields, "affectedFallbacks":affected,
        "changes":before.as_ref() != Some(&next)
    });
    next.rev = next
        .rev
        .max(version.rev)
        .checked_add(1)
        .ok_or(Error::Integrity)?;
    next.updated_at = now_iso();
    next.modified_by = HUMAN.to_owned();
    if before.as_ref().is_none_or(|cur| secret_changed(cur, &next)) {
        next.secret_changed_at.clone_from(&next.updated_at);
    }
    Ok(Prepared {
        pi,
        ii,
        before,
        next,
        review,
    })
}

impl Store {
    /// A value-free preview, pinned to the selected value and current item.
    pub fn preview_version(&self, history_id: &str, lookup: &Lookup, actor: &str) -> Result<Value> {
        forbidden_unless_human(actor, "reviewing a version")?;
        Ok(prepare(&self.open()?.keys, self.state()?, history_id, lookup)?.review)
    }

    /// The original API restores normal only. UI callers submit the review
    /// they showed to the owner, checked again inside the same atomic save.
    pub fn restore_version(&mut self, history_id: &str, actor: &str) -> Result<String> {
        let lookup = Lookup::default();
        let review = self.preview_version(history_id, &lookup, actor)?;
        self.restore_version_reviewed(history_id, &lookup, &review, actor)
    }

    pub fn restore_version_reviewed(
        &mut self,
        history_id: &str,
        lookup: &Lookup,
        reviewed: &Value,
        actor: &str,
    ) -> Result<String> {
        forbidden_unless_human(actor, "restoring a version")?;
        self.mutate(|k, st| {
            let Prepared {
                pi,
                ii,
                before,
                next,
                review,
            } = prepare(k, st, history_id, lookup)?;
            if review != *reviewed {
                return Err(Error::Conflict(
                    "The item or its environments changed. Review this version again.".into(),
                ));
            }
            if review["changes"] == false {
                return Ok(next.key.clone());
            }
            let item = k.item_from_record(&st.projects[pi], &next)?;
            let action = if let Some(ii) = ii {
                st.projects[pi].items[ii] = item;
                "update_secret"
            } else {
                let pid = st.projects[pi].id.clone();
                st.projects[pi].items.push(item);
                st.untombstone(&format!("{pid}:{}", next.id));
                "create_secret"
            };
            let p = &mut st.projects[pi];
            p.meta.updated_at.clone_from(&next.updated_at);
            p.sealed_meta = None;
            let pname = p.meta.name.clone();
            k.history_entry(
                st,
                actor,
                action,
                Some(&pname),
                Some(&next.key),
                Payload {
                    before: before.as_ref().map(to_value),
                    after: Some(to_value(&next)),
                },
                None,
            )?;
            Ok(next.key.clone())
        })
    }
}
