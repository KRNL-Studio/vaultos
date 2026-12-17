//! Owner-only reviews. The agent metadata endpoint deliberately has no review IDs.
use super::*;
use crate::crypto::{hex, hkdf, hmac_sha256};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingReview {
    pub id: String,
    pub project_id: String,
    pub project: String,
    pub key: String,
    pub owner: String,
    pub owner_name: Option<String>,
    pub created_at: String,
    pub modified_by: String,
    pub agent: Option<String>,
    pub updated_at: String,
    pub replaces_existing: bool,
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingDecision {
    pub approved: bool,
    pub decided: Vec<PendingReview>,
    pub stale: Vec<String>,
    /// Declined edits for which we could restore an approved predecessor.
    pub restored: Vec<String>,
}

const CHANGE: &str = "agentChange";

pub(super) fn agent_names(st: &State) -> HashMap<String, String> {
    st.meta
        .agents
        .iter()
        .filter_map(|a| {
            Some((
                agent_ref(a.get("id")?.as_str()?),
                a.get("name")?.as_str()?.to_owned(),
            ))
        })
        .collect()
}

/// Attribution travels inside the encrypted record. It is descriptive only:
/// agent identities and grants are local to each vault.
pub(super) fn record_change(st: &State, r: &mut Record, replaces: bool) {
    r.inject_approved = false;
    let device = st
        .meta
        .sync_keys
        .as_ref()
        .and_then(|keys| keys.open()["label"].as_str().map(str::to_owned));
    r.extra.insert(
        CHANGE.into(),
        json!({
            "actor": r.modified_by,
            "agent": agent_names(st).get(&r.modified_by),
            "device": device,
            "at": r.updated_at,
            "replaces": replaces,
        }),
    );
}

impl Record {
    /// Keep the author of an unapproved value without restoring the former
    /// owner, editable agents, link permissions or any other historical grant.
    pub fn retain_pending_author(&mut self, version: &Record) {
        if !version.inject_approved {
            self.inject_approved = false;
            if let Some(change) = version.extra.get(CHANGE) {
                self.extra.insert(CHANGE.into(), change.clone());
            }
        }
    }
}

type Position = (usize, usize);

impl Store {
    /// A version includes the sealed bytes, so even a same-revision replacement
    /// received from another device invalidates the selection. Never open a value
    /// to list, select or approve it.
    fn pending_positions(&self) -> Result<Vec<(Position, PendingReview)>> {
        let keys = &self.open()?.keys;
        let key = hkdf(
            keys.vk.expose(),
            keys.vault_id.as_bytes(),
            b"vaultos/v4/pending-review",
        );
        let st = self.state()?;
        let names = agent_names(st);
        let mut rows = Vec::new();
        for (pi, p) in st.projects.iter().enumerate() {
            for (ii, i) in p.items.iter().enumerate() {
                let m = &i.meta;
                if m.inject_approved || !m.shown_to(HUMAN) {
                    continue;
                }
                let change = m.extra.get(CHANGE).unwrap_or(&Value::Null);
                let label = |field: &str| {
                    change[field]
                        .as_str()
                        .filter(|s| validate::text(s, "label", 256, false).is_ok())
                        .map(str::to_owned)
                };
                // A later owner action (for example resolving a conflict)
                // can update modifiedBy without changing who supplied the key.
                let actor = label("actor")
                    .filter(|actor| is_agent(actor))
                    .unwrap_or_else(|| m.modified_by.clone());
                let mut row = PendingReview {
                    id: String::new(),
                    project_id: p.id.clone(),
                    project: p.meta.name.clone(),
                    key: m.key.clone(),
                    owner: m.owner.clone(),
                    owner_name: names.get(&m.owner).cloned(),
                    created_at: m.created_at.clone(),
                    agent: names.get(&actor).cloned().or_else(|| label("agent")),
                    modified_by: actor,
                    updated_at: label("at")
                        .filter(|at| crate::model::parse_iso(at).is_some())
                        .unwrap_or_else(|| m.updated_at.clone()),
                    replaces_existing: change["replaces"].as_bool().unwrap_or(i.rev > 1),
                    device: label("device"),
                    environments: p
                        .environments()
                        .iter()
                        .filter(|e| m.override_ids.contains(&e.id))
                        .map(|e| e.name.clone())
                        .collect(),
                };
                let bytes = serde_json::to_vec(&(
                    &row,
                    &i.id,
                    i.rev,
                    m,
                    &i.secret,
                    &p.meta.environment_catalog,
                ))
                .map_err(|_| Error::invalid("Cannot prepare the key review"))?;
                row.id = hex(&hmac_sha256(&key, &bytes)[..16]);
                rows.push(((pi, ii), row));
            }
        }
        Ok(rows)
    }

    pub fn pending_reviews(&self) -> Result<Vec<PendingReview>> {
        let mut rows: Vec<_> = self
            .pending_positions()?
            .into_iter()
            .map(|(_, r)| r)
            .collect();
        rows.sort_by(|a, b| (&a.project, &a.key).cmp(&(&b.project, &b.key)));
        Ok(rows)
    }

    /// A reveal uses the very same version as a decision. A project/key lookup
    /// would risk disclosing a later replacement under the old label.
    pub fn reveal_pending(&mut self, id: &str) -> Result<Revealed> {
        self.reload_if_changed()?;
        let ((pi, ii), row) = self
            .pending_positions()?
            .into_iter()
            .find(|(_, r)| r.id == id)
            .ok_or_else(|| Error::Conflict("This key changed. Review it again.".into()))?;
        let st = self.state()?;
        let item = &st.projects[pi].items[ii];
        if st.item(pi, &item.id)? != ii {
            return Err(Error::Conflict("Ambiguous item ID".into()));
        }
        let item_id = item.id.clone();
        let mut result = self.reveal(&row.project_id, &item_id, HUMAN)?;
        for name in &row.environments {
            let lookup = Lookup {
                environment: Some(name.clone()),
                strict: true,
            };
            let slot = self.reveal_in(&row.project_id, &item_id, &lookup, HUMAN)?;
            result
                .fields
                .push((format!("Environment {name}"), slot.value));
        }
        Ok(result)
    }

    /// Only unchanged selections participate in the single audited save, in
    /// caller order. New arrivals cannot join an already confirmed "all".
    pub fn decide_pending(
        &mut self,
        ids: &[String],
        approve: bool,
        via: &str,
    ) -> Result<PendingDecision> {
        let mut seen = HashSet::new();
        if ids.is_empty()
            || ids.iter().any(|id| {
                id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) || !seen.insert(id)
            })
        {
            return Err(Error::invalid("Choose unique key IDs from vaultos pending"));
        }
        self.reload_if_changed()?;
        let mut current: HashMap<_, _> = self
            .pending_positions()?
            .into_iter()
            .map(|(pos, r)| (r.id.clone(), (pos, r)))
            .collect();
        let mut out = PendingDecision {
            approved: approve,
            ..Default::default()
        };
        let mut positions = Vec::new();
        for id in ids {
            if let Some((pos, row)) = current.remove(id) {
                positions.push(pos);
                out.decided.push(row);
            } else {
                out.stale.push(id.clone());
            }
        }
        if positions.is_empty() {
            return Ok(out);
        }
        self.batch(|s| {
            s.mutate(|k, st| {
                for (&pos, row) in positions.iter().zip(&out.decided) {
                    if approve {
                        k.edit_meta(st, pos, HUMAN, "update_meta", |m| m.inject_approved = true)?;
                    } else if row.replaces_existing && restore_approved(k, st, pos)? {
                        out.restored.push(row.id.clone());
                    } else {
                        k.edit_meta(st, pos, HUMAN, "trash_secret", |m| {
                            m.trashed_at = now_iso();
                            m.modified_by = HUMAN.to_owned();
                        })?;
                    }
                }
                Ok(())
            })?;
            if !approve {
                let agents = out
                    .decided
                    .iter()
                    .filter_map(|r| r.modified_by.strip_prefix("agent:").map(str::to_owned))
                    .collect::<Vec<_>>();
                s.pause_agent_reviews(&agents)?;
            }
            let action = if approve {
                "approve_inject"
            } else {
                "deny_inject"
            };
            for row in &out.decided {
                s.audit(
                    action,
                    &format!("{}/{} via {via}", row.project, row.key),
                    HUMAN,
                )?;
            }
            Ok(())
        })?;
        Ok(out)
    }
}

/// Follow only an unbroken chain of agent edits to this exact item. Never
/// reinstate unrelated, older credentials on a name match or a history gap.
fn restore_approved(k: &Keys, st: &mut State, (pi, ii): Position) -> Result<bool> {
    let p = &st.projects[pi];
    let current = k.record(p, &p.items[ii])?;
    let mut expected = current.clone();
    for e in st.history.iter().rev().filter(|e| {
        e.action == "update_secret" && is_agent(&e.actor) && e.key.as_ref() == Some(&current.key)
    }) {
        let payload = history::open_payload(&k.vk, &k.vault_id, e)?;
        let Some(after) = payload
            .after
            .and_then(|v| serde_json::from_value::<Record>(v).ok())
        else {
            continue;
        };
        if after != expected {
            continue;
        }
        let Some(before) = payload
            .before
            .and_then(|v| serde_json::from_value::<Record>(v).ok())
        else {
            break;
        };
        if before.id != current.id || before.rev >= expected.rev {
            break;
        }
        expected = before;
        if !expected.inject_approved {
            continue;
        }
        expected.rev = current
            .rev
            .checked_add(1)
            .ok_or_else(|| Error::invalid("Invalid revision"))?;
        expected.updated_at = now_iso();
        expected.modified_by = HUMAN.to_owned();
        let item = k.item_from_record(p, &expected)?;
        let name = p.meta.name.clone();
        st.projects[pi].items[ii] = item;
        k.history_entry(
            st,
            HUMAN,
            "update_secret",
            Some(&name),
            Some(&current.key),
            Payload {
                before: Some(to_value(&current)),
                after: Some(to_value(&expected)),
            },
            None,
        )?;
        return Ok(true);
    }
    Ok(false)
}
