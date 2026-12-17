//! Removing an environment retires identities across sync. Recovery is a
//! local history operation and always allocates a fresh identity.
use super::*;
use crate::crypto::{hex, hmac_sha256};
use crate::environments::{Environment, MAX_ENVIRONMENTS};
use crate::model::SecretValue;
use serde::Deserialize;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Removed {
    project_id: String,
    environment: Environment,
    // Keyed by item identity; never reattach to a replacement of the same name.
    overrides: Vec<SecretValue>,
}

fn review(k: &Keys, st: &State, p: &Project, env: &Environment) -> Result<Value> {
    let mut overrides = Vec::new();
    let mut links = Vec::new();
    let mut grants = Vec::new();
    let mut identities = Vec::new();
    for i in &p.items {
        if i.meta.override_ids.contains(&env.id) {
            overrides.push(&i.meta.key);
            identities.push((&i.id, i.rev, &i.secret.n));
        }
        if i.meta.link.is_some()
            || i.meta
                .shares
                .iter()
                .any(|s| s.environments.iter().any(|m| m.source == env.id))
        {
            links.push(&i.meta.key);
            identities.push((&i.id, i.rev, &i.secret.n));
        }
    }
    let mut agents = Vec::new();
    for a in &st.meta.agents {
        if a["environmentGrants"][&p.id]["environments"][&env.name] == env.id {
            grants.push(a["name"].as_str().ok_or(Error::Integrity)?);
            agents.push((&a["id"], &a["environmentGrants"][&p.id]));
        }
    }
    let mut summary = json!({
        "project": p.meta.name, "environment": env.name, "protected": env.protected,
        "overrides": overrides, "linkedKeys": links, "agentGrants": grants,
        "recovery": "Recover from local history while retained. Grants and linked environment access require new approval."
    });
    let body = json!([
        "vaultos/v4/remove-environment",
        p.id,
        env.id,
        p.meta.environment_catalog,
        summary,
        identities,
        agents
    ]);
    summary["digest"] = json!(hex(&hmac_sha256(&k.mac, body.to_string().as_bytes())));
    Ok(summary)
}

fn bump(r: &mut Record, now: &str) -> Result<()> {
    r.rev = r.rev.checked_add(1).ok_or(Error::Integrity)?;
    r.modified_by = HUMAN.into();
    r.updated_at = now.to_owned();
    r.secret_changed_at = now.to_owned();
    Ok(())
}

fn changed(p: &mut Project, now: &str) -> Result<()> {
    let c = p
        .meta
        .environment_catalog
        .as_mut()
        .ok_or(Error::Integrity)?;
    c.rev = c.rev.checked_add(1).ok_or(Error::Integrity)?;
    c.updated_at = now.to_owned();
    p.meta.updated_at = now.to_owned();
    p.sealed_meta = None;
    Ok(())
}

impl State {
    /// Keep the explicit grant even if it is now empty. Removing an entry
    /// would change a named-only grant back into legacy normal access.
    pub(super) fn prune_environment_grants(&mut self) {
        for a in &mut self.meta.agents {
            let Some(grants) = a
                .get_mut("environmentGrants")
                .and_then(Value::as_object_mut)
            else {
                continue;
            };
            for p in &self.projects {
                if let Some(ids) = grants
                    .get_mut(&p.id)
                    .and_then(|g| g.get_mut("environments"))
                    .and_then(Value::as_object_mut)
                {
                    ids.retain(|name, id| {
                        p.environments()
                            .iter()
                            .any(|e| e.name == *name && e.id == *id)
                    });
                }
            }
        }
    }

    pub(super) fn recover_environment(&mut self, k: &Keys, before: Value) -> Result<()> {
        let removed: Removed = serde_json::from_value(before).map_err(|_| Error::Integrity)?;
        let p = self
            .projects
            .iter_mut()
            .find(|p| p.id == removed.project_id)
            .ok_or_else(|| Error::not_found("Restore this environment's project first"))?;
        let mut env = removed.environment;
        let c = p
            .meta
            .environment_catalog
            .as_mut()
            .ok_or(Error::Integrity)?;
        if c.retired.get(&env.id) != Some(&env.name)
            || c.environments.iter().any(|e| e.name == env.name)
        {
            return Err(Error::Conflict(
                "This environment has changed or its name is in use. No values were restored."
                    .into(),
            ));
        }
        if c.environments.len() >= MAX_ENVIRONMENTS {
            return Err(Error::invalid("Too many environments"));
        }
        env.id = random_id();
        c.environments.push(env.clone());
        let now = now_iso();
        for mut old in removed.overrides {
            let idx = p.items.iter().position(|i| i.id == old.id && i.meta.link.is_none())
                .ok_or_else(|| Error::Conflict("An original key is no longer in this project. Return it before restoring its environment.".into()))?;
            let mut record = k.record(p, &p.items[idx])?;
            old.id.clone_from(&env.id);
            record.overrides.push(old);
            record.overrides.sort_by(|a, b| a.id.cmp(&b.id));
            bump(&mut record, &now)?;
            p.items[idx] = k.item_from_record(p, &record)?;
        }
        changed(p, &now)
    }
}

impl Store {
    /// Preview with no digest. Only the matching reviewed digest commits a
    /// change, under the store lock, with all affected overrides in history.
    pub fn remove_environment(
        &mut self,
        project: &str,
        name: &str,
        expect: Option<&str>,
        actor: &str,
    ) -> Result<Value> {
        forbidden_unless_human(actor, "removing an environment")?;
        let st = self.state()?;
        let pi = st.project(project)?;
        let p = &st.projects[pi];
        let e = p.environment(name)?;
        let summary = review(&self.open()?.keys, st, p, e)?;
        let Some(digest) = expect else {
            return Ok(summary);
        };
        if summary["digest"] != digest {
            return Err(Error::Conflict(
                "The environment, overrides, links or grants changed. Review removal again.".into(),
            ));
        }
        self.audit(
            "remove-environment",
            &format!("{}/{}", p.meta.name, name),
            actor,
        )?;
        self.mutate(|k, st| {
            let p = &mut st.projects[pi];
            let cat = p
                .meta
                .environment_catalog
                .as_mut()
                .ok_or(Error::Integrity)?;
            let index = cat
                .environments
                .iter()
                .position(|e| e.name == name)
                .ok_or(Error::Integrity)?;
            let env = cat.environments.remove(index);
            cat.retired.insert(env.id.clone(), env.name.clone());
            cat.merged.retain(|id, alias| {
                if alias == name {
                    cat.retired.insert(id.clone(), alias.clone());
                    false
                } else {
                    true
                }
            });
            let now = now_iso();
            let mut archive = Removed {
                project_id: p.id.clone(),
                environment: env,
                overrides: Vec::new(),
            };
            for ii in 0..p.items.len() {
                let item = &p.items[ii];
                if !item.meta.override_ids.contains(&archive.environment.id) {
                    continue;
                }
                let mut record = k.record(p, item)?;
                let pos = record
                    .overrides
                    .iter()
                    .position(|v| v.id == archive.environment.id)
                    .ok_or(Error::Integrity)?;
                let mut old = record.overrides.remove(pos);
                old.id.clone_from(&item.id);
                archive.overrides.push(old);
                bump(&mut record, &now)?;
                p.items[ii] = k.item_from_record(p, &record)?;
            }
            changed(p, &now)?;
            let project_name = p.meta.name.clone();
            st.prune_environment_grants();
            // MatchingEnvironment already pins both IDs. A retired mapping
            // must remain pinned to prevent fallback on a previously protected link.
            let id = k.history_entry(
                st,
                actor,
                "remove_environment",
                Some(&project_name),
                None,
                Payload {
                    before: Some(to_value(&archive)),
                    after: None,
                },
                Some(name.to_owned()),
            )?;
            Ok(
                json!({"project": project_name, "removed":name, "overrides":summary["overrides"],
                "historyId":id, "recovery":summary["recovery"]}),
            )
        })
    }

    pub fn restore_environment(&mut self, history_id: &str, actor: &str) -> Result<Value> {
        forbidden_unless_human(actor, "restoring an environment")?;
        let entry = self
            .state()?
            .history
            .iter()
            .find(|e| e.id == history_id && e.action == "remove_environment")
            .ok_or_else(|| Error::not_found("Environment removal not found in local history"))?;
        let result = json!({"project":entry.project, "restored":entry.reference,
            "review":"Grant agent and linked environment access again as needed."});
        self.revert(history_id, actor)?;
        Ok(result)
    }
}
