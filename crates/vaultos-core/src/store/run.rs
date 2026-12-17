//! Values for programs: resolving `vault://` references and the environment `vaultos run`
//! and `run_with_secrets` give a command.

use super::*;
use crate::activity::Outcome;
use crate::refs::{SecretRef, MAX_REFS};
use crate::totp::Totp;

/// A project's values for a program's environment.
#[derive(Debug)]
pub struct EnvValues {
    pub project: String,
    pub pairs: Vec<(String, Zeroizing<String>)>,
    /// Keys an agent created that still await the human's approval, left out.
    pub held_for_approval: Vec<String>,
    pub skipped: Vec<Skipped>,
    pub origins: Vec<Origin>,
}

#[derive(Debug)]
pub struct Resolved {
    pub values: Vec<Zeroizing<String>>,
    pub origins: Vec<Origin>,
}

impl Store {
    /// Bind an ongoing human confirmation to identities, never just the names in a
    /// template. A replacement key, field, link approval or environment needs a fresh
    /// confirmation. The digest has no secret values and is never persisted.
    pub fn watch_identity(&self, refs: &[SecretRef]) -> Result<[u8; 32]> {
        if refs.is_empty() || refs.len() > MAX_REFS {
            return Err(Error::invalid("A watch needs a fixed list of references"));
        }
        let st = self.state()?;
        let mut ids = Vec::with_capacity(refs.len());
        for r in refs {
            let pi = st.project(&r.project)?;
            let p = &st.projects[pi];
            let i = &p.items[st.item(pi, &r.item)?];
            if st.meta.excluded_link_projects.contains(&p.id) {
                return Err(Error::forbidden(
                    "This device no longer has access to a watched project",
                ));
            }
            let environment = p
                .lookup(&r.lookup)
                .map_err(|_| Error::forbidden("The watched environment is no longer available"))?;
            if let Some(link) = &i.meta.link {
                st.approved_link(p, i, link, environment).map_err(|_| {
                    Error::forbidden("A watched link is unavailable or its approval was revoked")
                })?;
            }
            let field = match r.field.as_str() {
                "otp" => return Err(Error::invalid("One-time codes cannot be watched")),
                "value" | "password" | "username" | "email" | "url" | "note" => None,
                label => {
                    let f = i
                        .meta
                        .fields
                        .iter()
                        .find(|f| f.id == label)
                        .or_else(|| {
                            i.meta
                                .fields
                                .iter()
                                .find(|f| f.label.eq_ignore_ascii_case(label))
                        })
                        .ok_or_else(|| Error::not_found("The watched field is missing"))?;
                    if f.kind == "otp" {
                        return Err(Error::invalid("One-time codes cannot be watched"));
                    }
                    Some(&f.id)
                }
            };
            let environment = environment.map(|e| &e.id);
            ids.push((&p.id, &i.id, field, environment, &i.meta.link));
        }
        Ok(crate::crypto::sha256(
            &serde_json::to_vec(&ids).map_err(|_| Error::Integrity)?,
        ))
    }

    /// Recheck a job's original project and key selection without opening any values.
    pub fn run_keys_approved(
        &self,
        project_id: &str,
        keys: &std::collections::HashSet<String>,
    ) -> bool {
        self.run_binding(project_id, keys, &Lookup::default())
            .is_some()
    }

    /// The identities and source of each value already delivered to a supervised job.
    /// A removed override, lost normal grant, repointed link or replaced item revokes
    /// the job even when a different value is available under the same name.
    pub fn run_binding(
        &self,
        project_id: &str,
        keys: &std::collections::HashSet<String>,
        lookup: &Lookup,
    ) -> Option<[u8; 32]> {
        let state = self.state().ok()?;
        let project = state.projects.iter().find(|p| p.id == project_id)?;
        let environment = project.lookup(lookup).ok()?.map(|e| &e.id);
        let mut ids = Vec::with_capacity(keys.len());
        for i in project.items.iter().filter(|i| keys.contains(&i.meta.key)) {
            if !i.meta.inject_approved || i.meta.archived || !i.meta.trashed_at.is_empty() {
                return None;
            }
            let selected = state.select(project, i, lookup).ok()?;
            if !selected.available() {
                return None;
            }
            ids.push((&i.meta.key, &i.id, &i.meta.link, selected.origin.source));
        }
        if ids.len() != keys.len() {
            return None;
        }
        ids.sort_unstable_by_key(|v| v.0);
        Some(crate::crypto::sha256(
            &serde_json::to_vec(&(environment, ids)).ok()?,
        ))
    }

    /// Resolves references in order, auditing keys by project. Agents cannot
    /// see archived or trashed items, nor read one-time codes; their scopes are checked by
    /// the caller.
    pub fn resolve_refs(
        &mut self,
        refs: &[SecretRef],
        purpose: &str,
        actor: &str,
    ) -> Result<Vec<Zeroizing<String>>> {
        Ok(self.resolve_with_origins(refs, purpose, actor)?.values)
    }

    pub fn resolve_with_origins(
        &mut self,
        refs: &[SecretRef],
        purpose: &str,
        actor: &str,
    ) -> Result<Resolved> {
        if refs.len() > MAX_REFS {
            return Err(Error::invalid(format!(
                "At most {MAX_REFS} references at a time"
            )));
        }
        let mut out = Vec::with_capacity(refs.len());
        let mut local_refs = Vec::with_capacity(refs.len());
        let mut named = std::collections::BTreeMap::<String, Vec<String>>::new();
        let mut origins = Vec::new();
        let st = self.state()?;
        let k = &self.open()?.keys;
        let mut missing = Vec::new();
        for r in refs {
            match resolve_ref(st, k, r, actor) {
                Ok((project, key, value, origin)) => {
                    let label = if origin.explicit() {
                        origin.description()
                    } else {
                        key.clone()
                    };
                    local_refs.push(format!("{project}/{label}/{}", r.field));
                    named.entry(project).or_default().push(key);
                    if origin.explicit() {
                        origins.push(origin);
                    }
                    out.push(value);
                }
                Err(Error::NotFound(name)) => {
                    if !missing.contains(&name) {
                        missing.push(name);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        match missing.as_slice() {
            [] => {}
            [name] => return Err(Error::not_found(format!("{name} was not found"))),
            _ => {
                return Err(Error::not_found(format!(
                    "Missing references: {}",
                    missing.join(", ")
                )))
            }
        }
        local_refs.sort();
        local_refs.dedup();
        let evidence = format!("{purpose}: {}", local_refs.join(", "));
        if named.is_empty() {
            named.insert(String::new(), Vec::new());
        }
        for (project, mut keys) in named {
            keys.sort();
            keys.dedup();
            self.audit_keys_with_evidence(
                "resolve",
                actor,
                &project,
                keys.iter().map(String::as_str),
                Outcome::Success,
                &evidence,
            )?;
        }
        Ok(Resolved {
            values: out,
            origins,
        })
    }

    /// A project's approved values, chosen as [`Store::inject`] chooses them, for a
    /// program's environment. Keep command evidence local.
    pub fn env_values(
        &mut self,
        project: &str,
        keys: Option<&[String]>,
        purpose: &str,
        actor: &str,
    ) -> Result<EnvValues> {
        self.env_values_in(project, keys, &Lookup::default(), purpose, actor)
    }

    pub fn env_values_in(
        &mut self,
        project: &str,
        keys: Option<&[String]>,
        lookup: &Lookup,
        purpose: &str,
        actor: &str,
    ) -> Result<EnvValues> {
        let values = self.approved_values(project, keys, lookup, false)?;
        self.audit_keys_with_evidence(
            "run",
            actor,
            &values.project,
            values.pairs.iter().map(|(k, _)| k.as_str()),
            Outcome::Recorded,
            &format!(
                "{} ({} keys): {purpose}",
                lookup.environment.as_ref().map_or_else(
                    || values.project.clone(),
                    |name| format!("{}/{name}", values.project)
                ),
                values.pairs.len()
            ),
        )?;
        Ok(values)
    }

    /// Select for both injection and execution. An explicit list is a requirement,
    /// including when a key is hidden, has no value, or is awaiting approval.
    pub(super) fn approved_values(
        &self,
        project: &str,
        keys: Option<&[String]>,
        lookup: &Lookup,
        exporting: bool,
    ) -> Result<EnvValues> {
        use std::collections::BTreeSet;
        let st = self.state()?;
        let k = &self.open()?.keys;
        let p = &st.projects[st.project(project)?];
        p.lookup(lookup)?;
        let mut origins = Vec::new();
        let mut wanted =
            keys.map(|names| names.iter().map(String::as_str).collect::<BTreeSet<_>>());
        let mut pairs = Vec::new();
        let mut held_for_approval = Vec::new();
        let mut skipped = Vec::new();
        for i in p.items.iter().filter(|i| {
            (exporting
                || i.meta.has_value
                || i.meta.link.is_some()
                || (!lookup.is_normal() && !i.meta.override_ids.is_empty()))
                && !i.meta.archived
                && i.meta.trashed_at.is_empty()
        }) {
            if !i.meta.inject_approved {
                held_for_approval.push(i.meta.key.clone());
                continue;
            }
            if wanted
                .as_mut()
                .is_some_and(|names| !names.remove(i.meta.key.as_str()))
            {
                continue;
            }
            let selected = if exporting && keys.is_none() {
                let Some(v) = st.export_selection(p, i, lookup, &mut skipped)? else {
                    continue;
                };
                v
            } else {
                st.select(p, i, lookup)?
            };
            let secret = selected.open(k)?;
            if !selected.available() {
                return Err(Error::invalid(format!("Missing value for {}", i.meta.key)));
            }
            if selected.origin.explicit() {
                origins.push(selected.origin);
            }
            pairs.push((i.meta.key.clone(), Zeroizing::new(secret.value.clone())));
        }
        if let Some(missing) = wanted.filter(|names| !names.is_empty()) {
            for key in &missing {
                validate::key_name(key)?;
            }
            return Err(Error::not_found(format!(
                "Missing or unapproved keys: {}",
                missing.into_iter().collect::<Vec<_>>().join(", ")
            )));
        }
        Ok(EnvValues {
            project: p.meta.name.clone(),
            pairs,
            held_for_approval,
            skipped,
            origins,
        })
    }
}

fn resolve_ref(
    st: &State,
    k: &Keys,
    r: &SecretRef,
    actor: &str,
) -> Result<(String, String, Zeroizing<String>, Origin)> {
    let missing = || Error::not_found(r.to_uri());
    let pi = st.project(&r.project).map_err(|_| missing())?;
    let p = &st.projects[pi];
    let i = &p.items[st.item(pi, &r.item).map_err(|_| missing())?];
    if !i.meta.trashed_at.is_empty() || (is_agent(actor) && i.meta.archived) {
        return Err(missing());
    }
    let selected = st.select(p, i, &r.lookup)?;
    if selected.origin.explicit() && r.field != "value" {
        return Err(Error::invalid(
            "Only the value field supports links and environments",
        ));
    }
    let value = match r.field.as_str() {
        "username" => i.meta.username.clone(),
        "email" => i.meta.email.clone(),
        "url" => i.meta.url.clone(),
        "note" => i.meta.note.clone(),
        "value" | "password" | "otp" => {
            let s = selected.open(k)?;
            match r.field.as_str() {
                "value"
                    if s.value.is_empty()
                        && (i.meta.link.is_some() || !i.meta.override_ids.is_empty()) =>
                {
                    return Err(missing())
                }
                "value" if s.value.is_empty() => s.password.clone(),
                "value" => s.value.clone(),
                "password" => s.password.clone(),
                _ => {
                    forbidden_unless_human(actor, "Reading one-time codes")?;
                    let f = i
                        .meta
                        .fields
                        .iter()
                        .find(|f| f.kind == "otp" && f.has_value)
                        .ok_or_else(missing)?;
                    let uri = s.fields.iter().find(|x| x.id == f.id).ok_or_else(missing)?;
                    Totp::parse(&uri.value)?.code(Totp::now())
                }
            }
        }
        label => {
            let f = i
                .meta
                .fields
                .iter()
                .find(|f| f.id == label)
                .or_else(|| {
                    i.meta
                        .fields
                        .iter()
                        .find(|f| f.label.eq_ignore_ascii_case(label))
                })
                .ok_or_else(missing)?;
            if f.is_secret() {
                if f.kind == "otp" {
                    forbidden_unless_human(actor, "Reading one-time codes")?;
                }
                let s = k.open_secret(p, i)?;
                let v = s.fields.iter().find(|x| x.id == f.id).ok_or_else(missing)?;
                if f.kind == "otp" {
                    Totp::parse(&v.value)?.code(Totp::now())
                } else {
                    v.value.clone()
                }
            } else {
                f.value.clone()
            }
        }
    };
    Ok((
        p.meta.name.clone(),
        i.meta.key.clone(),
        Zeroizing::new(value),
        selected.origin,
    ))
}
