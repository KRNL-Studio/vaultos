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
}

impl Store {
    /// Recheck a job's original project and key selection without opening any values.
    pub fn run_keys_approved(
        &self,
        project_id: &str,
        keys: &std::collections::HashSet<String>,
    ) -> bool {
        let Ok(state) = self.state() else {
            return false;
        };
        let Some(project) = state.projects.iter().find(|p| p.id == project_id) else {
            return false;
        };
        project
            .items
            .iter()
            .filter(|i| {
                i.meta.has_value
                    && i.meta.inject_approved
                    && !i.meta.archived
                    && i.meta.trashed_at.is_empty()
                    && keys.contains(&i.meta.key)
            })
            .count()
            == keys.len()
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
        if refs.len() > MAX_REFS {
            return Err(Error::invalid(format!(
                "At most {MAX_REFS} references at a time"
            )));
        }
        let mut out = Vec::with_capacity(refs.len());
        let mut local_refs = Vec::with_capacity(refs.len());
        let mut named = std::collections::BTreeMap::<String, Vec<String>>::new();
        let st = self.state()?;
        let k = &self.open()?.keys;
        let mut missing = Vec::new();
        for r in refs {
            match resolve_ref(st, k, r, actor) {
                Ok((project, key, value)) => {
                    local_refs.push(format!("{project}/{key}/{}", r.field));
                    named.entry(project).or_default().push(key);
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
        Ok(out)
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
        let values = self.approved_values(project, keys)?;
        self.audit_keys_with_evidence(
            "run",
            actor,
            &values.project,
            values.pairs.iter().map(|(k, _)| k.as_str()),
            Outcome::Recorded,
            &format!(
                "{} ({} keys): {purpose}",
                values.project,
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
    ) -> Result<EnvValues> {
        use std::collections::BTreeSet;
        let st = self.state()?;
        let k = &self.open()?.keys;
        let p = &st.projects[st.project(project)?];
        let mut wanted =
            keys.map(|names| names.iter().map(String::as_str).collect::<BTreeSet<_>>());
        let mut pairs = Vec::new();
        let mut held_for_approval = Vec::new();
        for i in p
            .items
            .iter()
            .filter(|i| i.meta.has_value && !i.meta.archived && i.meta.trashed_at.is_empty())
        {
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
            let secret = k.open_secret(p, i)?;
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
        })
    }
}

fn resolve_ref(
    st: &State,
    k: &Keys,
    r: &SecretRef,
    actor: &str,
) -> Result<(String, String, Zeroizing<String>)> {
    let missing = || Error::not_found(r.to_uri());
    let pi = st.project(&r.project).map_err(|_| missing())?;
    let p = &st.projects[pi];
    let i = &p.items[st.item(pi, &r.item).map_err(|_| missing())?];
    if is_agent(actor) && (i.meta.archived || !i.meta.trashed_at.is_empty()) {
        return Err(missing());
    }
    let value = match r.field.as_str() {
        "username" => i.meta.username.clone(),
        "email" => i.meta.email.clone(),
        "url" => i.meta.url.clone(),
        "note" => i.meta.note.clone(),
        "value" | "password" | "otp" => {
            let s = k.open_secret(p, i)?;
            match r.field.as_str() {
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
    ))
}
