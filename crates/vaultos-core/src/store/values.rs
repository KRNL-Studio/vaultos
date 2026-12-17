//! One resolver for lists, references, reveal, injection, export and job rechecks.
//! Selection is metadata-only. Open only the selected item's sealed secret afterwards.
use super::*;
use crate::environments::{
    check_name, Catalog, Environment, Lookup, Origin, Source, MAX_ENVIRONMENTS,
};
use crate::model::SecretValue;

pub(super) struct Selected<'a> {
    project: &'a Project,
    item: &'a Item,
    override_id: Option<&'a str>,
    pub origin: Origin,
    strict: bool,
}

impl Selected<'_> {
    pub fn open(&self, keys: &Keys) -> Result<ItemSecret> {
        if self.origin.source == Source::Missing {
            return Err(Error::invalid(format!(
                "Missing override for {} in {}. No fallback was used.",
                self.origin.key,
                self.origin
                    .environment
                    .as_deref()
                    .unwrap_or("this environment")
            )));
        }
        let mut secret = keys.open_secret(self.project, self.item)?;
        // A link exposes exactly one value. A named selection cannot return the password
        // or any custom field from an otherwise ungranted normal record either.
        if self.origin.explicit() {
            let value = match self.override_id {
                Some(id) => secret
                    .overrides
                    .iter()
                    .find(|v| v.id == id)
                    .ok_or(Error::Integrity)?
                    .value
                    .clone(),
                None => std::mem::take(&mut secret.value),
            };
            secret = ItemSecret::default();
            secret.value = value;
        }
        Ok(secret)
    }

    pub fn available(&self) -> bool {
        self.origin.source != Source::Missing
            && (self.override_id.is_some() || self.item.meta.has_value)
    }
}

impl Project {
    pub(super) fn environments(&self) -> &[Environment] {
        self.meta
            .environment_catalog
            .as_ref()
            .map_or(&[], |c| &c.environments)
    }

    pub(super) fn check_override_ids(&self) -> Result<()> {
        let catalog = self.environments();
        if self
            .items
            .iter()
            .flat_map(|i| &i.meta.override_ids)
            .any(|id| !catalog.iter().any(|e| e.id == *id))
        {
            return Err(Error::Conflict(
                "An override has no matching project environment. Resolve the environment changes first.".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn environment(&self, name: &str) -> Result<&Environment> {
        check_name(name)?;
        self.environments()
            .iter()
            .find(|e| e.name == name)
            .ok_or_else(|| {
                Error::not_found(format!("Environment {name} was not found in this project"))
            })
    }

    pub(super) fn lookup(&self, lookup: &Lookup) -> Result<Option<&Environment>> {
        lookup.validate()?;
        lookup
            .environment
            .as_deref()
            .map(|n| self.environment(n))
            .transpose()
    }
}

impl State {
    pub(super) fn select<'a>(
        &'a self,
        p: &'a Project,
        i: &'a Item,
        lookup: &Lookup,
    ) -> Result<Selected<'a>> {
        let requested = p.lookup(lookup)?;
        let linked = i.meta.link.is_some();
        let (project, item, matched) = if let Some(link) = &i.meta.link {
            self.link_target(p, i, link, requested)?
        } else {
            (p, i, requested)
        };
        let override_id = matched
            .filter(|env| item.meta.override_ids.contains(&env.id))
            .map(|env| env.id.as_str());
        let strict = lookup.strict
            || requested.is_some_and(|e| e.protected)
            || matched.is_some_and(|e| e.protected);
        let source = if requested.is_none() && linked && !item.meta.has_value {
            return Err(Error::not_found(
                "No normal value is available for this linked key. Select an environment.",
            ));
        } else if requested.is_none() {
            Source::Normal
        } else if override_id.is_some() {
            Source::Override
        } else if strict || !item.meta.has_value {
            Source::Missing
        } else {
            Source::Fallback
        };
        Ok(Selected {
            project,
            item,
            override_id,
            strict,
            origin: Origin {
                key: i.meta.key.clone(),
                environment: lookup.environment.clone(),
                source,
                linked,
            },
        })
    }

    /// Only a whole, non-strict export may omit an unavailable item.
    /// Validation and decryption errors still abort before writing anything.
    pub(super) fn export_selection<'a>(
        &'a self,
        p: &'a Project,
        i: &'a Item,
        lookup: &Lookup,
        skipped: &mut Vec<Skipped>,
    ) -> Result<Option<Selected<'a>>> {
        let requested = p.lookup(lookup)?;
        let required = lookup.strict
            || requested.is_some_and(|e| e.protected)
            || i.meta.link.as_ref().is_some_and(|link| {
                self.approved_link(p, i, link, requested)
                    .is_ok_and(|(_, _, source)| source.is_some_and(|e| e.protected))
            });
        let linked = i.meta.link.is_some();
        let reason = match self.select(p, i, lookup) {
            Ok(selected) if selected.available() || selected.strict => return Ok(Some(selected)),
            Ok(_) => "No value for this selection",
            Err(Error::Conflict(_) | Error::NotFound(_)) if linked && !required => {
                "Linked value unavailable on this device"
            }
            Err(e) => return Err(e),
        };
        skipped.push(Skipped {
            key: i.meta.key.clone(),
            linked,
            reason,
        });
        Ok(None)
    }

    pub(super) fn describe(&self, p: &Project, i: &Item, lookup: &Lookup) -> ItemSummary {
        let mut out = summary(i);
        if out.linked || !lookup.is_normal() {
            out.has_password = false;
            match self.select(p, i, lookup) {
                Ok(s) => {
                    out.source = Some(s.origin.source);
                    out.has_value = s.available();
                }
                Err(_) => {
                    out.source = Some(Source::Unavailable);
                    out.has_value = false;
                }
            }
        }
        out
    }
}

impl Store {
    pub fn environments(&self, project: &str) -> Result<&[Environment]> {
        let st = self.state()?;
        Ok(st.projects[st.project(project)?].environments())
    }

    pub fn environment(&self, project: &str, name: &str) -> Result<&Environment> {
        let st = self.state()?;
        st.projects[st.project(project)?].environment(name)
    }

    /// Create by name, or explicitly change an existing protection setting. Never
    /// create an environment as a side effect of a misspelled import or lookup.
    pub fn configure_environment(
        &mut self,
        project: &str,
        name: &str,
        protected: Option<bool>,
        actor: &str,
    ) -> Result<Environment> {
        forbidden_unless_human(actor, "Managing environments")?;
        check_name(name)?;
        let mut environment = Environment {
            id: random_id(),
            name: name.to_owned(),
            protected: protected.unwrap_or(matches!(name, "prod" | "production")),
        };
        let st = self.state()?;
        let p = &st.projects[st.project(project)?];
        if let Some(existing) = p.environments().iter().find(|e| e.name == name) {
            if protected.is_none() {
                return Err(Error::Conflict("This environment already exists".into()));
            }
            environment.id.clone_from(&existing.id);
        } else if p.environments().len() >= MAX_ENVIRONMENTS {
            return Err(Error::invalid("Too many environments"));
        }
        if p.items.iter().any(|i| i.id == sync::CATALOG_ID) {
            return Err(Error::Conflict(
                "This project has a conflicting legacy item id".into(),
            ));
        }
        self.audit(
            "environment",
            &format!(
                "{}/{} (protected: {})",
                p.meta.name, name, environment.protected
            ),
            actor,
        )?;
        self.mutate(|_, st| {
            let pi = st.project(project)?;
            let p = &mut st.projects[pi];
            let now = now_iso();
            let cat = p.meta.environment_catalog.get_or_insert_with(|| Catalog {
                environments: Vec::new(),
                merged: Default::default(),
                retired: Default::default(),
                rev: 0,
                updated_at: String::new(),
            });
            if let Some(slot) = cat.environments.iter_mut().find(|e| e.name == name) {
                *slot = environment.clone();
            } else {
                cat.environments.push(environment.clone());
            }
            cat.updated_at.clone_from(&now);
            cat.rev = cat.rev.checked_add(1).ok_or(Error::Integrity)?;
            p.meta.updated_at = now;
            p.sealed_meta = None;
            Ok(environment)
        })
    }

    pub fn list_items_in(&self, project: &str, lookup: &Lookup) -> Result<Vec<ItemSummary>> {
        let st = self.state()?;
        let p = &st.projects[st.project(project)?];
        p.lookup(lookup)?;
        Ok(p.items
            .iter()
            .filter(|i| i.meta.trashed_at.is_empty())
            .map(|i| st.describe(p, i, lookup))
            .collect())
    }

    pub fn find_item_in(
        &self,
        project: &str,
        key: &str,
        lookup: &Lookup,
    ) -> Result<Option<ItemSummary>> {
        let st = self.state()?;
        let pi = st.project(project)?;
        let p = &st.projects[pi];
        p.lookup(lookup)?;
        Ok(st
            .item(pi, key)
            .ok()
            .map(|ii| st.describe(p, &p.items[ii], lookup)))
    }

    /// Compare the actual effective values in Rust. The page receives presence, provenance
    /// and equality only, never a value, hash, source id, or other source metadata.
    pub fn environment_diff(
        &mut self,
        project: &str,
        left: &Lookup,
        right: &Lookup,
        actor: &str,
    ) -> Result<Vec<Value>> {
        forbidden_unless_human(actor, "Comparing environments")?;
        let st = self.state()?;
        let keys = &self.open()?.keys;
        let p = &st.projects[st.project(project)?];
        p.lookup(left)?;
        p.lookup(right)?;
        let mut rows = Vec::new();
        for i in p.items.iter().filter(|i| i.meta.trashed_at.is_empty()) {
            let side = |lookup: &Lookup| -> Result<_> {
                match st.select(p, i, lookup) {
                    Ok(s) if s.available() => Ok((s.origin.source, Some(s.open(keys)?))),
                    Ok(_) => Ok((Source::Missing, None)),
                    Err(_) => Ok((Source::Unavailable, None)),
                }
            };
            let (a, av) = side(left)?;
            let (b, bv) = side(right)?;
            let differs = match (av, bv) {
                (Some(a), Some(b)) => Some(a.value != b.value),
                _ => None,
            };
            rows.push(json!({ "key": i.meta.key, "linked": i.meta.link.is_some(),
                "left": a, "right": b, "differs": differs }));
        }
        self.audit("compare-environments", &p.meta.name.clone(), actor)?;
        Ok(rows)
    }

    /// Remove a single override. Never delete the normal item or another environment.
    pub fn clear_override(
        &mut self,
        project: &str,
        key: &str,
        name: &str,
        actor: &str,
    ) -> Result<String> {
        self.mutate(|k, st| {
            let pi = st.project(project)?;
            let ii = st.item(pi, key)?;
            let p = &st.projects[pi];
            let i = &p.items[ii];
            let env = p.environment(name)?;
            if !i.meta.shown_to(actor) || !i.meta.override_ids.contains(&env.id) {
                return Err(Error::not_found("No override to remove"));
            }
            if actor != HUMAN && !i.meta.shares.is_empty() {
                return Err(Error::forbidden(
                    "Only the human can remove an override from a shared key",
                ));
            }
            can_delete(&i.meta, actor)?;
            let before = k.record(p, i)?;
            let mut after = before.clone();
            after.overrides.retain(|v| v.id != env.id);
            after.modified_by = actor.to_owned();
            after.updated_at = now_iso();
            after.secret_changed_at.clone_from(&after.updated_at);
            after.rev = after.rev.checked_add(1).ok_or(Error::Integrity)?;
            let next = k.item_from_record(p, &after)?;
            let p = &mut st.projects[pi];
            p.items[ii] = next;
            p.sealed_meta = None;
            p.meta.updated_at.clone_from(&after.updated_at);
            let pname = p.meta.name.clone();
            k.history_entry(
                st,
                actor,
                "update_secret",
                Some(&pname),
                Some(&after.key),
                Payload {
                    before: Some(to_value(&before)),
                    after: Some(to_value(&after)),
                },
                None,
            )?;
            Ok(after.key.clone())
        })
    }
}

pub(super) fn set_value(r: &mut Record, fields: &Fields, env: Option<&Environment>) -> Result<()> {
    if let Some(e) = env {
        let value = fields
            .value
            .as_ref()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Error::invalid("Provide a nonempty override or remove it explicitly"))?;
        if fields.password.is_some()
            || fields.fields.is_some()
            || fields.archived.is_some()
            || fields.favorite.is_some()
            || fields.username.is_some()
            || fields.email.is_some()
            || fields.url.is_some()
            || fields.permission.is_some()
            || fields.expires_at.is_some()
            || fields.tags.is_some()
            || fields.kind.is_some()
            || fields.note.is_some()
            || fields.provider.is_some()
        {
            return Err(Error::invalid(
                "Only the value can vary by environment. Edit metadata on the normal item.",
            ));
        }
        r.overrides.retain(|v| v.id != e.id);
        r.overrides.push(SecretValue {
            id: e.id.clone(),
            value: value.expose().to_owned(),
        });
        r.overrides.sort_by(|a, b| a.id.cmp(&b.id));
    } else if let Some(value) = &fields.value {
        r.value = value.expose().to_owned();
    }
    Ok(())
}
