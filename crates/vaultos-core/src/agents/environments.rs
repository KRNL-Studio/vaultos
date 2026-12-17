//! Local grants. An absent entry is always the pre-environments grant: normal only.
//! Even all-projects never grants a named environment. Dropping a project drops its
//! environment selection so that restoring access later starts with normal only.
use super::*;
use crate::environments::{Lookup, NORMAL};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvironmentGrant {
    pub normal: bool,
    /// An environment is authorized only while both its name and id still match.
    pub environments: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EnvironmentChange {
    pub project: String,
    pub names: Vec<String>,
}

impl Agent {
    pub fn allows_normal(&self, project_id: &str) -> bool {
        self.environment_grants
            .get(project_id)
            .is_none_or(|g| g.normal)
    }

    pub fn allows_lookup(&self, store: &Store, project_id: &str, lookup: &Lookup) -> bool {
        if !self.allowed_project(project_id) {
            return false;
        }
        let Some(name) = &lookup.environment else {
            return self.allows_normal(project_id);
        };
        let Some(grant) = self.environment_grants.get(project_id) else {
            return false;
        };
        grant.environments.get(name).is_some_and(|id| {
            store
                .environment(project_id, name)
                .is_ok_and(|e| e.id == *id)
        })
    }

    /// A grant to dev alone cannot expose normal by requesting a missing override.
    pub fn restrict_lookup(&self, project_id: &str, lookup: &Lookup) -> Lookup {
        let mut selected = lookup.clone();
        selected.strict |= selected.environment.is_some() && !self.allows_normal(project_id);
        selected
    }
}

impl Store {
    pub fn set_agent_environments(&mut self, id: &str, change: &EnvironmentChange) -> Result<()> {
        let agent = self
            .agent_records()?
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(not_found)?;
        let (pid, pname) = self
            .find_project(&change.project)?
            .ok_or_else(|| Error::not_found("Project not found"))?;
        if !agent.allowed_project(&pid) {
            return Err(Error::forbidden(
                "Grant this project before choosing its environments",
            ));
        }
        if change.names.is_empty() {
            return Err(Error::invalid(
                "Choose normal or one or more environments, or remove the project grant",
            ));
        }
        let mut grant = EnvironmentGrant::default();
        for name in &change.names {
            if name == NORMAL {
                grant.normal = true;
            } else {
                let e = self.environment(&pid, name)?;
                grant.environments.insert(e.name.clone(), e.id.clone());
            }
        }
        self.audit(
            "grant_environments",
            &format!("{} / {pname}: {}", agent.name, change.names.join(", ")),
            crate::model::HUMAN,
        )?;
        self.change_agent(id, |a| {
            if grant.environments.is_empty() && grant.normal {
                a.environment_grants.remove(&pid);
            } else {
                a.environment_grants.insert(pid, grant);
            }
        })
    }
}
