//! These operations have no agent route. The caller has passed the owner's password
//! checks, or holds the owner lock and has unlocked the vault directly.
use super::*;
use crate::environments::{Lookup, NORMAL};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ProjectValues {
    List {
        project: String,
    },
    Configure {
        project: String,
        name: String,
        protected: Option<bool>,
        create: bool,
    },
    RemoveEnvironment {
        project: String,
        name: String,
        expect: Option<String>,
    },
    RestoreEnvironment {
        history_id: String,
    },
    Diff {
        project: String,
        left: String,
        right: String,
    },
    Link {
        project: String,
        key: String,
        source: String,
        source_key: String,
        replace: bool,
    },
    Rename {
        project: String,
        key: String,
        name: String,
    },
}

impl ProjectValues {
    pub(super) fn execute(self, store: &mut Store) -> Result<Value> {
        Ok(match self {
            Self::List { project } => json!(store.environments(&project)?),
            Self::Configure {
                project,
                name,
                protected,
                create,
            } => {
                if create {
                    if store.environments(&project)?.iter().any(|e| e.name == name) {
                        return Err(Error::Conflict("This environment already exists".into()));
                    }
                } else {
                    store.environment(&project, &name)?;
                }
                json!(store.configure_environment(&project, &name, protected, HUMAN)?)
            }
            Self::RemoveEnvironment {
                project,
                name,
                expect,
            } => store.remove_environment(&project, &name, expect.as_deref(), HUMAN)?,
            Self::RestoreEnvironment { history_id } => {
                store.restore_environment(&history_id, HUMAN)?
            }
            Self::Diff {
                project,
                left,
                right,
            } => {
                let choice = |name: &str| {
                    if name == NORMAL {
                        Lookup::default()
                    } else {
                        Lookup::named(name)
                    }
                };
                let rows =
                    store.environment_diff(&project, &choice(&left), &choice(&right), HUMAN)?;
                json!({ "project": project, "left": left, "right": right, "keys": rows })
            }
            Self::Link {
                project,
                key,
                source,
                source_key,
                replace,
            } => {
                let saved =
                    store.link_item(&project, &key, &source, &source_key, replace, HUMAN)?;
                json!({ "project": project, "key": saved.key, "linked": true, "sourceProject": source, "sourceKey": source_key })
            }
            Self::Rename { project, key, name } => {
                store.rename_item(&project, &key, &name, HUMAN)?;
                json!({ "project": project, "key": name })
            }
        })
    }
}
