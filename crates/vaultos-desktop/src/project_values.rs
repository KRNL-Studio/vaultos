//! Main-window calls only. Pass selections explicitly so Quick Access and an
//! unrelated project never inherit a named environment from a previous screen.
use super::{store, App, Arc, Args, Error, Reply, Store, HUMAN};
use serde_json::json;
use vaultos_core::admin::{Admin, ProjectValues};
use vaultos_core::agents::EnvironmentChange;
use vaultos_core::environments::Lookup;

pub(super) fn lookup(a: &Args, i: usize) -> Result<Lookup, String> {
    if a.get(i).is_null() {
        return Ok(Lookup::default());
    }
    let selection: Lookup = serde_json::from_value(a.get(i).clone())
        .map_err(|_| "Invalid environment selection".to_owned())?;
    selection.validate().map_err(|e| e.to_string())?;
    Ok(selection)
}

pub(super) fn reviewed_links(
    store: &Store,
    project: &str,
    key: Option<&str>,
    reviewed: &[String],
) -> Result<(), Error> {
    super::items::check_link_review(&store.linked_from(project, key, HUMAN)?, reviewed)
}

pub(super) async fn call(app: &Arc<App>, channel: &str, a: &Args) -> Reply {
    let generation = app.generation();
    let me = app.clone();
    let check_window = move || {
        if me.human_unlocked() && me.generation() == generation {
            Ok(())
        } else {
            Err(Error::Locked)
        }
    };
    let project = a.str(0, "project")?;
    let command = match channel {
        "environments" => ProjectValues::List { project },
        "configureEnvironment" => {
            let name = a.str(1, "environment")?;
            let protected = a.get(2).as_bool().ok_or("Choose the protection setting")?;
            let create = a
                .get(3)
                .as_bool()
                .ok_or("Choose whether to create this environment")?;
            app.gate("change a project's environments").await?;
            ProjectValues::Configure {
                project,
                name,
                protected: Some(protected),
                create,
            }
        }
        "previewEnvironmentRemoval" | "removeEnvironment" => {
            let name = a.str(1, "environment")?;
            let expect = if channel == "removeEnvironment" {
                app.gate("remove this environment and its overrides")
                    .await?;
                Some(a.str(2, "review digest")?)
            } else {
                None
            };
            ProjectValues::RemoveEnvironment {
                project,
                name,
                expect,
            }
        }
        "compareEnvironments" => {
            app.gate("compare two environments").await?;
            ProjectValues::Diff {
                project,
                left: a.str(1, "environment")?,
                right: a.str(2, "environment")?,
            }
        }
        "previewVersion" | "restoreVersion" => {
            let key = a.str(1, "key")?;
            let id = a.str(2, "history entry")?;
            let selection = lookup(a, 3)?;
            let review = if channel == "restoreVersion" {
                app.gate("restore this version").await?;
                Some(a.get(4).clone())
            } else {
                None
            };
            return store(app, move |s| {
                check_window()?;
                let current = s.preview_version(&id, &selection, HUMAN)?;
                if current["key"] != key
                    || (current["project"] != project && current["projectId"] != project)
                {
                    return Err(Error::Conflict(
                        "This key changed. Reopen its versions.".into(),
                    ));
                }
                if let Some(reviewed) = review {
                    s.restore_version_reviewed(&id, &selection, &reviewed, HUMAN)?;
                    Ok(json!({"ok":true, "key":key}))
                } else {
                    Ok(current)
                }
            })
            .await;
        }
        "linkSource" => {
            let key = a.str(1, "key")?;
            return store(app, move |s| {
                Ok(json!(s.link_source(&project, &key, HUMAN)?))
            })
            .await;
        }
        "linkedFrom" => {
            let key = a.opt_str(1);
            return store(app, move |s| {
                Ok(json!(s.linked_from(&project, key.as_deref(), HUMAN)?))
            })
            .await;
        }
        "linkSecret" => {
            let key = a.str(1, "key")?;
            let source = a.str(2, "source project")?;
            let source_key = a.str(3, "source key")?;
            let replace = a
                .get(4)
                .as_bool()
                .ok_or("Choose whether to replace the existing link")?;
            let reviewed = a.get(5).clone();
            app.gate("share a linked value between projects").await?;
            return store(app, move |s| {
                check_window()?;
                let destination = s
                    .find_project(&project)?
                    .ok_or_else(|| Error::NotFound("Project no longer exists".into()))?;
                let provider = s
                    .find_project(&source)?
                    .ok_or_else(|| Error::NotFound("Source project no longer exists".into()))?;
                let item = s
                    .find_item(&source, &source_key)?
                    .ok_or_else(|| Error::NotFound("Source key no longer exists".into()))?;
                // A change while the confirmation was open must never silently add a
                // mapping, or point to a replacement key of the same name.
                let alias = s.find_item(&project, &key)?.map(|item| {
                    json!({
                        "id": item.id, "rev": item.rev
                    })
                });
                let current = json!({
                    "alias": alias,
                    "project": destination.0, "name": destination.1,
                    "source": provider.0, "sourceName": provider.1,
                    "key": item.id, "keyName": item.key,
                    "from":s.environments(&source)?, "to":s.environments(&project)?,
                });
                if current != reviewed {
                    return Err(Error::Conflict(
                        "The source or environment list changed. Review the link again.".into(),
                    ));
                }
                s.link_item(&project, &key, &source, &source_key, replace, HUMAN)?;
                Ok(json!({"linked":true}))
            })
            .await;
        }
        "setAgentEnvironments" => {
            let id = a.str(1, "agent")?;
            let names = a.strings(2, "environments")?;
            let reviewed = a.get(3).clone();
            app.gate("change an agent's environment access").await?;
            return store(app, move |s| {
                check_window()?;
                if json!(s.environments(&project)?) != reviewed {
                    return Err(Error::Conflict(
                        "The environments changed. Review access again.".into(),
                    ));
                }
                s.set_agent_environments(&id, &EnvironmentChange { project, names })?;
                Ok(json!({"ok":true}))
            })
            .await;
        }
        "renameSecret" => {
            app.gate("rename a key").await?;
            ProjectValues::Rename {
                project,
                key: a.str(1, "key")?,
                name: a.str(2, "new key name")?,
            }
        }
        _ => return Err("Unknown project action".into()),
    };
    store(app, move |s| {
        check_window()?;
        Admin::ProjectValues(command).execute_for_owner(s, true)
    })
    .await
}
