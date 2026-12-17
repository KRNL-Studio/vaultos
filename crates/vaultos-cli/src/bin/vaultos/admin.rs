//! One parser, review and execution path for ordinary commands, the prompt
//! and batches. Planning never writes. Reviews are bound to the exact input
//! and owner state so a later operation cannot silently change their meaning.
use super::*;
use authorization::{Authorized, Owner};
use vaultos_core::agents::{validate_grant_options, AccessReview, Enrollment};
use vaultos_core::validate;

/// An omitted dimension keeps the current grant. Resolve it only under the store lock.
fn selection(values: &[String], all: bool, none: bool, usage: &str) -> Result<Option<Selection>> {
    match (all, !values.is_empty() || none) {
        (true, true) => Err(Fail::usage(usage)),
        (true, false) => Ok(Some(Selection::All)),
        (false, true) => Ok(Some(Selection::Only(list(values)))),
        (false, false) => Ok(None),
    }
}

fn agents(cmd: AgentsCommand) -> Result<Admin> {
    match cmd {
        AgentsCommand::List => Ok(Admin::Agents),
        AgentsCommand::Enroll(_) => Err(Fail::usage("Enrollment needs a private token file")),
        AgentsCommand::Grant {
            name,
            scopes,
            access,
            add_projects,
            remove_projects,
            environments,
            no_projects,
            no_roots,
            run_commands,
            no_run_commands,
        } => {
            let scopes = scopes.map(|s| list(&[s]));
            let projects = if add_projects.is_empty() && remove_projects.is_empty() {
                selection(
                    &access.projects,
                    access.all_projects,
                    no_projects,
                    "Use either --all-projects or --projects/--no-projects",
                )?
                .map(ProjectChange::Replace)
            } else {
                Some(ProjectChange::Edit {
                    add: add_projects,
                    remove: remove_projects,
                })
            };
            let roots = selection(
                &access.roots,
                access.any_root,
                no_roots,
                "Use either --any-root or --roots/--no-roots",
            )?;
            let commands = (no_run_commands || !run_commands.is_empty()).then_some(run_commands);
            let environments = environments::grants(&environments)?;
            if projects.is_none()
                && roots.is_none()
                && scopes.is_none()
                && commands.is_none()
                && environments.is_empty()
            {
                return Err(Fail::usage(
                    "Specify --scopes, --environments, --add-project/--remove-project, --projects/--all-projects/--no-projects, --roots/--any-root/--no-roots or --run-command/--no-run-commands",
                ));
            }
            Ok(Admin::Grant {
                name,
                environments,
                scopes,
                projects,
                roots,
                commands,
            })
        }
        AgentsCommand::Revoke { name } => Ok(Admin::Revoke { name }),
    }
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Once,
    Prompt(Duration),
    Batch,
}

impl Mode {
    fn confirm(
        self,
        ctx: &Ctx,
        auth: &Authorized,
        details: &impl serde::Serialize,
        question: &str,
    ) -> Result<()> {
        if let Self::Prompt(timeout) = self {
            let text = serde_json::to_string_pretty(details)
                .map_err(|_| Fail::new("Cannot encode the review"))?;
            let text = visible::json(&text);
            let answer =
                session::input(auth, timeout, &format!("{text}\n{question} [y/N] "), false)?;
            if !matches!(
                answer.expose().trim().to_ascii_lowercase().as_str(),
                "y" | "yes"
            ) {
                return Err(Fail::new("Canceled. Nothing changed."));
            }
            Ok(())
        } else {
            ctx.confirm_review(details, question)
        }
    }
}

pub(super) enum Plan {
    Ready(Task),
    Set(SetItem, bool, Option<String>),
    Keys(pending::Selection, bool),
    Import {
        environment: Option<String>,
        project: String,
        contents: SecretString,
        keys: std::collections::BTreeSet<String>,
        dry_run: bool,
        overwrite: Vec<String>,
        expect: Option<String>,
    },
    Decide {
        ids: Vec<String>,
        all: bool,
        approve: bool,
    },
}

pub(super) enum Task {
    Send(Admin),
    Keys(pending::Review),
    Enroll(Enrollment, PathBuf),
    Connect(Box<connect::Plan>),
    Report(Value),
}

const IMPORT_REVIEW: &str = "Nothing imported. With --password-stdin, use --expect DIGEST from a dry run or --overwrite KEY,... for the exact replacements.";

impl Plan {
    /// A preflight summary contains only public fields. It is also included
    /// in the batch digest so a changed enrollment or config target is visible.
    pub(super) fn access_change(&self) -> Option<Value> {
        match self {
            Self::Ready(task) => task.access_change(),
            Self::Keys(selection, approve) => Some(selection.describe(*approve)),
            Self::Decide {
                ids, approve: true, ..
            } => Some(json!({"approve": ids})),
            _ => None,
        }
    }

    pub(super) fn prepare(
        ctx: &Ctx,
        command: Command,
        mode: Mode,
        lookup: &Lookup,
    ) -> Result<Self> {
        let batch = matches!(mode, Mode::Batch);
        let command = match command {
            Command::Projects => Admin::Projects,
            Command::Project(command) => match command {
                ProjectCommand::Show { project } => Admin::Project { project },
                ProjectCommand::Create { name } => {
                    validate::text(&name, "project name", 256, false)?;
                    Admin::CreateProject { name }
                }
                ProjectCommand::Rename { project, name } => {
                    validate::text(&name, "project name", 256, false)?;
                    Admin::RenameProject { project, name }
                }
                ProjectCommand::Delete { project, yes } => Admin::DeleteProject {
                    project,
                    confirmed: yes,
                },
            },
            Command::Keys { project } => Admin::Keys {
                project,
                lookup: lookup.clone(),
            },
            Command::Show { project, key } => Admin::Show {
                project,
                key,
                lookup: lookup.clone(),
            },
            Command::Remove { project, key, yes } => Admin::Remove {
                project,
                key,
                environment: lookup.environment.clone(),
                confirmed: yes,
            },
            Command::Add(item) => return Self::set(item, false, mode, lookup),
            Command::Edit(item) => return Self::set(item, true, mode, lookup),
            Command::Import {
                project,
                file,
                dry_run,
                overwrite,
                expect,
            } => {
                if batch && !dry_run && overwrite.is_empty() && expect.is_none() {
                    return Err(Fail::usage(IMPORT_REVIEW));
                }
                if !file.is_absolute() {
                    return Err(Fail::usage("Specify an absolute file path"));
                }
                let contents = vaultos_core::env::read_import(&file)?;
                let keys = if batch {
                    validate::text(&project, "project name", 256, false)?;
                    vaultos_core::env::EnvImport::parse(&contents)?
                        .keys()
                        .map(str::to_owned)
                        .collect()
                } else {
                    Default::default()
                };
                return Ok(Self::Import {
                    environment: lookup.environment.clone(),
                    project,
                    contents,
                    keys,
                    dry_run,
                    overwrite,
                    expect,
                });
            }
            Command::Agents(AgentsCommand::Enroll(enroll)) => {
                let (request, file) = enroll.plan(&ctx.data_dir)?;
                if batch {
                    validate::text(&request.name, "agent name", 100, false)?;
                    validate_grant_options(
                        &ctx.data_dir,
                        request.scopes.as_deref(),
                        request.roots.as_ref(),
                        None,
                    )?;
                }
                return Ok(Self::Ready(Task::Enroll(request, file)));
            }
            Command::Agents(cmd) => agents(cmd)?,
            Command::Connect(c) => {
                return Ok(Self::Ready(Task::Connect(Box::new(connect::prepare(
                    ctx, c,
                )?))))
            }
            Command::Requests => Admin::AccessRequests,
            Command::Approve { all: true, .. } if ctx.password_stdin || batch => {
                return Err(Fail::usage("Cannot use --all with --password-stdin. Pass explicit request IDs from vaultos requests."));
            }
            Command::Approve { ids, all } => {
                return Ok(Self::Decide {
                    ids,
                    all,
                    approve: true,
                })
            }
            Command::Deny { ids } => {
                return Ok(Self::Decide {
                    ids,
                    all: false,
                    approve: false,
                })
            }
            Command::Pending { command: None } => Admin::Reviews,
            Command::Pending {
                command: Some(pending::Command::List),
            } => Admin::Pending,
            Command::Pending {
                command: Some(command),
            } => {
                let (selection, approve) = match command {
                    pending::Command::Approve(s) => (s, true),
                    pending::Command::Decline(s) => (s, false),
                    pending::Command::List => unreachable!(),
                };
                selection.validate(ctx.password_stdin || batch)?;
                return Ok(Self::Keys(selection, approve));
            }
            Command::Job(_) if ctx.stop_backend => {
                return Err(Fail::usage(
                    "Jobs require the running owner. Omit --stop-backend",
                ))
            }
            Command::Job(cmd) => Admin::Job(cmd.into()),
            _ => {
                return Err(Fail::usage(
                    "Not an admin command. Use help to list permitted commands.",
                ))
            }
        };
        if batch {
            match &command {
                Admin::Grant {
                    name,
                    scopes,
                    roots,
                    commands,
                    ..
                } => {
                    validate::text(name, "agent name", 100, false)?;
                    validate_grant_options(
                        &ctx.data_dir,
                        scopes.as_deref(),
                        roots.as_ref(),
                        commands.as_deref(),
                    )?;
                }
                Admin::Show { project, key, .. } | Admin::Remove { project, key, .. } => {
                    validate::text(project, "project name", 256, false)?;
                    validate::key_name(key)?;
                }
                _ => {}
            }
        }
        Ok(Self::Ready(Task::Send(command)))
    }

    fn set(item: SetItem, edit: bool, mode: Mode, lookup: &Lookup) -> Result<Self> {
        if !item.extra.is_empty() {
            return Err(Fail::usage(
                "The value is read from stdin or a hidden prompt; never pass it as an argument",
            ));
        }
        match mode {
            Mode::Batch if !item.value_stdin => {
                return Err(Fail::usage(
                    "Batch add and edit require --value-stdin. Supply one further line per value after the password.",
                ));
            }
            Mode::Prompt(_) if item.value_stdin => {
                return Err(Fail::usage("Enter values at the hidden prompt"));
            }
            Mode::Once if item.value_stdin && std::io::stdin().is_terminal() => {
                return Err(Fail::usage(
                    "Pipe the value to --value-stdin or use the hidden prompt",
                ));
            }
            _ => {}
        }
        validate::text(&item.project, "project name", 256, false)?;
        validate::key_name(&item.key)?;
        Ok(Self::Set(item, edit, lookup.environment.clone()))
    }

    /// Complete all read-only review work before the first batch mutation.
    /// Imports and access decisions carry the original owner-checked snapshot.
    pub(super) fn review(
        self,
        ctx: &Ctx,
        auth: &mut Authorized,
        mode: Mode,
        value: Option<SecretString>,
    ) -> Result<Task> {
        let command = match self {
            Self::Ready(Task::Send(Admin::Job(_))) if !auth.running() => {
                return Err(Fail::new("Jobs require a running VaultOS owner"));
            }
            Self::Ready(Task::Enroll(..))
                if auth.desktop().is_some() && matches!(mode, Mode::Batch) =>
            {
                return Err(Fail::usage(
                    "Desktop enrollment needs interactive approval. Run vaultos agents enroll separately."
                ));
            }
            Self::Ready(task) => return Ok(task),
            Self::Keys(selection, approve) => {
                let review = selection.review(auth, approve)?;
                if matches!(mode, Mode::Batch) && !review.stale.is_empty() {
                    return Err(Fail::new(
                        "Some keys changed. Review vaultos pending again.",
                    ));
                }
                if !review.rows.is_empty() && (!approve || ctx.password_stdin) {
                    let action = if approve { "Approve" } else { "Decline" };
                    let effect = if approve {
                        ""
                    } else {
                        " Restore approved versions where available, otherwise move to Trash."
                    };
                    mode.confirm(
                        ctx,
                        auth,
                        &review.rows,
                        &format!("{action} these {} key(s)?{effect}", review.rows.len()),
                    )?;
                }
                return Ok(Task::Keys(review));
            }
            Self::Set(item, edit, environment) => {
                let value = match (value, mode) {
                    (Some(v), _) => v,
                    (None, Mode::Prompt(timeout)) => session::value(Some((auth, timeout)))?,
                    (None, Mode::Once) => session::value(None)?,
                    (None, Mode::Batch) => return Err(Fail::usage("Missing --value-stdin line")),
                };
                set_command(item, edit, environment, value)?
            }
            Self::Decide { ids, all, approve } => {
                let mut reviews: Vec<AccessReview> =
                    serde_json::from_value(auth.preview(Admin::AccessRequests)?)
                        .map_err(|_| Fail::new("Invalid access request list from the owner"))?;
                if !all {
                    reviews.retain(|review| ids.contains(&review.id));
                    if reviews.len() != ids.len() || ids.is_empty() {
                        return Err(Fail::usage(
                            "Specify unique pending IDs from vaultos requests",
                        ));
                    }
                }
                if approve && auth.desktop().is_some() && reviews.iter().any(|r| r.enrollment) {
                    return Err(Fail::new(
                        "Review new enrollments in the VaultOS desktop Projects screen.",
                    ));
                }
                if reviews.is_empty() {
                    return Ok(Task::Report(
                        json!({"requests": [], "message": "No pending access requests."}),
                    ));
                }
                // Interactive approvals get a fresh challenge over this
                // exact snapshot in Task::confirm, instead of a yes/no.
                if !approve || ctx.password_stdin {
                    let action = if approve { "Approve" } else { "Deny" };
                    mode.confirm(
                        ctx,
                        auth,
                        &reviews,
                        &format!("{action} these {} access request(s)?", reviews.len()),
                    )?;
                }
                Admin::DecideAccess { reviews, approve }
            }
            Self::Import {
                environment,
                project,
                contents,
                dry_run,
                mut overwrite,
                expect,
                ..
            } => {
                #[derive(serde::Deserialize, serde::Serialize)]
                #[serde(rename_all = "camelCase")]
                struct Review {
                    project: String,
                    #[serde(default, skip_serializing_if = "Option::is_none")]
                    environment: Option<String>,
                    created_project: bool,
                    new_keys: Vec<String>,
                    overwritten_keys: Vec<String>,
                    #[serde(skip_serializing)]
                    digest: String,
                }
                let preview = auth.preview(Admin::ImportEnv {
                    environment: environment.clone(),
                    project: project.clone(),
                    contents: contents.clone(),
                    expect: None,
                })?;
                if dry_run {
                    return Ok(Task::Report(preview));
                }
                if ctx.password_stdin && overwrite.is_empty() && expect.is_none() {
                    emit(&preview)?;
                    return Err(Fail::usage(IMPORT_REVIEW));
                }
                let review: Review = serde_json::from_value(preview)
                    .map_err(|_| Fail::new("Invalid import review from the owner"))?;
                if expect.is_some_and(|digest| digest != review.digest) {
                    return Err(Fail::new(
                        "The file or target differs from --expect. Review the import again.",
                    ));
                }
                if !overwrite.is_empty() {
                    let mut actual = review.overwritten_keys.clone();
                    actual.sort_unstable();
                    overwrite.sort_unstable();
                    if overwrite != actual {
                        return Err(Fail::new(
                            "Nothing imported. --overwrite must match overwrittenKeys exactly. Check with --dry-run.",
                        ));
                    }
                }
                mode.confirm(ctx, auth, &review, "Import these keys?")?;
                Admin::ImportEnv {
                    environment,
                    project,
                    contents,
                    expect: Some(review.digest),
                }
            }
        };
        Ok(Task::Send(command))
    }
}

impl Task {
    fn access_change(&self) -> Option<Value> {
        match self {
            Self::Send(command @ Admin::Grant { .. }) => Some(json!(command)),
            Self::Keys(review) => review.change(),
            Self::Send(Admin::DecideAccess {
                reviews,
                approve: true,
            }) => Some(json!({
                "action": format!("Approve these {} access request(s)", reviews.len()),
                "requests": reviews,
            })),
            Self::Enroll(request, file) => Some(json!({
                "enrollOrReissue": request, "tokenFile": file,
                "defaults": "New agents default to read,inject and no projects or folders. Reissuing preserves omitted grants."
            })),
            Self::Connect(plan) => plan.access_change(),
            _ => None,
        }
    }

    pub(super) fn confirm(&self, auth: &Authorized, idle: Option<Duration>) -> Result<()> {
        if let Some(change) = self.access_change() {
            confirmation::Confirm::Admin(auth, idle).change(&change)?;
        }
        Ok(())
    }

    pub(super) fn run(self, ctx: &Ctx, auth: &mut Authorized) -> Result<Value> {
        match self {
            Self::Send(command) => auth.send(command),
            Self::Keys(review) => review.run(auth),
            Self::Report(value) => Ok(value),
            Self::Connect(plan) => plan.run(ctx, auth),
            Self::Enroll(request, file) => {
                prepare_private_file(&file, "--token-file")?;
                let (token, out) = if let Some(client) = auth.desktop() {
                    client.request_enrollment(&request)?
                } else {
                    Client::take_enrollment(auth.send(Admin::Enroll(request))?)?
                };
                save_enrollment(file, token, out)
            }
        }
    }
}

pub(super) fn supports_remote(command: &Command) -> bool {
    matches!(
        command,
        Command::Add(_)
            | Command::Edit(_)
            | Command::Remove { .. }
            | Command::Import { dry_run: false, .. }
            | Command::Project(
                ProjectCommand::Create { .. }
                    | ProjectCommand::Rename { .. }
                    | ProjectCommand::Delete { .. }
            )
            | Command::Agents(
                AgentsCommand::Grant { .. }
                    | AgentsCommand::Revoke { .. }
                    | AgentsCommand::Enroll(_)
            )
            | Command::Approve { .. }
            | Command::Pending {
                command: Some(pending::Command::Approve(_))
            }
            | Command::Connect(connect::Connect { dry_run: false, .. })
    )
}

fn set_command(
    item: SetItem,
    edit: bool,
    environment: Option<String>,
    value: SecretString,
) -> Result<Admin> {
    if value.is_empty() {
        return Err(Fail::usage("No value was received"));
    }
    let SetItem {
        project,
        key,
        note,
        provider,
        ..
    } = item;
    validate::fields(&vaultos_core::Fields {
        key: key.clone(),
        value: Some(value.clone()),
        note: note.clone(),
        provider: provider.clone(),
        ..Default::default()
    })?;
    Ok(Admin::Set {
        environment,
        project,
        key,
        value,
        note,
        provider,
        edit,
    })
}

fn save_enrollment(file: PathBuf, token: SecretString, mut out: Value) -> Result<Value> {
    write_token(&file, &token).map_err(unsaved_token)?;
    let reissued = out
        .as_object_mut()
        .and_then(|obj| obj.shift_remove("reissued"));
    out["tokenFile"] = json!(file);
    if let Some(reissued) = reissued {
        out["reissued"] = reissued;
    }
    Ok(out)
}

impl Plan {
    // A local fallback is safe only after a definite rejection or successful cancellation.
    // Retain the exact submitted value, so falling back never reads a second secret.
    fn offer_remote(
        mut self,
        ctx: &Ctx,
        wait: remote::Wait<'_>,
        value: &mut Option<SecretString>,
    ) -> Result<Option<Self>> {
        if let Self::Set(item, edit, env) = self {
            let value = match value.take() {
                Some(v) => v,
                None => session::value(None)?,
            };
            self = Self::Ready(Task::Send(set_command(item, edit, env, value)?));
        }
        let reply = match self {
            Self::Ready(Task::Enroll(request, file)) => {
                prepare_private_file(&file, "--token-file")?;
                let command = Admin::Enroll(request);
                if let Some(reply) = wait.command(&command, None)? {
                    let (token, result) = Client::take_enrollment(reply)?;
                    emit(&save_enrollment(file, token, result)?)?;
                    return Ok(None);
                }
                let Admin::Enroll(request) = command else {
                    unreachable!()
                };
                return Ok(Some(Self::Ready(Task::Enroll(request, file))));
            }
            Self::Ready(Task::Connect(plan)) => {
                if let Some(reply) = wait.command(plan.request(), None)? {
                    emit(&plan.finish(ctx, true, reply)?)?;
                    return Ok(None);
                }
                return Ok(Some(Self::Ready(Task::Connect(plan))));
            }
            Self::Ready(Task::Send(ref command)) => wait.command(command, None)?,
            Self::Keys(ref selection, true) => selection.remote(wait)?,
            Self::Decide {
                ref ids,
                all,
                approve: true,
            } => wait.approve(ids, all)?,
            Self::Import {
                ref project,
                ref environment,
                ref contents,
                ref expect,
                ref overwrite,
                dry_run: false,
                ..
            } => {
                let command = Admin::ImportEnv {
                    project: project.clone(),
                    environment: environment.clone(),
                    contents: contents.clone(),
                    expect: expect.clone(),
                };
                wait.command(
                    &command,
                    (!overwrite.is_empty()).then_some(overwrite.as_slice()),
                )?
            }
            _ => return Err(Fail::usage("This command cannot be approved remotely.")),
        };
        if let Some(result) = reply {
            emit(&result)?;
            return Ok(None);
        }
        Ok(Some(self))
    }
}

pub(super) fn once(ctx: &Ctx, command: Command) -> Result<()> {
    let can_remote = supports_remote(&command);
    let mut plan = Plan::prepare(ctx, command, Mode::Once, &ctx.lookup)?;
    let (password, mut value) = if matches!(plan, Plan::Set(..)) {
        ctx.add_input()?
    } else {
        (None, None)
    };
    let owner = ctx.admin_owner().map_err(|e| {
        if ctx.remote.remote {
            remote::unavailable(&e.message)
        } else {
            e
        }
    })?;
    if can_remote {
        if let Some(wait) = owner.remote(ctx)? {
            let Some(local) = plan.offer_remote(ctx, wait, &mut value)? else {
                return Ok(());
            };
            plan = local;
        }
    }
    if let Plan::Ready(Task::Enroll(request, file)) = &plan {
        prepare_private_file(file, "--token-file")?;
        if let Some(client) = owner.desktop() {
            return vaultos_cli::enroll_live(client, request, file);
        }
    }
    if matches!(plan, Plan::Ready(Task::Send(Admin::Job(_)))) && matches!(owner, Owner::Direct(_)) {
        return Err(Fail::new("Jobs require a running VaultOS owner"));
    }
    let mut auth = ctx.authorize(owner, password)?;
    let task = plan.review(ctx, &mut auth, Mode::Once, value)?;
    if !ctx.password_stdin {
        task.confirm(&auth, None)?;
    }
    let result = task.run(ctx, &mut auth)?;
    emit(&result)?;
    pending::check_result(&result)
}
