//! Owner commands for project environments and sharing.
use super::*;
use vaultos_core::admin::ProjectValues;
use vaultos_core::agents::EnvironmentChange;

#[derive(Debug, Subcommand)]
pub(super) enum EnvironmentCommand {
    /// Show the names and protection settings of this project's environments
    List { project: String },
    /// Add a named environment. prod and production are protected by default
    Create {
        project: String,
        name: String,
        #[arg(long, conflicts_with = "unprotected")]
        protected: bool,
        #[arg(long)]
        unprotected: bool,
    },
    /// Always require overrides, including for links
    Protect { project: String, name: String },
    /// Permit fallback unless the caller asks for --strict
    Unprotect { project: String, name: String },
    /// Review and remove this environment and just its overrides
    Remove {
        project: String,
        name: String,
        /// Print affected key names, grants and a digest without changing anything
        #[arg(long, conflicts_with = "expect")]
        dry_run: bool,
        /// Match the exact digest reviewed with --dry-run (required with --password-stdin)
        #[arg(long, value_name = "DIGEST")]
        expect: Option<String>,
    },
    /// Restore a removed environment from local history, without restoring its grants
    Restore { history_id: String },
    /// Show differing and missing values by key, without values. Use normal for the base
    Diff {
        project: String,
        left: String,
        right: String,
    },
}

impl EnvironmentCommand {
    pub(super) fn run(self, ctx: &Ctx) -> Result<()> {
        ctx.admin(Admin::ProjectValues(match self {
            Self::Remove {project, name, dry_run, expect} => {
                let command = |digest| Admin::ProjectValues(ProjectValues::RemoveEnvironment {
                    project: project.clone(), name: name.clone(), expect: digest,
                });
                let result = ctx.with_admin(ctx.admin_owner()?, None, |send| {
                    let preview = send(command(None))?;
                    if dry_run { return Ok(preview); }
                    if ctx.password_stdin && expect.is_none() {
                        emit(&preview)?;
                        return Err(Fail::usage("Nothing removed. Use --expect DIGEST from a reviewed --dry-run with --password-stdin."));
                    }
                    let digest = preview["digest"].as_str()
                        .ok_or_else(|| Fail::new("Invalid environment review from the owner"))?;
                    if expect.as_deref().is_some_and(|expected| expected != digest) {
                        return Err(Fail::new("The removal differs from --expect. Review it again."));
                    }
                    ctx.confirm_review(&preview, "Remove this environment and its overrides?")?;
                    send(command(Some(digest.to_owned())))
                })?;
                return emit(&result);
            }
            Self::Restore {history_id} => ProjectValues::RestoreEnvironment {history_id},
            Self::List { project } => ProjectValues::List { project },
            Self::Create {
                project,
                name,
                protected,
                unprotected,
            } => ProjectValues::Configure {
                project,
                name,
                protected: (protected || unprotected).then_some(protected),
                create: true,
            },
            Self::Protect { project, name } => ProjectValues::Configure {
                project,
                name,
                protected: Some(true),
                create: false,
            },
            Self::Unprotect { project, name } => ProjectValues::Configure {
                project,
                name,
                protected: Some(false),
                create: false,
            },
            Self::Diff {
                project,
                left,
                right,
            } => ProjectValues::Diff {
                project,
                left,
                right,
            },
        }))
    }
}

pub(super) fn grants(specs: &[String]) -> Result<Vec<EnvironmentChange>> {
    let mut out = Vec::new();
    for s in specs {
        let (project, names) = s
            .rsplit_once('=')
            .filter(|(p, _)| !p.trim().is_empty())
            .ok_or_else(|| Fail::usage("Use --environments PROJECT=normal,dev or PROJECT=prod"))?;
        out.push(EnvironmentChange {
            project: project.to_owned(),
            names: names.split(',').map(|n| n.trim().to_owned()).collect(),
        });
    }
    Ok(out)
}

pub(super) fn options(
    options: vaultos_cli::project_values::Options,
    command: &Command,
) -> Result<Lookup> {
    let reading = matches!(
        command,
        Command::Read { .. }
            | Command::Render { .. }
            | Command::Run { .. }
            | Command::Keys { .. }
            | Command::Show { .. }
            | Command::Inject { .. }
    );
    let supported = reading
        || matches!(
            command,
            Command::Add(_) | Command::Edit(_) | Command::Remove { .. } | Command::Import { .. }
        );
    options.checked(supported, reading)
}
