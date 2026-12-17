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
    /// Show differing and missing values by key, without values. Use normal for the base
    Diff {
        project: String,
        left: String,
        right: String,
    },
}

impl EnvironmentCommand {
    pub(super) fn admin(self) -> Admin {
        Admin::ProjectValues(match self {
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
        })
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
