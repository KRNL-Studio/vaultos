//! `vaultos connect` configures one user-scoped MCP server and the same identity
//! for the tool's shell. Config parsing and validation precede any vault changes.
#[path = "connection_config.rs"]
mod config;

use super::{authorization::Authorized, Admin, Ctx};
use clap::{Args, ValueEnum};
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use vaultos_cli::{Fail, Result};
use vaultos_client::{agent_token_path, read_token_file, Client};
use vaultos_core::{fs_safe, SecretString};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum Tool {
    Claude,
    Codex,
}

impl Tool {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }
}

#[derive(Debug, Args)]
pub(super) struct Connect {
    tool: Tool,
    /// Existing project name or ID to request (repeat for more projects)
    #[arg(long = "project", value_name = "P")]
    projects: Vec<String>,
    /// Plain agent name (defaults to claude or codex)
    #[arg(long)]
    name: Option<String>,
    /// Show the exact config edits and pending grants without changing them
    #[arg(long, conflicts_with = "stop_backend")]
    pub(super) dry_run: bool,
}

fn check_directory(dir: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(Fail::new(format!("Expected a real directory at {dir:?}"))),
    }
}

fn helper(name: &str) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::current_exe()
        .map_err(|_| Fail::new("Cannot locate the VaultOS tools"))?
        .with_file_name(name);
    if !path
        .metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    {
        return Err(Fail::new(format!(
            "Install {name} next to vaultos at {path:?} before connecting"
        )));
    }
    Ok(path)
}

fn load_token(file: &Path) -> Result<SecretString> {
    check_directory(
        file.parent()
            .ok_or_else(|| Fail::new("Invalid agent path"))?,
    )?;
    if fs_safe::regular_file(file, true, 4096)?.is_some() {
        Ok(read_token_file(file)?)
    } else {
        Ok(SecretString::default())
    }
}

/// A snapshot of the token and exact edits, kept through review. Applying
/// the edits rechecks paths and original bytes before replacing anything.
pub(super) struct Plan {
    tool: Tool,
    file: PathBuf,
    mcp: PathBuf,
    cli: PathBuf,
    edits: Vec<config::Edit>,
    request: Admin,
    dry_run: bool,
}

pub(super) fn prepare(ctx: &Ctx, connect: Connect) -> Result<Plan> {
    let vault = ctx.data_dir.join(super::VAULT_FILE);
    if !vault.is_file() {
        return Err(Fail::new(format!(
            "No vault exists at {vault:?}. Create it with vaultos init before connecting."
        )));
    }
    plan(ctx, connect)
}

fn plan(ctx: &Ctx, connect: Connect) -> Result<Plan> {
    let Connect {
        tool,
        projects,
        name,
        dry_run,
    } = connect;
    let name = name.unwrap_or_else(|| tool.name().to_owned());
    let file = agent_token_path(&ctx.data_dir, &name).map_err(|e| Fail::usage(e.message))?;
    check_directory(&ctx.data_dir)?;
    let token = load_token(&file)
        .map_err(|e| Fail::new(format!("Agent token file {file:?} ({})", e.message)))?;
    let mcp = helper("vaultos-mcp")?;
    let cli = helper("vaultos-agent")?;
    let edits = config::plan(tool, &mcp, &cli, &file, &ctx.data_dir)?;
    Ok(Plan {
        tool,
        file,
        mcp,
        cli,
        edits,
        dry_run,
        request: Admin::Connect {
            name,
            projects,
            token,
            dry_run,
        },
    })
}

impl Plan {
    pub(super) fn request(&self) -> &Admin {
        &self.request
    }

    #[cfg(target_os = "linux")]
    pub(super) fn for_server(ctx: &Ctx, tool: Tool) -> Result<Self> {
        plan(
            ctx,
            Connect {
                tool,
                projects: Vec::new(),
                name: None,
                dry_run: false,
            },
        )
    }

    #[cfg(target_os = "linux")]
    pub(super) fn edits(&self) -> Value {
        json!(self.edits)
    }

    /// Never serialize the request itself. It may carry an existing token.
    pub(super) fn access_change(&self) -> Option<Value> {
        match &self.request {
            Admin::Connect {
                name,
                projects,
                dry_run: false,
                ..
            } => Some(json!({
                "connect": self.tool.name(), "agent": name, "requestProjects": projects,
                "tokenFile": self.file, "config": self.edits
            })),
            _ => None,
        }
    }

    pub(super) fn run(mut self, ctx: &Ctx, auth: &mut Authorized) -> Result<Value> {
        let live = auth.running();
        let reply = auth.send(self.take_request())?;
        self.finish(ctx, live, reply)
    }

    fn take_request(&mut self) -> Admin {
        std::mem::replace(&mut self.request, Admin::Projects)
    }

    pub(super) fn finish(self, ctx: &Ctx, live: bool, reply: Value) -> Result<Value> {
        let Self {
            tool,
            file,
            mcp,
            cli,
            edits,
            dry_run,
            ..
        } = self;
        let mut summary = if reply.get("token").is_some() {
            let (token, out) = Client::take_enrollment(reply)?;
            if dry_run {
                return Err(Fail::new("Unexpected credential in a connection preview"));
            }
            // Like enrollment, save only after the owner's commit. Never overwrite
            // a credential that appeared between preflight and installation.
            let mut bytes = Zeroizing::new(Vec::with_capacity(token.len() + 1));
            bytes.extend_from_slice(token.expose().as_bytes());
            bytes.push(b'\n');
            fs_safe::private_dir(&ctx.data_dir.join("agents")).map_err(Fail::from)
            .and_then(|()| super::write_new_private(&file, "token path", "agent token file", &bytes))
            .map_err(|e| Fail::new(format!("The identity was saved but its token file {file:?} could not be written ({}). Reissue the token explicitly before connecting again.", e.message)))?;
            out
        } else {
            reply
        };
        if !dry_run {
            config::apply(&edits).map_err(|e| Fail::new(format!(
            "VaultOS saved the identity and any access request, but tool configuration is incomplete ({}). Correct the problem and run connect again.", e.message
        )))?;
        }
        summary["tool"] = json!(tool.name());
        summary["dryRun"] = json!(dry_run);
        summary["tokenFile"] = json!(file);
        summary["tokenAction"] = json!(if summary["reused"] == true {
            "reuse"
        } else {
            "create"
        });
        summary["config"] = json!(edits);
        summary["mcp"] = json!(mcp);
        summary["cli"] = json!(cli);
        let approval = if summary.get("deletedProjectIds").is_some() {
            "A requested project was deleted. Review vaultos requests and dismiss that request with vaultos deny before requesting access again."
        } else if summary["awaitingEnrollment"] == true {
            "Review enrollment and any requested projects together in VaultOS → Projects → Needs your review."
        } else if summary["pending"].as_array().is_some_and(|a| !a.is_empty()) {
            "Project access requires approval. Review with vaultos requests and use vaultos approve ID, or use VaultOS → Projects → Needs your review."
        } else {
            "No new project access is awaiting approval."
        };
        let status = if dry_run {
            "Preview only. Run again without --dry-run to connect."
        } else {
            "Connected MCP and the shell client. Restart the tool and verify with whoami."
        };
        let start = if live {
            ""
        } else {
            " Start and unlock the owner before using the connection."
        };
        summary["next"] = json!(format!("{status} {approval}{start}"));
        Ok(summary)
    }
}
