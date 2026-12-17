//! `vaultos connect` configures one user-scoped MCP server and the same identity
//! for the tool's shell. Config parsing and validation precede any vault changes.
#[path = "connection_config.rs"]
mod config;

use super::{Admin, Ctx};
use clap::{Args, ValueEnum};
use serde_json::json;
use std::io;
use std::path::{Path, PathBuf};
use vaultos_cli::{emit, Fail, Result};
use vaultos_client::{agent_token_path, read_token_file, Client};
use vaultos_core::agents::AccessReview;
use vaultos_core::{fs_safe, SecretString};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Tool {
    Claude,
    Codex,
}

impl Tool {
    fn name(self) -> &'static str {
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

pub(super) fn run(ctx: &Ctx, connect: Connect) -> Result<()> {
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
    let vault = ctx.data_dir.join(super::VAULT_FILE);
    if !vault.is_file() {
        return Err(Fail::new(format!(
            "No vault exists at {vault:?}. Create it with vaultos init before connecting."
        )));
    }
    let owner = ctx.admin_owner()?;
    let live = matches!(&owner, super::AdminOwner::Running { .. });
    let command = Admin::Connect {
        name,
        projects,
        token,
        dry_run,
    };
    let reply = if dry_run {
        ctx.with_admin(owner, None, |send| send(command))?
    } else {
        ctx.execute(owner, None, || Ok(command))?
    };
    let mut summary = if reply.get("token").is_some() {
        let (token, out) = Client::take_enrollment(reply)?;
        if dry_run {
            return Err(Fail::new("Unexpected credential in a connection preview"));
        }
        // Like enrollment, save only after the owner's commit. Never overwrite
        // a credential that appeared between preflight and installation.
        let mut bytes = Zeroizing::new(token.expose().as_bytes().to_vec());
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
    emit(&summary)
}

pub(super) fn decide(ctx: &Ctx, ids: Vec<String>, all: bool, approve: bool) -> Result<()> {
    if all && ctx.password_stdin {
        return Err(Fail::usage(
            "Cannot use --all with --password-stdin. Pass explicit request IDs from vaultos requests.",
        ));
    }
    let owner = ctx.admin_owner()?;
    if approve {
        if let Some(wait) = ctx.remote(&owner)? {
            if let Some(reply) = wait.approve(&ids, all)? {
                return emit(&reply);
            }
        }
    }
    let result = ctx.with_admin(owner, None, |send| {
        let mut reviews: Vec<AccessReview> =
            serde_json::from_value(send(Admin::AccessRequests)?)
                .map_err(|_| Fail::new("Invalid access request list from the owner"))?;
        if !all {
            reviews.retain(|review| ids.contains(&review.id));
            if reviews.len() != ids.len() || ids.is_empty() {
                return Err(Fail::usage(
                    "Specify unique pending IDs from vaultos requests",
                ));
            }
        }
        if reviews.is_empty() {
            return Ok(json!({"requests": [], "message": "No pending access requests."}));
        }
        let action = if approve { "Approve" } else { "Deny" };
        ctx.confirm_review(
            &reviews,
            &format!("{action} these {} access request(s)?", reviews.len()),
        )?;
        send(Admin::DecideAccess { reviews, approve })
    })?;
    emit(&result)
}
