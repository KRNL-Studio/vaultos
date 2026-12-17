//! Key decisions and permanent access requests share a listing, never a blanket grant.
use super::{emit, json, Admin, Ctx, Fail, Result};
use std::collections::HashSet;
use vaultos_core::store::PendingReview;

#[derive(Debug, clap::Subcommand)]
pub(super) enum Command {
    /// List only the keys waiting for injection approval
    List,
    /// Allow injection of the selected versions
    Approve(Selection),
    /// Restore prior approved versions when available, otherwise move to Trash
    #[command(visible_alias = "deny")]
    Decline(Selection),
}

#[derive(Debug, clap::Args)]
pub(super) struct Selection {
    /// Key review IDs from vaultos pending
    #[arg(
        required_unless_present = "all",
        conflicts_with = "all",
        value_name = "ID"
    )]
    ids: Vec<String>,
    /// Review every pending key on the terminal. Never grants project access
    #[arg(long)]
    all: bool,
    /// With --all, only this project
    #[arg(long, requires = "all")]
    project: Option<String>,
}

pub(super) fn run(ctx: &Ctx, command: Option<Command>) -> Result<()> {
    let (approve, selection) = match command {
        None => return ctx.admin(Admin::Reviews),
        Some(Command::List) => return ctx.admin(Admin::Pending),
        Some(Command::Approve(s)) => (true, s),
        Some(Command::Decline(s)) => (false, s),
    };
    let Selection { ids, all, project } = selection;
    if all && ctx.password_stdin {
        return Err(Fail::usage(
            "Cannot use --all with --password-stdin. Pass explicit key IDs from vaultos pending.",
        ));
    }
    let mut wanted = HashSet::new();
    if ids.iter().any(|id| {
        id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) || !wanted.insert(id)
    }) {
        return Err(Fail::usage("Pass unique key IDs from vaultos pending. For agent access, use vaultos approve or vaultos deny."));
    }
    let result = ctx.with_admin(ctx.admin_owner()?, None, |send| {
        let mut rows: Vec<PendingReview> = serde_json::from_value(send(Admin::Pending)?)
            .map_err(|_| Fail::new("Cannot read key reviews. Update the running owner."))?;
        if let Some(name) = project {
            let p = send(Admin::Project { project: name })?;
            rows.retain(|r| p["id"] == r.project_id);
        }
        if !all {
            rows.retain(|r| wanted.remove(&r.id));
        }
        let stale = ids.iter().filter(|id| wanted.contains(id));
        let mut out = if rows.is_empty() {
            json!({"approved": approve, "decided": [], "restored": [], "stale": []})
        } else {
            let action = if approve { "Approve" } else { "Decline" };
            let consequence = if approve {
                "Allow injection of the selected versions."
            } else {
                "Restore previous approved versions where available. Other selected keys go to Trash."
            };
            ctx.confirm_review(&rows, &format!("{consequence}\n{action} these {} key(s)?", rows.len()))?;
            send(Admin::DecidePending { ids: rows.into_iter().map(|r| r.id).collect(), approve })?
        };
        out["stale"].as_array_mut().ok_or_else(|| Fail::new("Invalid decision result"))?
            .extend(stale.map(|id| json!(id)));
        Ok(out)
    })?;
    emit(&result)?;
    if result["stale"]
        .as_array()
        .is_some_and(|ids| !ids.is_empty())
    {
        return Err(Fail::new("Some keys changed or are no longer waiting. Those IDs were skipped. Review vaultos pending again."));
    }
    Ok(())
}
