//! Key decisions and permanent access requests share a listing, never a blanket grant.
use super::{authorization::Authorized, json, Admin, Fail, Result, Value};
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

impl Selection {
    pub(super) fn validate(&self, noninteractive: bool) -> Result<()> {
        if self.all && noninteractive {
            return Err(Fail::usage(
                "Cannot use --all with --password-stdin or a batch. Pass explicit key IDs from vaultos pending.",
            ));
        }
        let mut wanted = HashSet::new();
        if self.ids.iter().any(|id| {
            id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit()) || !wanted.insert(id)
        }) {
            return Err(Fail::usage("Pass unique key IDs from vaultos pending. For agent access, use vaultos approve or vaultos deny."));
        }
        Ok(())
    }

    pub(super) fn describe(&self, approve: bool) -> Value {
        json!({"approveForInjection":approve, "ids":self.ids, "all":self.all, "project":self.project})
    }

    pub(super) fn remote(&self, wait: vaultos_cli::remote::Wait<'_>) -> Result<Option<Value>> {
        wait.approve_keys(&self.ids, self.all, self.project.as_deref())
    }

    pub(super) fn review(self, auth: &mut Authorized, approve: bool) -> Result<Review> {
        let mut rows: Vec<PendingReview> = serde_json::from_value(auth.preview(Admin::Pending)?)
            .map_err(|_| Fail::new("Cannot read key reviews. Update the running owner."))?;
        if let Some(name) = self.project {
            let p = auth.preview(Admin::Project { project: name })?;
            rows.retain(|r| p["id"] == r.project_id);
        }
        let mut wanted: HashSet<_> = self.ids.into_iter().collect();
        if !self.all {
            rows.retain(|r| wanted.remove(&r.id));
        }
        let mut stale: Vec<_> = wanted.into_iter().collect();
        stale.sort();
        Ok(Review {
            rows,
            approve,
            stale,
        })
    }
}

pub(super) struct Review {
    pub(super) rows: Vec<PendingReview>,
    pub(super) approve: bool,
    pub(super) stale: Vec<String>,
}

impl Review {
    pub(super) fn change(&self) -> Option<Value> {
        (self.approve && !self.rows.is_empty()).then(|| {
            json!({
                "action": format!("Approve these {} key(s) for injection", self.rows.len()),
                "keys": self.rows,
            })
        })
    }

    pub(super) fn run(self, auth: &mut Authorized) -> Result<Value> {
        let mut out = if self.rows.is_empty() {
            json!({"approved": self.approve, "decided": [], "restored": [], "stale": []})
        } else {
            auth.send(Admin::DecidePending {
                ids: self.rows.into_iter().map(|r| r.id).collect(),
                approve: self.approve,
            })?
        };
        out["stale"]
            .as_array_mut()
            .ok_or_else(|| Fail::new("Invalid decision result"))?
            .extend(self.stale.into_iter().map(Value::String));
        Ok(out)
    }
}

pub(super) fn check_result(result: &Value) -> Result<()> {
    if result["stale"]
        .as_array()
        .is_some_and(|ids| !ids.is_empty())
    {
        return Err(Fail::new("Some keys changed or are no longer waiting. Those IDs were skipped. Review vaultos pending again."));
    }
    Ok(())
}
