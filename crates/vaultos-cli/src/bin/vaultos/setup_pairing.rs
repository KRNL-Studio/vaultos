//! The server can only join. Re-read authenticated progress on every run,
//! including after the owner publishes its decision.
use super::{confirm, Fail, Result};
use crate::{pair, say, set_auto_sync, visible, Ctx, Store, HUMAN};
use serde_json::Value;
use vaultos_sync::Sync;

#[derive(Debug, clap::Args)]
pub(super) struct Pairing {
    /// Leave sync unchanged and skip pairing
    #[arg(long, conflicts_with_all = ["repo", "label", "owner_id", "code", "auto_sync"])]
    pub(super) no_sync: bool,
    /// Existing private Git repository. Never put credentials in the address
    #[arg(long)]
    repo: Option<String>,
    /// Public label for this server
    #[arg(long)]
    label: Option<String>,
    /// Device ID if the group has more than one possible sponsor
    #[arg(long)]
    owner_id: Option<String>,
    /// Pairing code shown on the existing owner, read over a trusted channel
    #[arg(long)]
    code: Option<String>,
    /// Enable automatic Git sync after verified agent-server admission
    #[arg(long)]
    auto_sync: bool,
}

impl Pairing {
    pub(super) fn check(
        &self,
        new: bool,
        interactive: bool,
        dry_run: bool,
        git: bool,
    ) -> Result<()> {
        if self.no_sync {
            return Ok(());
        }
        if let Some(url) = &self.repo {
            vaultos_sync::validate_url(url).map_err(Fail::usage)?;
        }
        if !git {
            return Err(Fail::new(
                "Git is required for pairing. Install Git or pass --no-sync.",
            ));
        }
        if new
            && !interactive
            && !dry_run
            && (self.repo.is_none() || self.label.is_none() || self.code.is_none())
        {
            return Err(Fail::usage(
                "Supply --repo, --label and the owner's --code to pair, or use --no-sync",
            ));
        }
        Ok(())
    }

    pub(super) fn engine(&self, ctx: &Ctx) -> Result<Sync> {
        let repo = vaultos_sync::default_repo(&ctx.data_dir)?;
        let sync = Sync::new(&ctx.data_dir, &repo);
        if !self.no_sync
            && sync.git.is_repo()
            && self
                .repo
                .as_ref()
                .is_some_and(|url| !sync.git.matches_origin(url))
        {
            return Err(Fail::new(
                "The existing Git remote differs from --repo. Setup will not change it.",
            ));
        }
        Ok(sync)
    }

    /// Returns true only if work remains that needs the exclusive owner lock.
    pub(super) fn needed(&mut self, sync: &Sync, info: &Value, interactive: bool) -> Result<bool> {
        if self.no_sync {
            return Ok(false);
        }
        if info["repo"].as_str().map(std::path::Path::new) != Some(sync.repo()) {
            return Err(Fail::new("The service and this command use different sync checkouts. Check VAULTOS_SYNC_REPO."));
        }
        let id = &info["identity"];
        if id.is_null() {
            if interactive
                && self.repo.is_none()
                && !confirm("Pair this server with an existing owner now?", true)?
            {
                self.no_sync = true;
                return Ok(false);
            }
            let repo = pair::required(
                self.repo.take(),
                interactive,
                "Existing private Git repository address",
                "--repo",
            )?;
            vaultos_sync::validate_url(&repo).map_err(Fail::usage)?;
            self.repo = Some(repo);
            self.label = Some(pair::required(
                self.label.take(),
                interactive,
                "Public name of this server",
                "--label",
            )?);
        } else {
            if !sync.git.is_repo() {
                return Err(Fail::new("This vault has a sync identity but its Git checkout is missing. Restore it before pairing."));
            }
            if self
                .label
                .as_ref()
                .is_some_and(|label| id["label"] != *label)
            {
                return Err(Fail::new(
                    "This vault already has a different device label. Omit --label to keep it.",
                ));
            }
            if id["role"] == "owner" {
                return Err(Fail::new("This vault is already a sync owner. Setup will not change its role. Use --no-sync to leave it alone."));
            }
        }
        if id.is_null() || info["needsSponsor"] == true {
            let code = pair::required(
                self.code.take(),
                interactive,
                "Enter the pairing code displayed on that device (the existing owner)",
                "--code",
            )?;
            if code.trim().is_empty() {
                return Err(Fail::usage(
                    "Enter the code from vaultos sync identity on the owner",
                ));
            }
            self.code = Some(code);
        }
        if info["autoSync"] == true {
            self.auto_sync = false;
        } else if interactive && !self.auto_sync {
            self.auto_sync = confirm(
                "Enable automatic Git sync while unlocked, after the owner approves this server?",
                false,
            )?;
        }
        let complete = id["role"] == "agent-server" && info["synced"] == true;
        if complete {
            say("Verified the existing agent-server pairing.")?;
        }
        Ok(!complete || self.auto_sync)
    }

    /// Resolve all human input in needed(). Neither this function nor
    /// pair::server may ask questions while the service is stopped.
    pub(super) fn finish(
        &self,
        sync: &Sync,
        store: &mut Store,
        guided: bool,
    ) -> Result<Option<String>> {
        let info = sync.server_info(store)?;
        if info["identity"].is_null() {
            let url = self
                .repo
                .as_deref()
                .ok_or_else(|| Fail::usage("Supply --repo"))?;
            let label = self
                .label
                .as_deref()
                .ok_or_else(|| Fail::usage("Supply --label"))?;
            sync.join_server(store, url, label)?;
            store.audit("sync_init", label, HUMAN)?;
        }
        if info["identity"]["role"] != "agent-server" || info["synced"] != true {
            let joined = pair::server(
                sync,
                store,
                self.owner_id.clone(),
                self.code.clone(),
                guided,
            )?;
            if joined["pending"] == true {
                if joined["delivered"] != true {
                    return Err(Fail::new(
                        "The pairing request has not reached the owner. Check Git and retry setup.",
                    ));
                }
                return Ok(Some(format!(
                    "Server pairing code {} (device {}).\nOn the owner, run vaultos sync pair. Compare the code, choose agent-server and restrict any private projects before approving.",
                    visible::text(joined["identity"]["code"].as_str().unwrap_or_default()),
                    visible::text(joined["identity"]["id"].as_str().unwrap_or_default()),
                )));
            }
            match sync.identity(store)?["role"].as_str() {
                Some("agent-server") => {}
                Some(_) => return Err(Fail::new("The owner granted a different role. Setup stopped before pulling. Review the device list on the owner.")),
                None => return Err(Fail::new("Cannot verify the server role. Review the device list on the owner.")),
            }
            sync.reload_and_pull(store, false)?;
            say("Verified the agent-server role and pulled the permitted projects.")?;
        }
        if self.auto_sync && info["autoSync"] != true {
            set_auto_sync(store, true, None)?;
            say("Automatic sync enabled.")?;
        }
        Ok(None)
    }

    pub(super) fn review(&self, info: &Value) -> Option<Value> {
        if self.no_sync || info["identity"]["role"] == "agent-server" {
            return None;
        }
        Some(serde_json::json!({
            "joinAs": "agent-server",
            "repository": self.repo,
            "label": self.label.as_deref().or_else(|| info["identity"]["label"].as_str()),
            "sponsor": self.owner_id,
            "autoSyncAfterApproval": self.auto_sync,
        }))
    }
}
