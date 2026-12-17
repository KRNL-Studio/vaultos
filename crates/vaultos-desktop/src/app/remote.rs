//! The main window gets descriptions only after a human unlock. The tray
//! watcher sees opaque IDs, so arrivals never count as human activity.
use super::{blocking, lock, App, NEED_PASSWORD};
use serde_json::{json, Value};
use std::sync::Arc;
use vaultos_sync::approvals::Choice;

impl App {
    pub fn remote_ids(&self) -> Vec<String> {
        self.handle().map(|h| h.remote_ids()).unwrap_or_default()
    }

    pub async fn remote_approvals(self: &Arc<Self>) -> Result<Value, String> {
        if !self.human_unlocked() {
            return Err("Vault is locked".into());
        }
        if self.remote_ids().is_empty() {
            return Ok(json!([]));
        }
        let generation = self.generation();
        let server = self.handle().ok_or("Vault is locked")?;
        let value = blocking(move || server.remote_approvals()).await??;
        if self.locked_since(generation) || !self.human_unlocked() {
            return Err("Vault is locked".into());
        }
        Ok(value)
    }

    /// This gate deliberately requires a new proof for every decision,
    /// even immediately after unlock or if optional local gates are off.
    /// A password retry is part of the same call as the signed decision.
    pub async fn decide_remote(
        self: &Arc<Self>,
        id: String,
        choice: Choice,
        password: Option<String>,
    ) -> Result<Value, String> {
        let generation = self.generation();
        if !self.human_unlocked() || !self.remote_ids().contains(&id) {
            return Err("This request is no longer waiting".into());
        }
        let reason = match choice {
            Choice::Deny => "deny this remote request",
            Choice::Once => "approve this remote request once",
            Choice::Hour => "allow remote access for one hour",
            Choice::UntilRevoked => "allow remote access until revoked",
        };
        if let Some(pw) = password {
            let r = self.confirm_password(Some(pw)).await;
            if r["ok"] != true {
                // The prefix keeps the password prompt open for another try.
                let error = r["error"].as_str().unwrap_or("Wrong password");
                return Err(format!("{NEED_PASSWORD}: {error}"));
            }
        } else if !self.prompt(reason, false).await? {
            return Err(format!(
                "{NEED_PASSWORD}: Confirm with the master password to {reason}."
            ));
        }
        let me = self.clone();
        blocking(move || {
            let _guard = lock(&me.finishing);
            if !me.human_unlocked() || me.locked_since(generation) {
                return Err("Vault is locked".to_owned());
            }
            me.handle()
                .ok_or("Vault is locked")?
                .decide_remote(&id, choice)
        })
        .await?
    }
}
