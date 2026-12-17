//! Main-window human actions. The renderer can select immutable IDs only.
//! The core reconstructs the records and rechecks the review under the store lock.
use super::*;
use vaultos_sync::{ConflictChoice, Side};

pub(super) async fn call(app: &Arc<App>, channel: &str, a: &Args) -> Reply {
    let generation = app.generation();
    let me = app.clone();
    let current = move || me.generation() == generation && me.human_unlocked();
    match channel {
        "reviewCount" => {
            store(app, |s| {
                Ok(json!(
                    s.pending_approvals()?.len() + s.access_requests()?.len()
                ))
            })
            .await
        }
        "pending" => store(app, |s| Ok(json!(s.pending_reviews()?))).await,
        "revealPending" => {
            let id = a.str(0, "review")?;
            app.gate("reveal a secret value").await?;
            store(app, move |s| {
                if !current() {
                    return Err(Error::Locked);
                }
                Ok(revealed_json(&s.reveal_pending(&id)?))
            })
            .await
        }
        "decidePending" => {
            let ids = a.strings(0, "key IDs")?;
            let approve = a.get(1).as_bool().ok_or("Invalid key decision")?;
            let verb = if approve { "approve" } else { "decline" };
            let count = ids.len();
            let noun = if count == 1 { "key" } else { "keys" };
            app.confirm_review(&format!("{verb} {count} selected {noun}"), a.opt_str(2))
                .await?;
            store(app, move |s| {
                if !current() {
                    return Err(Error::Locked);
                }
                vaultos_sync::approvals::require_review_owner(s)?;
                Ok(json!(s.decide_pending(&ids, approve, "desktop")?))
            })
            .await
        }
        "syncConflicts" => sync_call(app, |sync, s| Ok(json!(sync.conflicts(s)?))).await,
        "revealConflict" => {
            let id = a.str(0, "review")?;
            let side: Side =
                serde_json::from_value(a.get(1).clone()).map_err(|_| "Choose a version")?;
            app.gate("reveal a secret value").await?;
            sync_call(app, move |sync, s| {
                let revealed = sync.reveal_conflict(s, &id, side)?;
                if !current() {
                    return Err(vaultos_sync::SyncError::new("LOCKED", "Vault is locked"));
                }
                Ok((*revealed.open()).clone())
            })
            .await
        }
        "syncResolve" => {
            let digest = a.str(0, "review")?;
            let choices: Vec<ConflictChoice> =
                serde_json::from_value(a.get(1).clone()).map_err(|_| "Invalid conflict choices")?;
            app.confirm_review("save these choices and sync", a.opt_str(2))
                .await?;
            let mut result = sync_call(app, move |sync, s| {
                Ok(json!(
                    sync.resolve_conflicts_if(s, &digest, &choices, current)?
                ))
            })
            .await?;
            if result["status"] == "saved"
                && result["delivered"] == true
                && app.generation() == generation
            {
                let me = app.clone();
                if let Some(message) = blocking(move || me.resume_after_conflicts())
                    .await
                    .unwrap_or_else(Some)
                {
                    result["warning"] = json!(message);
                }
            }
            Ok(result)
        }
        _ => Err("Unknown review action".into()),
    }
}
