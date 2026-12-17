//! Optional approval relay. It can list pending key metadata and send a
//! human decision for one exact version. The store owns the approval policy.

use crate::agents::{new_token, token_hash};
use crate::crypto::ct_eq;
use crate::error::{Error, Result};
use crate::model::HUMAN;
use crate::secret::SecretString;
use crate::store::Store;
use serde::Serialize;
use serde_json::{Map, Value};

const APPROVER_SETTING: &str = "approverTokenHash";

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub project: String,
    pub key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inject_approved: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub denied: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub removed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored: Option<bool>,
}

/// Only what the relay needs to show the owner. No item or project IDs,
/// agent grants, record contents, or other kinds of access request.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayReview {
    pub id: String,
    pub project: String,
    pub key: String,
    pub agent: Option<String>,
    pub updated_at: String,
    pub device: Option<String>,
    pub replaces_existing: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<String>,
}

fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Store {
    pub(crate) fn approver_hash(&self) -> Result<Option<&str>> {
        Ok(self
            .settings()?
            .get(APPROVER_SETTING)
            .and_then(Value::as_str)
            .filter(|hash| is_hash(hash)))
    }

    pub fn approver_configured(&self) -> Result<bool> {
        Ok(self.approver_hash()?.is_some())
    }

    /// Sets (`Some`) or clears (`None`) the approval relay's token hash.
    pub fn set_approver_hash(&mut self, hash: Option<&str>) -> Result<bool> {
        if hash.is_some_and(|h| !is_hash(h)) {
            return Err(Error::invalid("Invalid approver hash"));
        }
        let mut patch = Map::new();
        patch.insert(
            APPROVER_SETTING.to_owned(),
            hash.map_or(Value::Null, |h| Value::String(h.to_owned())),
        );
        self.update_settings(patch, HUMAN)?;
        self.audit(
            if hash.is_some() {
                "set_approver"
            } else {
                "clear_approver"
            },
            "approval relay",
            HUMAN,
        )?;
        Ok(hash.is_some())
    }

    /// A new relay token; only its hash is stored.
    pub fn issue_approver_token(&mut self) -> Result<SecretString> {
        let token = new_token();
        self.set_approver_hash(Some(&token_hash(token.expose())))?;
        Ok(token)
    }

    pub fn verify_approver(&self, presented: &str) -> Result<bool> {
        let Some(stored) = self.approver_hash()? else {
            return Ok(false);
        };
        if presented.is_empty() || presented.len() > 512 {
            return Ok(false);
        }
        Ok(ct_eq(token_hash(presented).as_bytes(), stored.as_bytes()))
    }

    fn require_approver(&self, presented: &str) -> Result<()> {
        if !self.approver_configured()? {
            return Err(Error::forbidden("The approval relay is not configured"));
        }
        if !self.verify_approver(presented)? {
            return Err(Error::forbidden(
                "Only the configured approval relay can review pending keys",
            ));
        }
        Ok(())
    }

    pub fn relay_reviews(&self, presented: &str) -> Result<Vec<RelayReview>> {
        self.require_approver(presented)?;
        Ok(self
            .pending_reviews()?
            .into_iter()
            .map(|r| RelayReview {
                id: r.id,
                project: r.project,
                key: r.key,
                agent: r.agent,
                updated_at: r.updated_at,
                device: r.device,
                replaces_existing: r.replaces_existing,
                environments: r.environments,
            })
            .collect())
    }

    pub fn relay_decision(&mut self, presented: &str, id: &str, approve: bool) -> Result<Decision> {
        // A concurrent token revocation must invalidate this operation. The
        // batch prevents a reload between authorization and the decision.
        self.reload_if_changed()?;
        self.batch(|s| {
            s.require_approver(presented)?;
            if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::invalid(
                    "A review ID is required. Update the relay to use the id from GET /pending/reviews.",
                ));
            }
            let result = s.decide_pending(&[id.to_owned()], approve, "approval relay")?;
            let row = result.decided.into_iter().next().ok_or_else(|| {
                Error::Conflict("This key changed or is no longer waiting. Review it again.".into())
            })?;
            let restored = !result.restored.is_empty();
            Ok(Decision {
                project: row.project,
                key: row.key,
                inject_approved: approve.then_some(true),
                denied: (!approve).then_some(true),
                removed: (!approve).then_some(!restored),
                restored: (!approve).then_some(restored),
            })
        })
    }
}
