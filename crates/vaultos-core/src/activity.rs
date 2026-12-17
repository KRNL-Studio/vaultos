//! The only audit data that may leave the reader. In particular an Entry's
//! detail is *not* a display string. Old ones include argv, paths, reasons,
//! URLs and arbitrary error text. Unknown actions get no legacy detail.
use crate::audit::Entry;
use crate::crypto::{b64, sign_ed25519, unb64_array, verify_ed25519};
use crate::format::AuditHead;
use crate::model::{parse_iso, HUMAN};
use crate::secret::Key32;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const PREFIX: &str = "@activity/1 ";
const CONTEXT: &[u8] = b"vaultos/v4/audit-projection/1\0";
pub const MAX_BATCH_ROWS: usize = 256;
pub const MAX_BATCH_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Success,
    Denied,
    Failed,
    Pending,
    /// No final outcome was recorded (for instance, starting a job).
    #[default]
    Recorded,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Failed => "failed",
            Self::Pending => "pending",
            Self::Recorded => "recorded",
        }
    }
}

/// Use with Store::audit_event for new actions. Only names, never values,
/// untrusted descriptions, arguments, file names or diagnostics.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fields {
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

fn name(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= 256 && !s.chars().any(|c| {
        c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

impl Fields {
    fn valid(&self) -> bool {
        self.agent.as_deref().is_none_or(name)
            && self.project.as_deref().is_none_or(name)
            && self.keys.len() <= 64
            && self.keys.iter().all(|k| name(k))
    }

    pub(crate) fn encode(&self, action: &str) -> Result<String> {
        if !identifier(action) || !self.valid() {
            return Err(Error::Invalid("Invalid audit metadata".into()));
        }
        let text = serde_json::to_string(self)
            .map_err(|_| Error::Invalid("Invalid audit metadata".into()))?;
        if text.chars().count() + PREFIX.len() > 1024 {
            return Err(Error::Invalid("Too many names for one audit entry".into()));
        }
        Ok(format!("{PREFIX}{text}"))
    }

    /// A long import can have more names than a v4 detail field holds.
    /// Emit bounded groups so the last key remains searchable too.
    pub(crate) fn for_keys<'a>(
        project: &str,
        keys: impl Iterator<Item = &'a str>,
        outcome: Outcome,
        mut record: impl FnMut(&Self) -> Result<()>,
    ) -> Result<()> {
        let mut fields = Self {
            project: name(project).then(|| project.to_owned()),
            outcome,
            ..Self::default()
        };
        for key in keys.filter(|k| name(k)) {
            fields.keys.push(key.to_owned());
            if fields.encode("use").is_ok() {
                continue;
            }
            fields.keys.pop();
            if !fields.keys.is_empty() {
                record(&fields)?;
                fields.keys.clear();
            }
            fields.keys.push(key.to_owned());
            // Two heavily escaped names may not fit together. Retain the
            // key alone instead of preventing the operation.
            if fields.encode("use").is_err() {
                let project = fields.project.take();
                record(&fields)?;
                fields.project = project;
                fields.keys.clear();
            }
        }
        record(&fields)
    }

    fn legacy(e: &Entry) -> Self {
        use Outcome::*;
        let mut f = Self::default();
        let d = e.detail.as_str();
        // Never parse the evidence suffix, including commands, target
        // paths and ref purposes, even if it looks like metadata.
        if crate::audit::has_local_evidence(&e.action) {
            if let Some((header, _)) = d.split_once(crate::audit::LOCAL_EVIDENCE) {
                return header
                    .strip_prefix(PREFIX)
                    .and_then(|s| serde_json::from_str::<Self>(s).ok())
                    .filter(Self::valid)
                    .unwrap_or_default();
            }
        }
        // Earlier agent runs used a colon after the typed prefix.
        if let Some(fields) = d
            .strip_prefix(PREFIX)
            .filter(|_| {
                !matches!(
                    e.action.as_str(),
                    "sync_halted" | "audit_log_reset" | "job-start" | "job-stop" | "job-exit"
                )
            })
            .and_then(|s| {
                if e.action == "run" {
                    let mut it = serde_json::Deserializer::from_str(s).into_iter::<Self>();
                    let fields = it.next()?.ok()?;
                    let (meta, suffix) = s.split_at(it.byte_offset());
                    // An old project name starting with the marker must not
                    // turn part of a command into a typed name.
                    (!meta.contains(" keys): ") && (suffix.is_empty() || suffix.starts_with(": ")))
                        .then_some(fields)
                } else {
                    serde_json::from_str::<Self>(s).ok()
                }
            })
            .filter(Self::valid)
        {
            return fields;
        }
        f.outcome = match e.action.as_str() {
            "deny_inject" | "deny_access" | "remote_denied" => Denied,
            "remote_decision" if d.ends_with(", Deny") => Denied,
            "remote_decision" | "remote_approved" => Success,
            "remote_failed" | "remote_changed" => Failed,
            "sync_halted" | "sync_discard" | "audit_log_reset" => Failed,
            "request_access" => Pending,
            "job-exit" => match d.split_once(": ").map(|(_, state)| state) {
                Some("exit 0") => Success,
                Some("stopped") | None => Recorded,
                _ => Failed,
            },
            "reveal"
            | "export"
            | "attachment"
            | "import"
            | "resolve"
            | "ssh-sign"
            | "browser-fill"
            | "browser-save"
            | "browser-passkey"
            | "browser-passkey-create"
            | "access-grant"
            | "grant_agent"
            | "enrol_agent"
            | "reissue_agent"
            | "revoke_agent"
            | "approve_inject"
            | "sync_trust"
            | "sync_verify_owner"
            | "sync_confirm_removal"
            | "sync_scope"
            | "sync_dismiss"
            | "sync_cancel"
            | "sync_void"
            | "sync_role"
            | "sync_untrust" => Success,
            _ => Recorded,
        };
        // Only fixed, producer-specific positions. Never search free text
        // for things that look like keys or try to mask arbitrary sentences.
        let item = match e.action.as_str() {
            "reveal" => Some(d),
            "approve_inject" | "deny_inject" => d.split_once(" via ").map(|p| p.0),
            "browser-fill" | "browser-passkey" => d.split_once(" on ").map(|p| p.0),
            "browser-save" => d.split_once(" from ").map(|p| p.0),
            "ssh-sign" | "browser-passkey-create" => d.split_once(" for ").map(|p| p.0),
            "attachment" => d.rsplit_once('/').map(|p| p.0),
            _ => None,
        };
        if let Some((project, key)) = item.and_then(|s| s.split_once('/')) {
            f.project = name(project).then(|| project.to_owned());
            if name(key) {
                f.keys.push(key.into());
            }
        }
        let project = match e.action.as_str() {
            "export" => Some(d),
            "import" => d.rsplit_once(": ").map(|p| p.0),
            "inject" => d.split_once(" -> ").map(|p| p.0),
            // Never include any of the command suffix, even with a
            // second fake project/count delimiter in an argument.
            "run" => d.split_once(" (").and_then(|(p, tail)| {
                let (count, _) = tail.split_once(" keys): ")?;
                count.parse::<usize>().ok().map(|_| p)
            }),
            _ => None,
        };
        if let Some(p) = project.filter(|p| name(p)) {
            f.project = Some(p.into());
        }
        let agent = match e.action.as_str() {
            "grant_agent" | "enrol_agent" | "reissue_agent" | "revoke_agent" | "deny_access"
            | "request_access" => d
                .split_once(": [")
                .or_else(|| d.split_once(" via "))
                .map(|p| p.0),
            "access-grant" => d.split_once(" (agent:").map(|p| p.0),
            _ => None,
        };
        f.agent = agent.filter(|a| name(a)).map(str::to_owned);
        f
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub seq: u64,
    pub at: String,
    pub actor: String,
    pub action: String,
    pub fields: Fields,
}

impl Event {
    pub(crate) fn project(e: Entry, agents: &BTreeMap<String, String>) -> Self {
        let mut fields = Fields::legacy(&e);
        let actor = match e.actor.as_str() {
            HUMAN | "system" | "autosync" => e.actor,
            a if a.starts_with("browser ") => "browser".into(),
            a if a.strip_prefix("agent:").is_some_and(identifier) => {
                fields.agent = agents
                    .get(a)
                    .filter(|n| name(n))
                    .cloned()
                    .or_else(|| a.strip_prefix("agent:").map(str::to_owned));
                e.actor
            }
            _ => "unknown".into(),
        };
        Self {
            seq: e.seq,
            at: e.at,
            actor,
            action: if identifier(&e.action) {
                e.action
            } else {
                "unknown".into()
            },
            fields,
        }
    }

    fn valid(&self) -> bool {
        parse_iso(&self.at).is_some()
            && self.at.len() <= 40
            && (matches!(
                self.actor.as_str(),
                HUMAN | "system" | "autosync" | "browser" | "unknown"
            ) || self.actor.strip_prefix("agent:").is_some_and(identifier))
            && identifier(&self.action)
            && self.fields.valid()
    }

    pub fn description(&self) -> String {
        let who = match self.actor.as_str() {
            HUMAN => "You",
            "browser" => "A browser",
            "autosync" | "system" => "VaultOS",
            _ => self.fields.agent.as_deref().unwrap_or(&self.actor),
        };
        let target = self.fields.agent.as_deref().unwrap_or("an agent");
        let what = match self.fields.keys.as_slice() {
            [] => "keys".into(),
            [k] => k.clone(),
            [k, more @ ..] => format!("{k} and {} more", more.len()),
        };
        let verb = match self.action.as_str() {
            "reveal" | "resolve" => format!("used {what}"),
            "inject" => format!("injected {what}"),
            "import" => format!("imported {what}"),
            "export" => "exported a project".into(),
            "run" => format!("used {what} for a command"),
            "attachment" => format!("opened an attachment for {what}"),
            "approve_inject" => format!("approved {what} for injection"),
            "deny_inject" => format!("denied injection of {what}"),
            "remote_decision" if self.fields.outcome == Outcome::Denied => {
                "denied a remote request".into()
            }
            "remote_decision" => "approved a remote request".into(),
            "remote_approved" => "received remote approval".into(),
            "remote_denied" => "received a remote denial".into(),
            "remote_failed" => "could not apply a remote approval".into(),
            "remote_changed" => "discarded an approval for a changed request".into(),
            "enrol_agent" => format!("enrolled {target}"),
            "grant_agent" => format!("granted access to {target}"),
            "revoke_agent" => format!("revoked access for {target}"),
            "reissue_agent" => format!("reissued access for {target}"),
            "request_access" => format!("requested access for {target}"),
            "deny_access" => format!("denied access for {target}"),
            "access-grant" => format!("gave {target} temporary access"),
            "browser-fill" => format!("filled {what}"),
            "browser-save" => format!("saved {what}"),
            "browser-passkey" => format!("used a passkey for {what}"),
            "browser-passkey-create" => format!("created a passkey for {what}"),
            "browser-pair" => "paired a browser".into(),
            "browser-unpair" => "removed a browser".into(),
            "ssh-sign" => format!("signed with {what}"),
            "job-start" => "started a job".into(),
            "job-stop" => "stopped a job".into(),
            "job-exit" => "finished a job".into(),
            "sync_halted" => "stopped automatic sync".into(),
            "audit_log_reset" => "started a new audit log after a verification problem".into(),
            "sync_trust" => "verified a sync device".into(),
            "sync_verify_owner" => "verified an owner device".into(),
            "sync_confirm_removal" => "confirmed a device removal".into(),
            "sync_discard" => "discarded an undelivered access change".into(),
            "sync_void" => "invalidated an abandoned access change".into(),
            "sync_dismiss" => "dismissed an access change notice".into(),
            "sync_cancel" => "cancelled a pending access change".into(),
            "sync_role" => "changed a device role".into(),
            "sync_untrust" => "removed a sync device".into(),
            "sync_scope" => "changed which devices receive a project".into(),
            "sync_init" => "set up sync".into(),
            "sync_migrate" => "upgraded sync".into(),
            "share_activity" => "turned on activity sharing".into(),
            "pause_activity" => "paused activity sharing".into(),
            "watchtower" => "checked Watchtower".into(),
            "breach-check" => "checked for exposed passwords".into(),
            "leak-index" => "updated the leak index".into(),
            "rotate_master_password" => "changed the master password".into(),
            "set_secret_key" => "set a Secret Key".into(),
            "remove_secret_key" => "removed the Secret Key".into(),
            "set_approver" => "set up the approval relay".into(),
            "clear_approver" => "turned off the approval relay".into(),
            other => format!("recorded “{}”", other.replace(['_', '-'], " ")),
        };
        let mut text = format!("{who} {verb}");
        if let Some(project) = &self.fields.project {
            text.push_str(" in ");
            text.push_str(project);
        }
        text
    }
}

/// A first failing sequence, never text from the failing entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restart: bool,
    pub from: u64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

impl Problem {
    pub fn new(from: u64, message: impl Into<String>) -> Self {
        Self {
            restart: false,
            from,
            message: message.into(),
            at: None,
            after: None,
        }
    }
}

/// Filters are applied after verification. A cursor is a per-device
/// exclusive sequence bound, so intervening appends never shift a page.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Query {
    pub since: Option<String>,
    pub until: Option<String>,
    pub agent: Option<String>,
    pub project: Option<String>,
    pub key: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<Outcome>,
    pub device: Option<String>,
    pub before: BTreeMap<String, u64>,
    pub after: BTreeMap<String, u64>,
    pub limit: Option<usize>,
}

#[derive(Debug)]
pub struct Filter<'a> {
    query: &'a Query,
    since: Option<time::OffsetDateTime>,
    until: Option<time::OffsetDateTime>,
}

impl Query {
    pub fn filter(&self) -> Result<Filter<'_>> {
        let date = |s: &str, end: bool| {
            let t = if s.len() == 10 {
                let suffix = if end {
                    "T23:59:59.999999999Z"
                } else {
                    "T00:00:00Z"
                };
                parse_iso(&format!("{s}{suffix}"))
            } else {
                parse_iso(s)
            };
            t.ok_or_else(|| {
                Error::Invalid("Use YYYY-MM-DD or an RFC 3339 time with a time zone".into())
            })
        };
        let since = self.since.as_deref().map(|s| date(s, false)).transpose()?;
        let until = self.until.as_deref().map(|s| date(s, true)).transpose()?;
        if matches!((since, until), (Some(a), Some(b)) if a > b) {
            return Err(Error::Invalid("The start must come before the end".into()));
        }
        if self.limit.is_some_and(|n| !(1..=200).contains(&n)) {
            return Err(Error::Invalid("Choose between 1 and 200 entries".into()));
        }
        Ok(Filter {
            query: self,
            since,
            until,
        })
    }
}

impl Filter<'_> {
    pub fn matches(&self, id: &str, label: &str, local: bool, event: &Event) -> bool {
        let q = self.query;
        let at = parse_iso(&event.at);
        let matches = |wanted: &str, s: &str| s.eq_ignore_ascii_case(wanted);
        q.before.get(id).is_none_or(|n| event.seq < *n)
            && q.after.get(id).is_none_or(|n| event.seq > *n)
            && q.device
                .as_deref()
                .is_none_or(|s| matches(s, id) || matches(s, label) || (local && s == "local"))
            && self.since.is_none_or(|t| at.is_some_and(|a| a >= t))
            && self.until.is_none_or(|t| at.is_some_and(|a| a <= t))
            && q.agent.as_deref().is_none_or(|s| {
                matches(s, &event.actor)
                    || event
                        .actor
                        .strip_prefix("agent:")
                        .is_some_and(|id| matches(s, id))
                    || event.fields.agent.as_deref().is_some_and(|a| matches(s, a))
            })
            && q.project.as_deref().is_none_or(|s| {
                event
                    .fields
                    .project
                    .as_deref()
                    .is_some_and(|p| matches(s, p))
            })
            && q.key
                .as_deref()
                .is_none_or(|s| event.fields.keys.iter().any(|k| matches(s, k)))
            && q.action
                .as_deref()
                .is_none_or(|s| matches(s, &event.action))
            && q.outcome.is_none_or(|o| o == event.fields.outcome)
    }
}

/// A signed, redacted projection of a contiguous range of the original
/// chain. The endpoints commit to the original signed lines. Re-signing
/// the projection is essential: sharing those lines would share argv.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub group: String,
    pub device: String,
    pub vault: String,
    pub previous: AuditHead,
    pub last: AuditHead,
    pub events: Vec<Event>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBatch {
    pub batch: Batch,
    signature: String,
}

impl Batch {
    fn bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = CONTEXT.to_vec();
        serde_json::to_writer(&mut bytes, self)
            .map_err(|_| Error::Audit("cannot encode activity".into()))?;
        Ok(bytes)
    }

    pub(crate) fn sign(self, seed: &Key32) -> Result<SignedBatch> {
        let signature = b64(&sign_ed25519(seed, &self.bytes()?));
        Ok(SignedBatch {
            batch: self,
            signature,
        })
    }
}

impl SignedBatch {
    pub fn verify(&self, public: &str) -> bool {
        let b = &self.batch;
        let (Ok(key), Ok(sig), Ok(bytes)) = (
            unb64_array::<32>(public, "audit key"),
            unb64_array::<64>(&self.signature, "signature"),
            b.bytes(),
        ) else {
            return false;
        };
        let hash = |h: &str| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit());
        !b.events.is_empty()
            && b.events.len() <= MAX_BATCH_ROWS
            && b.last.seq.checked_sub(b.previous.seq) == Some(b.events.len() as u64)
            && hash(&b.previous.hash)
            && hash(&b.last.hash)
            && b.events
                .iter()
                .enumerate()
                .all(|(i, e)| e.seq == b.previous.seq + 1 + i as u64 && e.valid())
            && verify_ed25519(&key, &bytes, &sig)
    }
}
