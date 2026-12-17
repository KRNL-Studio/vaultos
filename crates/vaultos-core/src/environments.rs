//! Value selection is independent of device sharing. A project still has one encryption
//! key and one recipient list. Environment ids, never names, bind overrides and grants.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};

pub const MAX_ENVIRONMENTS: usize = 64;
pub const NORMAL: &str = "normal";

/// A name is safe in a reference or command line without quoting. Reserve "normal" for
/// the original value in a grant. Reject misspellings instead of implicitly creating names.
pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 48
        || !name.as_bytes()[0].is_ascii_lowercase()
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        || name == NORMAL
    {
        return Err(Error::invalid("Use a lowercase environment name starting with a letter, up to 48 letters, digits, hyphens or underscores. Normal is reserved."));
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Lookup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strict: bool,
}

impl Lookup {
    pub fn named(name: &str) -> Self {
        Self {
            environment: Some(name.to_owned()),
            strict: false,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self.environment.as_deref() {
            Some(name) => check_name(name),
            None if self.strict => Err(Error::invalid("Strict lookup requires an environment")),
            None => Ok(()),
        }
    }

    pub fn is_normal(&self) -> bool {
        self.environment.is_none() && !self.strict
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Environment {
    pub id: String,
    pub name: String,
    pub protected: bool,
}

/// Sealed in the project metadata locally. Carried as a separate, revisioned record in
/// sync, so an empty project can have environments and editing one never rewrites its keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Catalog {
    pub environments: Vec<Environment>,
    pub rev: u64,
    pub updated_at: String,
}

/// Stored with the alias. No source names, metadata, fallback copy or value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Link {
    pub project_id: String,
    pub item_id: String,
    pub approval: String,
}

/// Stored with the source. A writer authorized only for the destination cannot invent
/// a link to a different secret or extend it to a newly created source environment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Share {
    pub project_id: String,
    pub item_id: String,
    pub approval: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub environments: Vec<MatchingEnvironment>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MatchingEnvironment {
    pub name: String,
    pub source: String,
    pub destination: String,
}

/// A live, value-free description for the owner's link editor. Never persisted
/// in the alias or included in an ItemSummary returned to an agent.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkSource {
    pub project_id: String,
    pub project: String,
    pub item_id: String,
    pub key: String,
}

/// Only the destination's own names may appear in any agent response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Normal,
    Override,
    Fallback,
    Missing,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Origin {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    pub source: Source,
    pub linked: bool,
}

impl Origin {
    pub fn explicit(&self) -> bool {
        self.linked || self.environment.is_some()
    }

    pub fn description(&self) -> String {
        let source = match self.source {
            Source::Normal => "normal value",
            Source::Override => "override",
            Source::Fallback => "fallback to normal",
            Source::Missing => "missing",
            Source::Unavailable => "unavailable on this device",
        };
        let linked = if self.linked { "linked, " } else { "" };
        match &self.environment {
            Some(name) => format!("{} ({name}, {linked}{source})", self.key),
            None => format!("{} ({linked}{source})", self.key),
        }
    }
}
