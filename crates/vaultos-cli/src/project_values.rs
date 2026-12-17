//! Shared selection and value-free notices. Keep stdout usable as a secret stream.
use crate::{Fail, Result};
use serde_json::{json, Value};
use vaultos_core::environments::{Lookup, Origin};

#[derive(Debug, clap::Args)]
pub struct Options {
    /// Select a project environment. Use its normal value only where fallback is allowed
    #[arg(
        long = "env",
        visible_alias = "environment",
        global = true,
        value_name = "NAME"
    )]
    pub environment: Option<String>,
    /// Fail on missing overrides. Protected environments always require an override
    #[arg(long, global = true)]
    pub strict: bool,
}

impl Options {
    pub fn checked(self, supported: bool, reading: bool) -> Result<Lookup> {
        if !supported && (self.environment.is_some() || self.strict) {
            return Err(Fail::usage(
                "This command does not select environment values",
            ));
        }
        if self.strict && !reading {
            return Err(Fail::usage("--strict applies to lookups only"));
        }
        let lookup = Lookup {
            environment: self.environment,
            strict: self.strict,
        };
        if lookup.environment.is_some() {
            lookup.validate()?;
        }
        Ok(lookup)
    }
}

pub fn add_selection(body: &mut Value, lookup: &Lookup) {
    if let Some(name) = &lookup.environment {
        body["environment"] = json!(name);
    }
    if lookup.strict {
        body["strict"] = json!(true);
    }
}

pub fn report(origins: &[Origin]) {
    for origin in origins {
        eprintln!("vaultos: {}", origin.description());
    }
}

pub fn report_reply(reply: &Value) -> Result<()> {
    if let Some(origins) = reply.get("origins") {
        let origins: Vec<Origin> = serde_json::from_value(origins.clone())
            .map_err(|_| Fail::new("Invalid value origins from the owner"))?;
        report(&origins);
    }
    Ok(())
}
