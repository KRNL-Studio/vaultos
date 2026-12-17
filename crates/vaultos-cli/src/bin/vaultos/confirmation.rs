//! Protect changes to access from queued or blindly injected terminal input.
//! A multiplexer may also expose the screen, so a displayed code isn't enough.
use super::{
    authorization::Authorized, session, visible, Duration, Fail, Result, SecretString, Value,
};
use vaultos_core::crypto;

pub(super) fn multiplexed() -> bool {
    std::env::var_os("TMUX").is_some()
        || std::env::var_os("STY").is_some()
        || std::env::var("TERM")
            .is_ok_and(|term| term.starts_with("screen") || term.starts_with("tmux"))
}

pub(super) enum Confirm<'a> {
    Admin(&'a Authorized, Option<Duration>),
    Password(&'a SecretString),
}

impl Confirm<'_> {
    pub(super) fn change(&self, change: &Value) -> Result<()> {
        let review = serde_json::to_string_pretty(change)
            .map_err(|_| Fail::new("Cannot encode the access review"))?;
        let review = visible::json(&review);
        let ask = |prompt: &str| {
            let label = format!("Review this access change\n{review}\n{prompt}");
            // Both readers flush typeahead and turn off echo before displaying
            // anything. The challenge goes to /dev/tty, never a redirected log.
            match self {
                Self::Admin(auth, Some(idle)) => session::input(auth, *idle, &label, true),
                _ => session::secret(&label),
            }
        };
        let confirmed = if multiplexed() {
            let answer = ask("Shared terminal. Re-enter the master password to confirm: ")?;
            match self {
                Self::Admin(auth, _) => auth.password_matches(&answer),
                Self::Password(password) => {
                    crypto::ct_eq(password.expose().as_bytes(), answer.expose().as_bytes())
                }
            }
        } else {
            let code = crypto::hex(&crypto::random_array::<3>());
            let answer = ask(&format!("Type {code} to confirm: "))?;
            code.eq_ignore_ascii_case(answer.expose().trim())
        };
        if !confirmed {
            return Err(Fail::new(
                "Access change canceled. Confirmation did not match.",
            ));
        }
        if let Self::Admin(auth, _) = self {
            auth.check(Duration::from_secs(3))?;
        }
        Ok(())
    }
}
