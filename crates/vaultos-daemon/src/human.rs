//! `POST /human/values`: values for the human's own commands (`vaultos read`, `render` and
//! `run`) while the app or `vaultosd` owns the vault. The session token is not enough, since
//! any process of the user can read it: each request is confirmed with Touch ID by the app,
//! or carries the master password (and Secret Key). Only a time-limited render watch can reuse a confirmation,
//! for its fixed references and requesting process.
//! `vaultos scan` uses it too, to rebuild the leak index and to name the items it found.

use crate::api::Reply;
use serde_json::{json, Map, Value};
use vaultos_core::leak::Source;
use vaultos_core::model::HUMAN;
use vaultos_core::refs::{SecretRef, MAX_REFS};
use vaultos_core::{Error, SecretKey, SecretString, Store};

/// A parsed request. The password and Secret Key are taken out before the values are read.
pub struct Ask {
    pub watch_seconds: Option<u64>,
    pub lookup: vaultos_core::environments::Lookup,
    pub refs: Vec<SecretRef>,
    pub env: Option<(String, Option<Vec<String>>)>,
    /// Rebuild and save the leak index.
    pub leak_index: bool,
    /// Name the items behind leak findings.
    pub names: Vec<Source>,
    pub purpose: String,
    pub password: Option<SecretString>,
    pub secret_key: Option<SecretKey>,
}

impl std::fmt::Debug for Ask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ask")
            .field("refs", &self.refs.len())
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}

fn bad(msg: &str) -> Reply {
    Reply::error(400, msg)
}

/// Text from the caller shown in a system prompt: one line, at most 120 characters.
pub(crate) fn clean(s: &str) -> String {
    let one: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let t = one.trim();
    if t.chars().count() > 120 {
        format!("{}…", t.chars().take(119).collect::<String>())
    } else {
        t.to_owned()
    }
}

impl Ask {
    pub fn parse(body: &[u8]) -> Result<Ask, Reply> {
        let Ok(Value::Object(mut b)) = serde_json::from_slice::<Value>(body) else {
            return Err(bad("Expected a JSON object"));
        };
        let strings = |v: &Value, what: &str| -> Result<Vec<String>, Reply> {
            v.as_array()
                .and_then(|a| a.iter().map(|x| x.as_str().map(str::to_owned)).collect())
                .ok_or_else(|| bad(&format!("Invalid {what}")))
        };
        let refs = match b.get("refs") {
            None => Vec::new(),
            Some(v) => strings(v, "refs")?,
        };
        if refs.len() > MAX_REFS {
            return Err(bad("Too many references"));
        }
        let refs = refs
            .iter()
            .map(|r| SecretRef::parse(r))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| bad(&e.to_string()))?;
        let env = match b.get("env") {
            None | Some(Value::Null) => None,
            Some(Value::Object(e)) => {
                let project = e
                    .get("project")
                    .and_then(Value::as_str)
                    .filter(|p| !p.trim().is_empty())
                    .ok_or_else(|| bad("Invalid env project"))?
                    .to_owned();
                let keys = e.get("keys").map(|k| strings(k, "env keys")).transpose()?;
                Some((project, keys))
            }
            Some(_) => return Err(bad("Invalid env")),
        };
        let leak_index = b.get("leakIndex") == Some(&Value::Bool(true));
        let names: Vec<Source> = match b.get("names") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|_| bad("Invalid names"))?,
        };
        if names.len() > vaultos_core::leak::MAX_FINDINGS {
            return Err(bad("Too many names"));
        }
        if refs.is_empty() && env.is_none() && !leak_index && names.is_empty() {
            return Err(bad("Nothing was asked for"));
        }
        let watch_seconds = b
            .get("watchSeconds")
            .map(|v| {
                v.as_u64()
                    .filter(|n| (1..=86_400).contains(n))
                    .ok_or_else(|| bad("A watch must last between 1 and 86400 seconds"))
            })
            .transpose()?;
        if watch_seconds.is_some()
            && (refs.is_empty() || env.is_some() || leak_index || !names.is_empty())
        {
            return Err(bad("Only a fixed list of references can be watched"));
        }
        let purpose = clean(b.get("purpose").and_then(Value::as_str).unwrap_or(""));
        let lookup = crate::api::lookup(&b).map_err(|e| bad(&e.to_string()))?;
        if !lookup.is_normal() && env.is_none() {
            return Err(bad("Select environments inside each reference"));
        }
        let mut take = |k: &str| -> Option<SecretString> {
            match b.remove(k) {
                Some(Value::String(s)) => Some(SecretString::new(s)),
                _ => None,
            }
        };
        let password = take("password").filter(|p| !p.expose().is_empty());
        let secret_key = take("secretKey")
            .filter(|k| !k.expose().trim().is_empty())
            .map(|k| SecretKey::parse(k.expose().trim()))
            .transpose()
            .map_err(|e| bad(&e.to_string()))?;
        Ok(Ask {
            watch_seconds,
            lookup,
            refs,
            env,
            leak_index,
            names,
            purpose,
            password,
            secret_key,
        })
    }

    /// The Touch ID sheet's reason, completing "VaultOS is trying to …": everything the
    /// request asks for, since one confirmation covers all of it.
    pub fn reason(&self, who: &Peer) -> String {
        let mut parts = Vec::new();
        if !self.refs.is_empty() || self.env.is_some() {
            let mut projects: Vec<&str> = self.refs.iter().map(|r| r.project.as_str()).collect();
            if let Some((p, _)) = &self.env {
                projects.push(p);
            }
            projects.sort_unstable();
            projects.dedup();
            let what = match (self.refs.len(), &self.env) {
                (0, Some(_)) => "secrets".to_owned(),
                (1, None) => "1 secret".to_owned(),
                (n, None) => format!("{n} secrets"),
                (n, Some(_)) => format!("{n} secrets and a project's values"),
            };
            let mut environments = self
                .refs
                .iter()
                .filter_map(|r| r.lookup.environment.as_deref())
                .chain(self.lookup.environment.as_deref())
                .collect::<Vec<_>>();
            environments.sort_unstable();
            environments.dedup();
            let selection = if environments.is_empty() {
                String::new()
            } else {
                format!(" (environments: {})", clean(&environments.join(", ")))
            };
            parts.push(format!(
                "give {what} from {}{selection} to {}",
                clean(&projects.join(", ")),
                who.shown()
            ));
        }
        if self.leak_index {
            parts.push("index your values for leak scanning".to_owned());
        }
        match self.names.len() {
            0 => {}
            1 => parts.push("name the item behind 1 leak finding".to_owned()),
            n => parts.push(format!("name the items behind {n} leak findings")),
        }
        let mut r = parts.join(", and ");
        if let Some(seconds) = self.watch_seconds {
            r = format!("watch for {seconds} seconds and repeatedly {r}");
        }
        if self.refs.is_empty() && self.env.is_none() {
            r.push_str(&format!(", for {}", who.shown()));
        }
        if !self.purpose.is_empty() {
            r.push_str(&format!(" for “{}”", self.purpose));
        }
        r
    }
}

/// The process on the other end of the socket, as the kernel reports it.
#[derive(Clone, Debug, Default)]
pub struct Peer {
    pub pid: Option<i32>,
    pub exe: Option<std::path::PathBuf>,
}

impl Peer {
    pub fn of(pid: Option<i32>) -> Peer {
        Peer {
            pid,
            exe: pid.and_then(exe_of),
        }
    }

    /// For the prompt: the program's full path, so a look-alike name stands out.
    pub(crate) fn shown(&self) -> String {
        let exe = self
            .exe
            .as_ref()
            .map_or_else(|| "a program".to_owned(), |e| e.display().to_string());
        match self.pid {
            Some(pid) => format!("{} (pid {pid})", clean(&exe)),
            None => clean(&exe),
        }
    }

    /// For the audit log: the program's name and pid.
    pub(crate) fn named(&self) -> String {
        let name = self.exe.as_ref().and_then(|e| e.file_name()).map_or_else(
            || "a program".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        match self.pid {
            Some(pid) => format!("{} (pid {pid})", clean(&name)),
            None => clean(&name),
        }
    }
}

#[cfg(target_os = "linux")]
fn exe_of(pid: i32) -> Option<std::path::PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/exe")).ok()
}

#[cfg(target_os = "macos")]
fn exe_of(pid: i32) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buf = vec![0u8; 4096];
    // SAFETY: the buffer is valid for its full length, which is what is passed.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(std::ffi::OsStr::from_bytes(&buf).into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn exe_of(_pid: i32) -> Option<std::path::PathBuf> {
    None
}

/// Reads what was asked for, as the human, once the request has been confirmed.
pub fn values(store: &mut Store, ask: &Ask, who: &Peer) -> Reply {
    if !store.is_unlocked() {
        return Reply::error(423, "Vault is locked. Unlock the app.");
    }
    if let Err(e) = store.reload_if_changed() {
        if !matches!(e, Error::Busy | Error::Io { .. } | Error::Conflict(_)) {
            store.lock();
        }
        return Reply::error(
            409,
            "The vault changed on disk and could not be reloaded. Unlock the app again.",
        );
    }
    let purpose = if ask.purpose.is_empty() {
        who.named()
    } else {
        format!("{} by {}", ask.purpose, who.named())
    };
    let mut body = Map::new();
    let result = (|| -> Result<(), Error> {
        if !ask.refs.is_empty() {
            let resolved = store.resolve_with_origins(&ask.refs, &purpose, HUMAN)?;
            if !resolved.origins.is_empty() {
                body.insert("origins".into(), json!(resolved.origins));
            }
            let values = resolved.values;
            body.insert(
                "values".into(),
                values.iter().map(|v| json!(v.as_str())).collect(),
            );
        }
        if ask.leak_index {
            let index = store.leak_index(HUMAN)?;
            index.save(store.data_dir())?;
            body.insert("indexed".into(), json!(index.len()));
        }
        if !ask.names.is_empty() {
            let named = store.name_sources(&ask.names)?;
            body.insert(
                "names".into(),
                serde_json::to_value(named).unwrap_or_default(),
            );
        }
        if let Some((project, keys)) = &ask.env {
            let env =
                store.env_values_in(project, keys.as_deref(), &ask.lookup, &purpose, HUMAN)?;
            let mut values = json!({
                "project": env.project,
                "values": env.pairs.iter().map(|(k, v)| json!({ "key": k, "value": v.as_str() })).collect::<Vec<_>>(),
                "heldForApproval": env.held_for_approval,
            });
            if !env.origins.is_empty() {
                values["origins"] = json!(env.origins);
            }
            body.insert("env".into(), values);
        }
        Ok(())
    })();
    // As a reply, what was read so far is zeroed when it goes, sent or not.
    let filled = Reply::ok(Value::Object(body));
    match result {
        Ok(()) => filled,
        Err(e) => Reply::error(e.status(), e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]
    use super::*;

    #[test]
    fn parses_requests_and_words_the_prompt() {
        let ask = Ask::parse(
            br#"{"refs":["vault://Example App/DB_URL","vault://Other/KEY/password"],"purpose":"run npm\ndev","password":"synthetic"}"#,
        )
        .unwrap();
        assert_eq!(ask.refs.len(), 2);
        assert_eq!(ask.purpose, "run npm dev");
        assert!(ask.password.is_some());
        let who = Peer {
            pid: Some(42),
            exe: Some("/usr/local/bin/vaultos".into()),
        };
        assert_eq!(
            ask.reason(&who),
            "give 2 secrets from Example App, Other to /usr/local/bin/vaultos (pid 42) for “run npm dev”"
        );
        assert_eq!(who.named(), "vaultos (pid 42)");
        let env = Ask::parse(br#"{"env":{"project":"Example App"}}"#).unwrap();
        assert!(env.password.is_none());
        assert_eq!(
            env.reason(&Peer::default()),
            "give secrets from Example App to a program"
        );
        // One confirmation covers the whole request, so the prompt names all of it.
        let all = Ask::parse(
            br#"{"refs":["vault://Example App/DB_URL"],"leakIndex":true,"names":[{"projectId":"p","itemId":"i","field":"value"}]}"#,
        )
        .unwrap();
        assert_eq!(
            all.reason(&who),
            "give 1 secret from Example App to /usr/local/bin/vaultos (pid 42), and index your values for leak scanning, and name the item behind 1 leak finding"
        );
        let scan = Ask::parse(br#"{"leakIndex":true}"#).unwrap();
        assert_eq!(
            scan.reason(&who),
            "index your values for leak scanning, for /usr/local/bin/vaultos (pid 42)"
        );
        for bad in [
            &br#"{}"#[..],
            br#"{"refs":["op://x/y"]}"#,
            br#"{"refs":"vault://P/I"}"#,
            br#"{"env":{"project":""}}"#,
            br#"[]"#,
        ] {
            assert!(Ask::parse(bad).is_err());
        }
    }
}
