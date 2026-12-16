//! `vaultos-agent exec`: run a command here with a project's approved values in its
//! environment only.
//!
//! It uses the inject scope. The owner writes the values to a new private folder in the one
//! VaultOS secrets folder ([`vaultos_core::scratch`]); this process reads them and removes the
//! file at once, so nothing stays on disk. A key asked for with `--file KEY[=VAR]` is written
//! back to a 0600 file in that folder for tools that only read keys from a file, with VAR set
//! to its path; the folder is removed when the command ends, and the owner removes it if this
//! process dies first. The command's output is masked, as `vaultos run` masks it.

use crate::{Fail, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use vaultos_client::run::{stream, Program};
use vaultos_client::Client;
use vaultos_core::scratch;
use zeroize::Zeroizing;

/// How long the owner keeps the folder if this process never takes hold of it.
const UNHELD_SECONDS: u64 = 60;

/// The most this reads back from the owner's file.
const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// `KEY[=VAR]`: the key to give as a file and the variable that names it.
fn file_spec(spec: &str) -> Result<(String, String)> {
    let (key, var) = match spec.split_once('=') {
        Some((k, v)) => (k.trim().to_owned(), v.trim().to_owned()),
        None => (spec.trim().to_owned(), format!("{}_FILE", spec.trim())),
    };
    let name_ok = |n: &str| {
        let mut b = n.bytes();
        b.next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
            && b.all(|c| c.is_ascii_alphanumeric() || c == b'_')
    };
    if !name_ok(&key) || !name_ok(&var) {
        return Err(Fail::usage(
            "--file takes KEY or KEY=VAR, both environment variable names",
        ));
    }
    Ok((key, var))
}

/// Removes the use's folder when dropped, whatever happens to the command.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        scratch::remove(&self.0);
    }
}

pub fn run(
    client: &Client,
    project: &str,
    keys: Option<&str>,
    files: &[String],
    command: Vec<String>,
) -> Result<()> {
    let files = files
        .iter()
        .map(|s| file_spec(s))
        .collect::<Result<Vec<_>>>()?;
    let mut keys: Option<Vec<String>> = keys.map(|k| crate::list(&[k.to_owned()]));
    if let Some(k) = keys.as_mut() {
        for (key, _) in &files {
            if !k.contains(key) {
                k.push(key.clone());
            }
        }
    }
    let base = scratch::secrets_dir(client.data_dir());
    scratch::sweep(&base);
    let body = json!({
        "project": project,
        "temporary": true,
        "ttl_seconds": UNHELD_SECONDS,
        "format": "json",
        "keys": keys,
    });
    let r = client
        .request("POST", "/inject", Some(&body))
        .map_err(|e| match e.status {
            // An owner from before temporary injects asks for a target path.
            Some(400) if e.message.contains("absolute file path") => Fail::new(
                "This VaultOS is too old for exec; update the app (nothing was written or run)",
            ),
            _ => Fail::from(e),
        })?;
    let file = r["target"]
        .as_str()
        .map(PathBuf::from)
        .ok_or_else(|| Fail::new("The owner did not say where it wrote the values"))?;
    let dir = scratch::use_dir_of(&base, &file).ok_or_else(|| {
        Fail::new(
            "The owner wrote the values outside the VaultOS secrets folder; refusing to use them",
        )
    })?;
    let folder = Folder(dir);
    scratch::hold(&folder.0, std::process::id())?;
    let mut pairs = read_values(&file)?;
    if let Some(held) = r["heldForApproval"].as_array().filter(|h| !h.is_empty()) {
        let names: Vec<&str> = held.iter().filter_map(Value::as_str).collect();
        eprintln!(
            "vaultos-agent: left out keys awaiting approval: {}",
            names.join(", ")
        );
    }

    let mut plain = Vec::new();
    for (key, var) in &files {
        let at = pairs.iter().position(|(k, _)| k == key).ok_or_else(|| {
            Fail::new(format!(
                "{key} is not an approved key with a value in {project}; nothing was run"
            ))
        })?;
        let (_, value) = pairs.remove(at);
        let path = scratch::write_new(&folder.0, key, value.as_bytes())?;
        plain.push((var.clone(), path.to_string_lossy().into_owned()));
    }
    let program = Program {
        argv: command.into_iter().map(Into::into).collect(),
        cwd: None,
        env: pairs,
        plain,
    };
    let code = stream(&program, true).map_err(|e| {
        Fail::new(match e.kind() {
            std::io::ErrorKind::NotFound => "The command was not found".to_owned(),
            _ => format!("The command could not be started: {e}"),
        })
    })?;
    drop(program);
    drop(folder);
    match code {
        0 => Ok(()),
        c => Err(Fail::quiet(u8::try_from(c).unwrap_or(1))),
    }
}

/// Reads the owner's JSON file and removes it straight away.
fn read_values(file: &Path) -> Result<Vec<(String, Zeroizing<String>)>> {
    let bytes = vaultos_core::fs_safe::read_regular(file, MAX_BYTES).map(Zeroizing::new);
    let _ = std::fs::remove_file(file);
    let bytes = bytes?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| Fail::new("The owner's values could not be read"))?;
    let Value::Object(map) = value else {
        return Err(Fail::new("The owner's values could not be read"));
    };
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        if let Value::String(mut v) = v {
            out.push((k, Zeroizing::new(std::mem::take(&mut v))));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test")]
    use super::*;

    #[test]
    fn file_specs() {
        assert_eq!(
            file_spec("ASC_PRIVATE_KEY=ASC_KEY_PATH").unwrap(),
            ("ASC_PRIVATE_KEY".into(), "ASC_KEY_PATH".into())
        );
        assert_eq!(
            file_spec("TOKEN").unwrap(),
            ("TOKEN".into(), "TOKEN_FILE".into())
        );
        for bad in ["", "=X", "K=", "K=1X", "a-b", "K=../x"] {
            assert!(file_spec(bad).is_err(), "{bad}");
        }
    }
}
