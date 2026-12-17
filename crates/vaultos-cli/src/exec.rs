//! Run a command locally with approved values from a one-use, peer-checked
//! socket. Only explicitly requested key files are written. Both ends of the
//! connection watch their lifetime, including when the client dies on a signal.

use crate::{Fail, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;
use vaultos_client::run::{stream_with_files, Program};
use vaultos_client::Client;
use vaultos_core::{scratch, session::Session};
use zeroize::Zeroizing;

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

pub fn run(
    client: &Client,
    project: &str,
    keys: Option<&str>,
    files: &[String],
    command: Vec<String>,
    lookup: &vaultos_core::environments::Lookup,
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
    let mut body = json!({ "project": project, "keys": keys, "files": !files.is_empty() });
    crate::project_values::add_selection(&mut body, lookup);
    let r = client
        .request("POST", "/inject/exec", Some(&body))
        .map_err(|e| match e.status {
            Some(404) if e.message == "Not found" => {
                Fail::new("Update the VaultOS owner to use exec. Nothing was written or run.")
            }
            _ => Fail::from(e),
        })?;
    let folder = if files.is_empty() {
        None
    } else {
        let dir = r["folder"]
            .as_str()
            .ok_or_else(|| Fail::new("Missing exec folder"))?;
        Some(scratch::ExecDir::open(
            &scratch::secrets_dir(client.data_dir()),
            Path::new(dir),
        )?)
    };
    let (mut pairs, connection) = read_values(client, &r)?;
    crate::project_values::report_reply(&r)?;
    if let Some(held) = r["heldForApproval"].as_array().filter(|h| !h.is_empty()) {
        let names: Vec<&str> = held.iter().filter_map(Value::as_str).collect();
        eprintln!(
            "vaultos-agent: left out keys awaiting approval: {}",
            names.join(", ")
        );
    }

    let mut plain = Vec::new();
    let mut file_values = Vec::new();
    if let Some(dir) = &folder {
        let missing: Vec<_> = files
            .iter()
            .filter(|(key, _)| !pairs.iter().any(|(k, _)| k == key))
            .map(|(key, _)| key.as_str())
            .collect();
        if !missing.is_empty() {
            return Err(Fail::new(format!(
                "Missing or unapproved keys: {}. Nothing was written and nothing was run.",
                missing.join(", ")
            )));
        }
        for (key, var) in files {
            let at = pairs
                .iter()
                .position(|(k, _)| k == &key)
                .ok_or_else(|| Fail::usage(format!("Duplicate --file key {key}")))?;
            let pair = pairs.remove(at);
            let path = scratch::write_new(dir.path(), &key, pair.1.as_bytes())?;
            plain.push((var, path.to_string_lossy().into_owned()));
            file_values.push(pair);
        }
    }
    let program = Program {
        argv: command.into_iter().map(Into::into).collect(),
        cwd: None,
        env: pairs,
        plain,
    };
    let code = stream_with_files(&program, true, &file_values).map_err(|e| {
        Fail::new(match e.kind() {
            std::io::ErrorKind::NotFound => "The command was not found".to_owned(),
            _ => format!("The command could not be started: {e}"),
        })
    })?;
    drop(program);
    drop(folder);
    drop(connection);
    match code {
        0 => Ok(()),
        c => Err(Fail::quiet(u8::try_from(c).unwrap_or(1))),
    }
}

type Pairs = Vec<(String, Zeroizing<String>)>;

/// The HTTP reply contains metadata only. Connect beside the trusted owner
/// socket and keep this descriptor open until any key files have been removed.
fn read_values(client: &Client, reply: &Value) -> Result<(Pairs, UnixStream)> {
    let failed = || Fail::new("Could not receive the approved keys. Nothing was run.");
    let session = Session::read(client.data_dir()).ok_or_else(failed)?;
    let name = reply["socket"]
        .as_str()
        .filter(|name| {
            name.len() == 13 && name.starts_with('e') && name.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .ok_or_else(failed)?;
    let len = reply["size"]
        .as_u64()
        .filter(|&n| n <= scratch::MAX_EXEC_BYTES as u64)
        .ok_or_else(failed)?;
    let mut connection =
        UnixStream::connect(session.socket.with_file_name(name)).map_err(|_| failed())?;
    connection
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| failed())?;
    let mut bytes = Zeroizing::new(vec![0; len as usize]);
    connection.read_exact(&mut bytes).map_err(|_| failed())?;
    let values: Vec<(String, String)> = serde_json::from_slice(&bytes).map_err(|_| failed())?;
    let pairs = values
        .into_iter()
        .map(|(k, v)| (k, Zeroizing::new(v)))
        .collect();
    Ok((pairs, connection))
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
