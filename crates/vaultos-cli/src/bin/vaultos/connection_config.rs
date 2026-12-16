//! Only the exact assignments are printable. Existing configuration and backups
//! can contain credentials belonging to other servers.
use super::{check_directory, Tool};
use crate::write_new_private;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, TableLike};
use vaultos_cli::{Fail, Result};
use vaultos_core::fs_safe;
use zeroize::Zeroizing;

const MAX_CONFIG: u64 = 8 * 1024 * 1024;

#[derive(Serialize)]
pub(super) struct Edit {
    file: PathBuf,
    action: &'static str,
    backup: Option<PathBuf>,
    set: Map<String, Value>,
    #[serde(skip)]
    before: Option<Zeroizing<Vec<u8>>>,
    #[serde(skip)]
    after: Zeroizing<Vec<u8>>,
}

fn read(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    check_directory(
        path.parent()
            .ok_or_else(|| Fail::new("Invalid config path"))?,
    )?;
    if fs_safe::regular_file(path, true, MAX_CONFIG)?.is_none() {
        return Ok(None);
    }
    Ok(Some(Zeroizing::new(fs_safe::read_regular(
        path, MAX_CONFIG,
    )?)))
}

fn backup_path(file: &Path) -> Result<PathBuf> {
    for n in 0..1000 {
        let mut name = file.as_os_str().to_owned();
        name.push(".vaultos.bak");
        if n != 0 {
            name.push(format!(".{n}"));
        }
        let path = PathBuf::from(name);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(path),
            Err(_) => return Err(Fail::new("Cannot check the config backup path")),
            Ok(_) => {}
        }
    }
    Err(Fail::new("No unused configuration backup name"))
}

fn edit(
    file: PathBuf,
    update: impl FnOnce(&str, &mut Map<String, Value>) -> Result<String>,
) -> Result<Edit> {
    let before = read(&file)?;
    let text = std::str::from_utf8(before.as_deref().map_or(&[], Vec::as_slice))
        .map_err(|_| Fail::new(format!("Config at {file:?} is not UTF-8")))?;
    let mut set = Map::new();
    let after =
        update(text, &mut set).map_err(|e| Fail::new(format!("{} in {file:?}", e.message)))?;
    if !set.is_empty() && after.len() as u64 > MAX_CONFIG {
        return Err(Fail::new(format!(
            "Updated config at {file:?} would exceed 8 MiB"
        )));
    }
    let backup = if before.is_some() && !set.is_empty() {
        Some(backup_path(&file)?)
    } else {
        None
    };
    Ok(Edit {
        file,
        action: if set.is_empty() {
            "unchanged"
        } else if before.is_none() {
            "create"
        } else {
            "update"
        },
        backup,
        set,
        before,
        after: Zeroizing::new(after.into_bytes()),
    })
}

fn conflict() -> Fail {
    Fail::new(
        "Conflicting VaultOS settings. Check the existing server, arguments and token overrides",
    )
}

fn check_server(command: Option<&str>) -> Result<()> {
    if command.is_some_and(|cmd| {
        Path::new(cmd)
            .file_name()
            .is_none_or(|f| f != "vaultos-mcp")
    }) {
        return Err(conflict());
    }
    Ok(())
}

fn json_table<'a>(
    table: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Map<String, Value>> {
    table
        .entry(key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(conflict)
}

fn claude(
    text: &str,
    set: &mut Map<String, Value>,
    command: Option<&str>,
    env: &[(&str, &str)],
) -> Result<String> {
    let mut doc: Value = if text.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(text).map_err(|_| Fail::new("Invalid JSON"))?
    };
    let root = doc.as_object_mut().ok_or_else(conflict)?;
    let (table, prefix) = if let Some(cmd) = command {
        let server = json_table(json_table(root, "mcpServers")?, "vaultos")?;
        if server.contains_key("url")
            || server.get("type").is_some_and(|t| t != "stdio")
            || server
                .get("args")
                .is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
            || server.get("command").is_some_and(|c| !c.is_string())
        {
            return Err(conflict());
        }
        check_server(server.get("command").and_then(Value::as_str))?;
        for (k, v) in [
            ("type", json!("stdio")),
            ("command", json!(cmd)),
            ("args", json!([])),
        ] {
            if server.get(k) != Some(&v) {
                server.insert(k.into(), v.clone());
                set.insert(format!("mcpServers.vaultos.{k}"), v);
            }
        }
        (json_table(server, "env")?, "mcpServers.vaultos.env")
    } else {
        (json_table(root, "env")?, "env")
    };
    if table.contains_key("VAULTOS_AGENT_TOKEN") {
        return Err(conflict());
    }
    for &(key, value) in env {
        if table.get(key).and_then(Value::as_str) != Some(value) {
            table.insert(key.into(), json!(value));
            set.insert(format!("{prefix}.{key}"), json!(value));
        }
    }
    let mut output =
        serde_json::to_string_pretty(&doc).map_err(|_| Fail::new("Cannot encode JSON"))?;
    vaultos_core::secret::scrub_json(&mut doc);
    output.push('\n');
    Ok(output)
}

fn toml_table<'a>(table: &'a mut dyn TableLike, key: &str) -> Result<&'a mut dyn TableLike> {
    if !table.contains_key(key) {
        table.insert(key, toml_edit::table());
    }
    table
        .get_mut(key)
        .and_then(toml_edit::Item::as_table_like_mut)
        .ok_or_else(conflict)
}

fn codex(
    text: &str,
    set: &mut Map<String, Value>,
    cmd: &str,
    env: &[(&str, &str)],
) -> Result<String> {
    // Parser diagnostics include the offending line. Never print them.
    let mut doc = text
        .parse::<DocumentMut>()
        .map_err(|_| Fail::new("Invalid TOML"))?;
    let server = toml_table(toml_table(doc.as_table_mut(), "mcp_servers")?, "vaultos")?;
    if server.contains_key("url")
        || server
            .get("enabled")
            .is_some_and(|v| v.as_bool() != Some(true))
        || server
            .get("args")
            .is_some_and(|v| !v.as_array().is_some_and(|a| a.is_empty()))
        || server.get("command").is_some_and(|c| !c.is_str())
    {
        return Err(conflict());
    }
    let old = server.get("command").and_then(toml_edit::Item::as_str);
    check_server(old)?;
    if old != Some(cmd) {
        server.insert("command", toml_edit::value(cmd));
        set.insert("mcp_servers.vaultos.command".into(), json!(cmd));
    }
    for (path, shell) in [
        ("mcp_servers.vaultos.env", false),
        ("shell_environment_policy.set", true),
    ] {
        let mut table: &mut dyn TableLike = doc.as_table_mut();
        for key in path.split('.') {
            table = toml_table(table, key)?;
        }
        if table.contains_key("VAULTOS_AGENT_TOKEN") {
            return Err(conflict());
        }
        for &(key, val) in env {
            if !shell && key == "VAULTOS_AGENT_CLI" {
                continue;
            }
            if table.get(key).and_then(toml_edit::Item::as_str) != Some(val) {
                table.insert(key, toml_edit::value(val));
                set.insert(format!("{path}.{key}"), json!(val));
            }
        }
    }
    Ok(doc.to_string())
}

fn absolute_env(key: &str) -> Result<Option<PathBuf>> {
    let value = std::env::var_os(key)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from);
    if value.as_ref().is_some_and(|v| !v.is_absolute()) {
        return Err(Fail::new(format!("{key} must be an absolute path")));
    }
    Ok(value)
}

fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .filter(|s| !s.contains("${") && !s.chars().any(char::is_control))
        .ok_or_else(|| {
            Fail::new("Use plain UTF-8 paths without variable expansion in tool settings")
        })
}

pub(super) fn plan(
    tool: Tool,
    mcp: &Path,
    cli: &Path,
    token: &Path,
    data: &Path,
) -> Result<Vec<Edit>> {
    let home = absolute_env("HOME")?.ok_or_else(|| Fail::new("HOME is not set"))?;
    let command = path_text(mcp)?;
    let env = [
        ("VAULTOS_AGENT_TOKEN_FILE", path_text(token)?),
        ("VAULTOS_DATA_DIR", path_text(data)?),
        ("VAULTOS_AGENT_CLI", path_text(cli)?),
    ];
    match tool {
        Tool::Claude => {
            let custom = absolute_env("CLAUDE_CONFIG_DIR")?;
            let config = custom.as_ref().unwrap_or(&home).join(".claude.json");
            let settings = custom
                .unwrap_or_else(|| home.join(".claude"))
                .join("settings.json");
            Ok(vec![
                edit(config, |text, set| {
                    claude(text, set, Some(command), &env[..2])
                })?,
                edit(settings, |text, set| claude(text, set, None, &env))?,
            ])
        }
        Tool::Codex => {
            let config = absolute_env("CODEX_HOME")?
                .unwrap_or_else(|| home.join(".codex"))
                .join("config.toml");
            Ok(vec![edit(config, |text, set| {
                codex(text, set, command, &env)
            })?])
        }
    }
}

pub(super) fn apply(edits: &[Edit]) -> Result<()> {
    // Back up every changed file before the first replacement. Recheck the
    // original bytes as the user might have edited settings during a prompt.
    let check = |edit: &Edit| {
        if read(&edit.file)? != edit.before {
            return Err(Fail::new(format!(
                "Config changed during setup at {:?}",
                edit.file
            )));
        }
        Ok(())
    };
    for edit in edits {
        check(edit)?;
    }
    for edit in edits.iter().filter(|e| !e.set.is_empty()) {
        if let (Some(path), Some(before)) = (&edit.backup, &edit.before) {
            write_new_private(path, "backup", "config backup", before)?;
        }
    }
    for edit in edits.iter().filter(|e| !e.set.is_empty()) {
        check(edit)?;
        vaultos_cli::prepare_private_file(&edit.file, "config")?;
        fs_safe::atomic_write(&edit.file, &edit.after)?;
    }
    Ok(())
}
