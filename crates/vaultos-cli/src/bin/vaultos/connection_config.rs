//! Only the exact assignments are printable. Existing configuration and backups
//! can contain credentials belonging to other servers.
use super::Tool;
use crate::write_new_private;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, TableLike};
use vaultos_cli::{Fail, Result};
use vaultos_core::{fs_safe, session::euid};
use zeroize::Zeroizing;

const MAX_CONFIG: u64 = 8 * 1024 * 1024;
const MAX_CLAUDE_JSON: u64 = 64 * 1024 * 1024;

#[derive(Serialize)]
pub(super) struct Edit {
    // Keep the requested path to detect a link retargeted during review.
    #[serde(skip)]
    source: PathBuf,
    file: PathBuf,
    action: &'static str,
    backup: Option<PathBuf>,
    set: Map<String, Value>,
    #[serde(skip)]
    before: Option<Zeroizing<Vec<u8>>>,
    #[serde(skip)]
    after: Zeroizing<Vec<u8>>,
}

fn limit(source: &Path) -> u64 {
    if source.ends_with(".claude.json") {
        MAX_CLAUDE_JSON
    } else {
        MAX_CONFIG
    }
}

fn check_target(path: &Path, meta: &fs::Metadata) -> Result<()> {
    if meta.uid() != euid() || meta.mode() & 0o022 != 0 {
        return Err(Fail::new(format!(
            "Config target {path:?} must be owned by you and not writable by group or others"
        )));
    }
    Ok(())
}

fn check_folder(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| Fail::new(format!("Cannot inspect config directory {path:?} ({e})")))?;
    if !meta.is_dir() {
        return Err(Fail::new(format!(
            "Expected a config directory at {path:?}"
        )));
    }
    check_target(path, &meta)
}

/// Resolve existing links without creating anything during preflight. A missing
/// config may be created, but a dangling link must never be replaced.
fn resolve(source: &Path) -> Result<PathBuf> {
    let file = resolve_links(source)
        .map_err(|e| Fail::new(format!("Config {source:?} ({})", e.message)))?;
    // The preview and result must be able to show the resolved path as JSON.
    if file.to_str().is_none() {
        return Err(Fail::new(format!("Config path {file:?} is not UTF-8")));
    }
    Ok(file)
}

fn resolve_links(source: &Path) -> Result<PathBuf> {
    let mut dir = source
        .parent()
        .ok_or_else(|| Fail::new("Invalid config path"))?;
    while let Err(e) = fs::symlink_metadata(dir) {
        if e.kind() != ErrorKind::NotFound {
            return Err(Fail::new(format!("Cannot inspect {dir:?} ({e})")));
        }
        dir = dir
            .parent()
            .ok_or_else(|| Fail::new("Invalid config directory"))?;
    }
    let base = fs::canonicalize(dir)
        .map_err(|e| Fail::new(format!("Cannot resolve config directory {dir:?} ({e})")))?;
    if base != dir {
        check_folder(&base)?;
    } else if !base.is_dir() {
        return Err(Fail::new(format!("Expected a config directory at {dir:?}")));
    }
    let suffix = source
        .strip_prefix(dir)
        .map_err(|_| Fail::new("Invalid config path"))?;
    let file = base.join(suffix);
    if fs::symlink_metadata(&file).is_ok_and(|m| m.is_symlink()) {
        let target = fs::canonicalize(&file)
            .map_err(|e| Fail::new(format!("Cannot resolve config link {file:?} ({e})")))?;
        check_folder(
            target
                .parent()
                .ok_or_else(|| Fail::new("Invalid config target"))?,
        )?;
        Ok(target)
    } else {
        Ok(file)
    }
}

fn read(source: &Path, file: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let max = limit(source);
    let Some(meta) = fs_safe::regular_file(file, true, u64::MAX)
        .map_err(|e| Fail::new(format!("Cannot inspect config {file:?} ({e})")))?
    else {
        return Ok(None);
    };
    if meta.len() > max {
        return Err(Fail::new(format!(
            "Config at {file:?} exceeds {} MiB",
            max >> 20
        )));
    }
    if file != source {
        check_target(file, &meta)?;
    }
    fs_safe::read_regular(file, max)
        .map(|bytes| Some(Zeroizing::new(bytes)))
        .map_err(|e| Fail::new(format!("Cannot read config {file:?} ({e})")))
}

fn backup_path(file: &Path) -> Result<PathBuf> {
    for n in 0..1000 {
        let mut name = file.as_os_str().to_owned();
        name.push(".vaultos.bak");
        if n != 0 {
            name.push(format!(".{n}"));
        }
        let path = PathBuf::from(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(path),
            Err(e) => {
                return Err(Fail::new(format!(
                    "Cannot check config backup {path:?} ({e})"
                )))
            }
            Ok(_) => {}
        }
    }
    Err(Fail::new(format!("No unused backup name for {file:?}")))
}

fn edit(
    source: PathBuf,
    update: impl FnOnce(&str, &mut Map<String, Value>) -> Result<String>,
) -> Result<Edit> {
    let file = resolve(&source)?;
    let before = read(&source, &file)?;
    let text = std::str::from_utf8(before.as_deref().map_or(&[], Vec::as_slice))
        .map_err(|_| Fail::new(format!("Config at {file:?} is not UTF-8")))?;
    let mut set = Map::new();
    let after =
        update(text, &mut set).map_err(|e| Fail::new(format!("{} in {file:?}", e.message)))?;
    if !set.is_empty() && after.len() as u64 > limit(&source) {
        return Err(Fail::new(format!(
            "Updated config at {file:?} would exceed {} MiB",
            limit(&source) >> 20
        )));
    }
    let backup = if before.is_some() && !set.is_empty() {
        Some(backup_path(&file)?)
    } else {
        None
    };
    Ok(Edit {
        source,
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
    if let Some(path) = value.as_ref().filter(|v| !v.is_absolute()) {
        return Err(Fail::new(format!(
            "{key} must be an absolute path ({path:?})"
        )));
    }
    Ok(value)
}

fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .filter(|s| !s.contains("${") && !s.chars().any(char::is_control))
        .ok_or_else(|| {
            Fail::new(format!(
                "Use plain UTF-8 paths without variable expansion in tool settings ({path:?})"
            ))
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
            let server = edit(config, |text, set| {
                claude(text, set, Some(command), &env[..2])
            })?;
            let shell = edit(settings, |text, set| claude(text, set, None, &env))?;
            if server.file == shell.file {
                return Err(Fail::new(format!(
                    "Claude config and settings resolve to the same file {:?}",
                    server.file
                )));
            }
            Ok(vec![server, shell])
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
        let file = resolve(&edit.source)?;
        if file != edit.file || read(&edit.source, &file)? != edit.before {
            return Err(Fail::new(format!(
                "Config changed during setup at {:?}",
                edit.source
            )));
        }
        Ok(())
    };
    for edit in edits {
        check(edit)?;
    }
    for edit in edits.iter().filter(|e| !e.set.is_empty()) {
        if let (Some(path), Some(before)) = (&edit.backup, &edit.before) {
            write_new_private(path, "backup", "config backup", before)
                .map_err(|e| Fail::new(format!("Backup {path:?} ({})", e.message)))?;
        }
    }
    for edit in edits.iter().filter(|e| !e.set.is_empty()) {
        check(edit)?;
        vaultos_cli::prepare_private_file(&edit.file, "config")
            .and_then(|()| fs_safe::atomic_write(&edit.file, &edit.after).map_err(Fail::from))
            .map_err(|e| Fail::new(format!("Config {:?} ({})", edit.file, e.message)))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn retargeting_a_link_to_identical_content_invalidates_the_plan() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        let source = dir.join("config.toml");
        for name in ["old", "new"] {
            fs_safe::atomic_write(&dir.join(name), b"# same\n").unwrap();
        }
        symlink("old", &source).unwrap();
        let planned = edit(source.clone(), |text, set| {
            codex(text, set, "/vaultos-mcp", &[])
        })
        .unwrap();
        fs::remove_file(&source).unwrap();
        symlink("new", &source).unwrap();
        let error = apply(&[planned]).unwrap_err();
        assert!(error.message.contains("config.toml"));
        assert!(!dir.join("old.vaultos.bak").exists());
        for name in ["old", "new"] {
            assert_eq!(fs::read(dir.join(name)).unwrap(), b"# same\n");
        }
    }
}
