//! The real CLI as a child, with disposable user configs. No installed Claude
//! Code, Codex, vault or account settings are needed to exercise these flows.
use super::{actions, mode, Env, Out, PW, VALUE};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::{mpsc, Arc};
use std::time::Duration;
use vaultos_client::read_token_file;
use vaultos_core::agents::AccessReview;
use vaultos_daemon::enrollment::Review;
use vaultos_daemon::server::{run_embedded, Config, Handle};

pub(super) fn fixture() -> Env {
    let env = Env::with_vault();
    install_tools(&env);
    env
}

pub(super) fn install_tools(env: &Env) {
    let bin = env.root.join("tools with spaces");
    fs::create_dir(&bin).unwrap();
    let cli = env!("CARGO_BIN_EXE_vaultos");
    let local = bin.join("vaultos");
    if fs::hard_link(cli, &local).is_err() {
        // Across filesystems, copy in a child. A concurrent fork in this test
        // process could otherwise inherit the writer and cause ETXTBSY on exec.
        let copied = super::terminal::piped(Command::new("cp").arg(cli).arg(&local), "");
        assert_eq!(copied.code, 0);
    }
    // The MCP executable is registered, never started by the setup command.
    // This also works when only the vaultos-cli package is built.
    for helper in ["vaultos-mcp", "vaultos-agent"] {
        symlink(env!("CARGO_BIN_EXE_vaultos-agent"), bin.join(helper)).unwrap();
    }
}

pub(super) fn connect(env: &Env, args: &[&str]) -> Out {
    configured_connect(env, args, "", "")
}

fn configured_connect(env: &Env, args: &[&str], claude_dir: &str, codex_home: &str) -> Out {
    let home = env.root.to_str().unwrap();
    let mut command = vec!["--password-stdin", "connect"];
    command.extend_from_slice(args);
    env.run(
        &env.path("tools with spaces/vaultos"),
        &command,
        &format!("{PW}\n"),
        &[
            ("HOME", home),
            ("XDG_CONFIG_HOME", &env.path("config")),
            ("XDG_DATA_HOME", &env.path("data-home")),
            ("XDG_RUNTIME_DIR", &env.path("runtime")),
            ("CLAUDE_CONFIG_DIR", claude_dir),
            ("CODEX_HOME", codex_home),
        ],
    )
}

pub(super) fn with_owner(env: &Env, test: impl FnOnce(&Handle)) {
    let cfg = Config {
        data_dir: env.data.clone(),
        idle_lock: None,
        wait_for_owner: false,
        sync_repo: None,
        confirm: None,
    };
    let (ready, handle) = mpsc::channel();
    let (finished, done) = mpsc::channel();
    std::thread::spawn(move || {
        let result = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(run_embedded(cfg, |handle| ready.send(handle).unwrap()));
        let _ = finished.send(result);
    });
    let handle = handle.recv_timeout(Duration::from_secs(10)).unwrap();
    test(&handle);
    handle.shutdown();
    done.recv_timeout(Duration::from_secs(15)).unwrap().unwrap();
}

fn config(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// Give the CLI its own controlling terminal, with all three standard streams
/// redirected. A piped "y" must never answer the terminal question.
fn interactive(env: &Env, args: &[&str], answer: &str, review: impl FnOnce(&str)) -> Out {
    let mut command = super::terminal::command(env);
    command.args(args);
    let mut tty = super::terminal::Pty::redirected(command, b"y\n");
    tty.until("Master password: ");
    tty.line(PW);
    let approves = matches!(args, ["approve", ..] | ["pending", "approve", ..]);
    tty.until(if approves { " to confirm: " } else { "[y/N] " });
    review(tty.output());
    if approves && answer == "yes" {
        let code = super::terminal::confirmation_code(tty.output()).to_owned();
        tty.line(&code);
    } else {
        tty.line(answer);
    }
    tty.finish_redirected()
}

#[test]
fn preview_preserves_private_config_and_repeat_does_not_rotate_or_request_twice() {
    let env = fixture();
    let user = env.root.join(".claude.json");
    let settings = env.root.join(".claude/settings.json");
    let original = r#"{"mcpServers":{"other":{"command":"existing"}},"other":"private-setting"}"#;
    let settings_original = r#"{"env":{"KEEP":"private-setting"},"permissions":{"deny":["Read"]}}"#;
    fs::create_dir(settings.parent().unwrap()).unwrap();
    fs::write(&user, original).unwrap();
    fs::write(&settings, settings_original).unwrap();
    fs::write(env.root.join(".claude.json.vaultos.bak"), "previous").unwrap();
    env.admin(&["project", "create", "Second"]).json();
    let args = [
        "claude",
        "--name",
        "my-agent",
        "--project",
        "Example App",
        "--project",
        "Second",
        "--project",
        "second",
    ];
    let vault = env.data.join("vault.enc");
    let before = fs::read(&vault).unwrap();
    let dry = connect(&env, &[&args[..], &["--dry-run"]].concat());
    assert!(!dry.stdout.contains("private-setting"));
    let dry = dry.json();
    assert_eq!(dry["tokenAction"], "create");
    assert_eq!(dry["config"][0]["action"], "update");
    assert_eq!(dry["requested"], json!(["Example App", "Second"]));
    assert_eq!(
        dry["config"][0]["set"]["mcpServers.vaultos.command"],
        env.path("tools with spaces/vaultos-mcp")
    );
    assert!(fs::read(&vault).unwrap() == before);
    assert!(!env.data.join("agents").exists());
    assert!(!env.root.join(".claude.json.vaultos.bak.1").exists());
    assert!(fs::read_to_string(&user).unwrap() == original);

    let first = connect(&env, &args);
    let token_path = env.data.join("agents/my-agent.token");
    let token = read_token_file(&token_path).unwrap();
    for text in [&first.stdout, &first.stderr] {
        assert!(!text.contains(token.expose()) && !text.contains("private-setting"));
    }
    let first = first.json();
    assert_eq!(first["config"], dry["config"]);
    assert_eq!(first["scopes"], json!(["read", "inject"]));
    assert_eq!(first["reused"], false);
    assert!(first.get("token").is_none());
    assert_eq!(mode(&token_path), 0o600);
    assert_eq!(mode(token_path.parent().unwrap()), 0o700);
    for (i, original) in [original, settings_original].iter().enumerate() {
        let edit = &first["config"][i];
        let backup = Path::new(edit["backup"].as_str().unwrap());
        assert_eq!(mode(backup), 0o600);
        assert!(fs::read_to_string(backup).unwrap() == *original);
        let file = Path::new(edit["file"].as_str().unwrap());
        assert_eq!(mode(file), 0o600);
        assert!(!fs::read_to_string(file).unwrap().contains(token.expose()));
    }
    assert_eq!(
        fs::read_to_string(env.root.join(".claude.json.vaultos.bak")).unwrap(),
        "previous"
    );
    let claude = config(&user);
    assert_eq!(claude["mcpServers"]["other"]["command"], "existing");
    let server = &claude["mcpServers"]["vaultos"];
    assert_eq!(server["type"], "stdio");
    assert_eq!(server["args"], json!([]));
    assert_eq!(server["env"]["VAULTOS_AGENT_TOKEN_FILE"], json!(token_path));
    let shell = config(&settings);
    assert_eq!(
        shell["env"]["VAULTOS_AGENT_CLI"],
        env.path("tools with spaces/vaultos-agent")
    );
    assert_eq!(shell["env"]["VAULTOS_AGENT_TOKEN_FILE"], json!(token_path));
    assert_eq!(shell["env"]["VAULTOS_DATA_DIR"], json!(env.data));
    assert!(shell["env"]["KEEP"] == "private-setting");
    assert_eq!(shell["permissions"]["deny"], json!(["Read"]));

    let saved = fs::read(&vault).unwrap();
    let again = connect(&env, &args).json();
    assert_eq!(again["reused"], true);
    assert_eq!(again["tokenAction"], "reuse");
    assert_eq!(again["config"][0]["action"], "unchanged");
    assert_eq!(again["requested"], json!([]));
    assert_eq!(again["requestId"], first["requestId"]);
    assert!(again["config"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["set"] == json!({}) && e["backup"].is_null()));
    assert!(fs::read(&vault).unwrap() == saved);
    assert!(read_token_file(&token_path).unwrap() == token);
    assert_eq!(
        env.admin(&["agents", "list"]).json()[0]["projects"],
        json!([])
    );
    assert_eq!(env.admin(&["requests"]).json().as_array().unwrap().len(), 1);
}

#[test]
fn custom_config_locations_and_additional_requests_preserve_the_intended_identity() {
    let env = fixture();
    let claude = env.path("custom Claude");
    let codex = env.path("custom Codex");
    let run = |args: &[&str]| configured_connect(&env, args, &claude, &codex);
    fs::create_dir(&codex).unwrap();
    let file = Path::new(&codex).join("config.toml");
    fs::write(&file, "mcp_servers = {}\nshell_environment_policy = {}\n").unwrap();
    let first = run(&["codex", "--project", "Example App"]).json();
    let original_id = first["requestId"].as_str().unwrap();
    let doc = fs::read_to_string(&file)
        .unwrap()
        .parse::<toml_edit::DocumentMut>()
        .unwrap();
    assert_eq!(
        doc["mcp_servers"]["vaultos"]["env"]["VAULTOS_AGENT_TOKEN_FILE"].as_str(),
        doc["shell_environment_policy"]["set"]["VAULTOS_AGENT_TOKEN_FILE"].as_str()
    );
    assert!(doc["mcp_servers"]["vaultos"]["command"].is_str());
    assert!(!env.root.join(".codex").exists());
    env.admin(&["project", "create", "Two"]).json();
    let dry = run(&["codex", "--project", "Two", "--dry-run"]).json();
    assert!(dry["requestId"].is_null());
    assert_eq!(dry["pending"], json!(["Example App", "Two"]));
    assert_eq!(env.admin(&["requests"]).json()[0]["id"], original_id);
    let changed = run(&["codex", "--project", "Two"]).json();
    assert_ne!(changed["requestId"], original_id);
    assert_eq!(changed["pending"], dry["pending"]);
    assert_ne!(env.admin(&["approve", original_id]).code, 0);
    assert_eq!(env.admin(&["requests"]).json().as_array().unwrap().len(), 1);

    let connected = run(&["claude", "--name", "separate"]).json();
    assert_eq!(connected["config"][0]["action"], "create");
    assert!(Path::new(&claude).join(".claude.json").is_file());
    assert!(Path::new(&claude).join("settings.json").is_file());
    assert!(!env.root.join(".claude.json").exists());
    assert!(!env.root.join(".claude").exists());
}

#[test]
fn codex_preserves_comments_policy_and_other_servers_and_supports_inline_tables() {
    let env = fixture();
    let file = env.root.join(".codex/config.toml");
    fs::create_dir(file.parent().unwrap()).unwrap();
    let original = "# Keep this note\nmodel = 'custom'\n[shell_environment_policy]\ninherit = 'core'\nset = { OTHER = 'private-setting' }\n[mcp_servers.other]\ncommand = 'other'\n";
    fs::write(&file, original).unwrap();
    let output = connect(&env, &["codex"]);
    assert!(!output.stdout.contains("private-setting"));
    assert_eq!(output.json()["pending"], json!([]));
    let text = fs::read_to_string(&file).unwrap();
    assert!(text.contains("# Keep this note"));
    let parsed = text.parse::<toml_edit::DocumentMut>().unwrap();
    assert_eq!(parsed["model"].as_str(), Some("custom"));
    assert_eq!(
        parsed["mcp_servers"]["other"]["command"].as_str(),
        Some("other")
    );
    let mcp = &parsed["mcp_servers"]["vaultos"];
    assert_eq!(
        mcp["command"].as_str(),
        Some(env.path("tools with spaces/vaultos-mcp").as_str())
    );
    let shell = &parsed["shell_environment_policy"];
    assert_eq!(shell["inherit"].as_str(), Some("core"));
    assert!(shell["set"]["OTHER"].as_str() == Some("private-setting"));
    assert!(shell["set"]["VAULTOS_AGENT_CLI"]
        .as_str()
        .unwrap()
        .ends_with("/vaultos-agent"));
    for table in [&mcp["env"], &shell["set"]] {
        assert_eq!(
            table["VAULTOS_AGENT_TOKEN_FILE"].as_str(),
            Some(env.path("data/agents/codex.token").as_str())
        );
        assert_eq!(table["VAULTOS_DATA_DIR"].as_str(), env.data.to_str());
    }
    let token = read_token_file(&env.data.join("agents/codex.token")).unwrap();
    assert!(!text.contains(token.expose()) && !output.stdout.contains(token.expose()));
    let backup = env.root.join(".codex/config.toml.vaultos.bak");
    assert!(fs::read_to_string(&backup).unwrap() == original);
    assert_eq!(mode(&backup), 0o600);
    assert_eq!(
        connect(&env, &["codex"]).json()["config"][0]["set"],
        json!({})
    );
    assert!(fs::read_to_string(file).unwrap() == text);
}

#[test]
fn connect_updates_safe_link_targets_and_accepts_a_large_claude_database() {
    let env = fixture();
    let dotfiles = env.root.join("dotfiles");
    fs::create_dir(&dotfiles).unwrap();
    fs::set_permissions(&dotfiles, fs::Permissions::from_mode(0o755)).unwrap();
    let target = dotfiles.join("claude-db");
    let original = format!(r#"{{"large":"{}"}}"#, "a".repeat(8 * 1024 * 1024));
    fs::write(&target, &original).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    let old_inode = target.metadata().unwrap().ino();
    let link = env.root.join(".claude.json");
    symlink("dotfiles/claude-db", &link).unwrap();
    let folder = env.root.join(".claude");
    symlink("dotfiles", &folder).unwrap();
    let preview = connect(&env, &["claude", "--dry-run"]).json();
    assert_eq!(preview["config"][0]["file"], json!(target));
    assert_eq!(target.metadata().unwrap().ino(), old_inode);
    assert!(!dotfiles.join("settings.json").exists());
    let result = connect(&env, &["claude"]).json();
    assert_eq!(result["config"], preview["config"]);
    assert!(link.is_symlink() && folder.is_symlink());
    assert_ne!(target.metadata().unwrap().ino(), old_inode);
    assert!(target.metadata().unwrap().len() > 8 * 1024 * 1024);
    assert!(config(&link)["mcpServers"]["vaultos"]["command"].is_string());
    assert!(config(&folder.join("settings.json"))["env"]["VAULTOS_AGENT_CLI"].is_string());
    let backup = dotfiles.join("claude-db.vaultos.bak");
    assert!(fs::read_to_string(&backup).unwrap() == original);
    assert_eq!(mode(&backup), 0o600);
    assert_eq!(mode(&target), 0o600);

    let codex = env.root.join(".codex");
    symlink("dotfiles", &codex).unwrap();
    let toml = dotfiles.join("codex.toml");
    fs::write(&toml, "# keep\n").unwrap();
    fs::set_permissions(&toml, fs::Permissions::from_mode(0o600)).unwrap();
    symlink("codex.toml", dotfiles.join("config.toml")).unwrap();
    connect(&env, &["codex"]).json();
    assert!(codex.is_symlink() && codex.join("config.toml").is_symlink());
    assert!(fs::read_to_string(&toml)
        .unwrap()
        .contains("[mcp_servers.vaultos]"));
    assert_eq!(
        fs::read_to_string(dotfiles.join("codex.toml.vaultos.bak")).unwrap(),
        "# keep\n"
    );
}

#[test]
fn connect_refuses_unsafe_or_missing_link_targets_before_enrollment() {
    let env = fixture();
    let codex = env.root.join(".codex");
    let dir = env.root.join("dotfiles");
    fs::create_dir(&dir).unwrap();
    symlink(&dir, &codex).unwrap();
    let file = dir.join("config.toml");
    let target = dir.join("managed.toml");
    let refused = |name: &str| {
        let out = connect(&env, &["codex"]);
        assert_ne!(out.code, 0);
        assert!(out.stderr.contains(name), "{}", out.stderr);
        assert!(!env.data.join("agents").exists());
        assert!(!dir.join("managed.toml.vaultos.bak").exists());
    };
    for mode in [0o770, 0o707] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        refused("config.toml");
        assert!(!file.exists());
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&target, &file).unwrap();
    refused("config.toml");
    fs::write(&target, "model = 'custom'\n").unwrap();
    for mode in [0o660, 0o602] {
        fs::set_permissions(&target, fs::Permissions::from_mode(mode)).unwrap();
        refused("managed.toml");
    }
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&target, dir.join("second-name")).unwrap();
    refused("managed.toml");
    assert!(file.is_symlink() && codex.is_symlink());
    assert_eq!(fs::read_to_string(&target).unwrap(), "model = 'custom'\n");

    let claude = env.root.join(".claude.json");
    fs::File::create(&claude)
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    let too_large = connect(&env, &["claude"]);
    assert_ne!(too_large.code, 0);
    assert!(too_large.stderr.contains(".claude.json") && too_large.stderr.contains("64 MiB"));
}

#[test]
fn failed_preflight_and_revocations_never_replace_identity_or_client_settings() {
    let env = fixture();
    let codex = env.root.join(".codex");
    let config = codex.join("config.toml");
    fs::create_dir(&codex).unwrap();
    let vault = env.data.join("vault.enc");
    let before = fs::read(&vault).unwrap();
    for text in [
        "a = 'private-setting",
        "mcp_servers = 'private-setting'",
        "[mcp_servers.vaultos]\ncommand = 'private-setting'",
        "[mcp_servers.vaultos.env]\nVAULTOS_AGENT_TOKEN = 'private-setting'",
    ] {
        fs::write(&config, text).unwrap();
        let bad = connect(&env, &["codex"]);
        assert_ne!(bad.code, 0);
        assert!(bad.stderr.contains("config.toml"));
        assert!(!bad.stderr.contains("private-setting") && !bad.stdout.contains("private-setting"));
        assert!(fs::read_to_string(&config).unwrap() == text);
    }
    fs::remove_file(&config).unwrap();
    let target = env.work.join("file");
    fs::write(&target, "unrelated").unwrap();
    symlink(&target, &config).unwrap();
    assert_ne!(connect(&env, &["codex"]).code, 0);
    assert_eq!(fs::read_to_string(&target).unwrap(), "unrelated");
    fs::remove_file(&config).unwrap();
    fs::create_dir(env.root.join(".claude")).unwrap();
    fs::write(env.root.join(".claude/settings.json"), r#"{"env":0}"#).unwrap();
    assert_ne!(connect(&env, &["claude"]).code, 0);
    assert!(!env.root.join(".claude.json").exists());
    assert_ne!(connect(&env, &["codex", "--name", "../outside"]).code, 0);
    assert_ne!(connect(&env, &["codex", "--project", "missing"]).code, 0);
    assert!(fs::read(&vault).unwrap() == before);
    assert!(!env.data.join("agents").exists());
    symlink(&env.work, env.data.join("agents")).unwrap();
    assert_ne!(connect(&env, &["codex"]).code, 0);
    assert!(!env.work.join("codex.token").exists());
    fs::remove_file(env.data.join("agents")).unwrap();

    let token = env.data.join("agents/codex.token");
    fs::create_dir(token.parent().unwrap()).unwrap();
    vaultos_cli::write_token(&token, &vaultos_core::agents::new_token()).unwrap();
    assert_ne!(connect(&env, &["codex"]).code, 0);
    assert!(fs::read(&vault).unwrap() == before);
    fs::remove_file(&token).unwrap();
    connect(&env, &["codex", "--project", "Example App"]).json();
    let saved = read_token_file(&token).unwrap();
    let configured = fs::read(&config).unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
    assert_ne!(connect(&env, &["codex"]).code, 0);
    vaultos_cli::write_token(&token, &vaultos_core::agents::new_token()).unwrap();
    assert_ne!(connect(&env, &["codex"]).code, 0);
    fs::remove_file(&token).unwrap();
    assert_ne!(connect(&env, &["codex"]).code, 0);
    assert!(!token.exists());
    vaultos_cli::write_token(&token, &saved).unwrap();
    env.admin(&["agents", "revoke", "codex"]).json();
    assert_ne!(connect(&env, &["codex"]).code, 0);
    assert!(read_token_file(&token).unwrap() == saved);
    assert!(fs::read(&config).unwrap() == configured);
    assert_eq!(env.admin(&["requests"]).json(), json!([]));
}

#[test]
fn live_grants_are_additive_and_only_cover_the_reviewed_agents() {
    let env = fixture();
    let args = ["codex", "--project", "Example App"];
    with_owner(&env, |handle| {
        assert_ne!(connect(&env, &args).code, 0);
        assert!(!env.root.join(".codex/config.toml").exists());
        env.admin(&["unlock"]).json();
        env.admin(&["project", "create", "Other"]).json();
        env.admin(&[
            "agents",
            "enroll",
            "codex",
            "--projects",
            "Other",
            "--roots",
            &env.path("work"),
            "--scopes",
            "read,inject,add",
        ])
        .json();
        let token = read_token_file(&env.data.join("agents/codex.token")).unwrap();
        let codex = connect(&env, &args).json();
        assert_eq!(codex["reused"], true);
        assert_eq!(codex["scopes"], json!(["read", "inject", "add"]));
        assert_eq!(
            env.agent(&["projects"], "", token.expose())
                .json()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        env.agent(
            &["add", "Other", "PENDING"],
            "synthetic-input",
            token.expose(),
        )
        .json();
        let claude = connect(&env, &["claude", "--project", "Other"]).json();
        let third = connect(&env, &["codex", "--name", "third", "--project", "Other"]).json();
        let requested = env.admin(&["requests"]).json();
        assert_eq!(requested.as_array().unwrap().len(), 3);
        assert_eq!(requested[0]["projects"][0]["name"], "Example App");
        assert_eq!(requested[0]["agent"], "codex");
        let a = codex["requestId"].as_str().unwrap();
        let b = claude["requestId"].as_str().unwrap();
        assert_ne!(env.admin(&["approve", a, "missing"]).code, 0);
        assert_ne!(env.admin(&["approve", a, a]).code, 0);
        assert_ne!(env.admin(&["approve", "--all", b]).code, 0);
        let blanket = env.admin(&["approve", "--all"]);
        assert_eq!(blanket.code, 2);
        assert!(blanket.stderr.contains("--password-stdin"));
        assert_eq!(env.admin(&["requests"]).json(), requested);
        let approved = env.admin(&["approve", a, b]);
        let decision = approved.json();
        assert_eq!(
            serde_json::from_str::<Value>(&approved.stderr).unwrap(),
            decision["requests"]
        );
        assert_eq!(decision["approved"], true);
        assert_eq!(decision["requests"][0]["agent"], "codex");
        assert_eq!(decision["requests"][1]["agent"], "claude");
        assert_eq!(env.admin(&["requests"]).json()[0]["id"], third["requestId"]);
        assert_eq!(env.admin(&["pending", "list"]).json()[0]["key"], "PENDING");
        let pending = env.admin(&["pending"]).json();
        assert_eq!(pending["accessRequests"][0]["agent"], "third");
        assert_eq!(env.admin(&["pending", "approve", "--all"]).code, 2);
        let id = pending["keys"][0]["id"].as_str().unwrap();
        let approved = &env.admin(&["pending", "approve", id]).json()["decided"];
        assert_eq!(approved[0]["ownerName"], "codex");
        assert_eq!(approved[0]["project"], "Other");
        assert_eq!(approved[0]["key"], "PENDING");
        let who = env.agent(&["whoami"], "", token.expose()).json();
        assert_eq!(who["projects"].as_array().unwrap().len(), 2);
        assert_eq!(who["roots"], json!([env.path("work")]));
        assert_eq!(who["scopes"], codex["scopes"]);
        let again = connect(&env, &args).json();
        assert_eq!(again["requested"], json!([]));
        assert_eq!(again["granted"], json!(["Example App"]));
        assert_eq!(
            env.admin(&["deny", third["requestId"].as_str().unwrap()])
                .json()["approved"],
            false
        );
        assert_eq!(env.admin(&["requests"]).json(), json!([]));
        let paused = connect(&env, &["codex", "--name", "third", "--project", "Other"]);
        assert_ne!(paused.code, 0);
        assert!(paused.stderr.contains("Wait a minute"));
        connect(&env, &["claude", "--project", "Example App"]).json();
        connect(&env, &["codex", "--name", "fourth", "--project", "Other"]).json();
        let args = ["approve", "--all"];
        let check = |review: &str| {
            assert!(review.contains("claude") && review.contains("fourth"));
            assert!(review.contains("Example App") && review.contains("Other"));
            assert!(review.contains("Approve these 2"));
        };
        let canceled = interactive(&env, &args, "n", check);
        assert_ne!(canceled.code, 0);
        assert_eq!(env.admin(&["requests"]).json().as_array().unwrap().len(), 2);
        let confirmed = interactive(&env, &args, "yes", |review| {
            check(review);
            connect(&env, &["claude", "--name", "late", "--project", "Other"]).json();
        });
        assert_eq!(confirmed.json()["requests"].as_array().unwrap().len(), 2);
        let pending = env.admin(&["requests"]).json();
        assert_eq!(pending.as_array().unwrap().len(), 1);
        assert_eq!(pending[0]["agent"], "late");
        let denied = env.admin(&["deny", pending[0]["id"].as_str().unwrap()]);
        assert_eq!(
            serde_json::from_str::<Value>(&denied.stderr).unwrap(),
            pending
        );
        assert_eq!(denied.json()["approved"], false);
        assert_eq!(env.admin(&["requests"]).json(), json!([]));
        assert!(handle.is_unlocked());
    });
    assert_eq!(env.admin(&["requests"]).json(), json!([]));
    let log = actions(&env.data, PW);
    for action in ["request_access", "grant_agent", "deny_access"] {
        assert!(log.iter().any(|a| a == action));
    }
}

#[test]
fn incremental_grants_retire_reviewed_projects_before_access_is_removed() {
    let env = fixture();
    with_owner(&env, |_| {
        env.admin(&["unlock"]).json();
        let other = env.admin(&["project", "create", "Other"]).json();
        let original = connect(
            &env,
            &["codex", "--project", "Example App", "--project", "Other"],
        )
        .json();
        let stale = original["requestId"].as_str().unwrap();
        let grant = |flag| {
            env.admin(&["agents", "grant", "codex", flag, "Example App"])
                .json()
        };
        assert_eq!(
            grant("--add-project")["projectNames"],
            json!(["Example App"])
        );
        assert_eq!(grant("--remove-project")["projectNames"], json!([]));

        // Approving the remaining request must never restore the removed grant.
        assert_ne!(env.admin(&["approve", stale]).code, 0);
        let requests = env.admin(&["requests"]).json();
        assert_eq!(requests.as_array().unwrap().len(), 1);
        let current = requests[0]["id"].as_str().unwrap();
        assert_ne!(current, stale);
        assert_eq!(requests[0]["projects"].as_array().unwrap().len(), 1);
        assert_eq!(requests[0]["projects"][0]["id"], other["id"]);
        env.admin(&["approve", current]).json();
        let token = read_token_file(&env.data.join("agents/codex.token")).unwrap();
        let who = env.agent(&["whoami"], "", token.expose()).json();
        assert_eq!(who["projects"], json!([other["id"]]));
    });
}

#[test]
fn desktop_activation_and_stale_decisions_are_checked_by_the_owner() {
    let env = fixture();
    with_owner(&env, |handle| {
        env.admin(&["unlock"]).json();
        handle.set_enrollment_review(Review(Arc::new(|_, _| Some(false))), Duration::from_secs(3));
        let args = ["claude", "--project", "Example App"];
        assert_eq!(connect(&env, &args).json()["awaitingEnrollment"], true);
        assert_eq!(connect(&env, &args).json()["reused"], true);
        connect(&env, &["codex"]).json();
        let token = read_token_file(&env.data.join("agents/claude.token")).unwrap();
        assert_ne!(env.agent(&["whoami"], "", token.expose()).code, 0);
        let requests = env.admin(&["requests"]).json();
        let refused = env.admin(&["approve", requests[0]["id"].as_str().unwrap()]);
        assert_ne!(refused.code, 0);
        assert!(refused.stderr.contains("desktop"));
        assert_ne!(
            env.admin(&["agents", "grant", "claude", "--all-projects"])
                .code,
            0
        );
        let reviews: Vec<AccessReview> = serde_json::from_value(requests).unwrap();
        assert_eq!(reviews.len(), 2);
        assert!(reviews.iter().all(|r| r.enrollment));
        // The real desktop passes the selected snapshot to the same owner store.
        handle.with_store(|s| {
            let mut edited = reviews.clone();
            edited[1].enrollment = false;
            assert!(s.decide_access(&edited, true, "desktop").is_err());
            assert!(s.authenticate_agent(token.expose()).unwrap().is_none());
            s.rename_project("Example App", "New name", "human")
                .unwrap();
            assert!(s.decide_access(&reviews, true, "desktop").is_err());
            let current = s.access_requests().unwrap();
            assert_eq!(current[0].projects[0].name.as_deref(), Some("New name"));
            s.decide_access(&current, true, "desktop").unwrap();
            assert!(s.decide_access(&current, true, "desktop").is_err());
        });
        let who = env.agent(&["whoami"], "", token.expose()).json();
        assert_eq!(who["name"], "claude");
        assert_eq!(who["projects"].as_array().unwrap().len(), 1);
        assert_eq!(who["roots"], json!([]));
        assert_eq!(who["allProjects"], false);
        let other = connect(&env, &["codex", "--project", "New name"]).json();
        assert_eq!(other["awaitingEnrollment"], false);
        let id = other["requestId"].as_str().unwrap();
        env.admin(&["project", "delete", "New name", "--yes"])
            .json();
        env.admin(&["project", "create", "New name"]).json();
        let missing = connect(&env, &["codex"]).json();
        assert_eq!(missing["deletedProjectIds"].as_array().unwrap().len(), 1);
        assert!(missing["next"].as_str().unwrap().contains("deleted"));
        assert_ne!(env.admin(&["approve", id]).code, 0);
        assert_eq!(env.admin(&["deny", id]).json()["approved"], false);
    });
}

#[test]
fn interactive_import_saves_the_reviewed_bytes_and_rechecks_the_live_target() {
    let env = Env::with_vault();
    let file = env.path("work/.env");
    let args = ["import", "Example App", &file];
    let original = "NEW=disposable-one\nHUMAN_KEY=disposable-two\n";
    fs::write(&file, original).unwrap();
    with_owner(&env, |handle| {
        env.admin(&["unlock"]).json();
        let check = |text: &str| {
            assert!(text.contains("newKeys") && text.contains("NEW"));
            assert!(text.contains("overwrittenKeys") && text.contains("HUMAN_KEY"));
            assert!(!text.contains("disposable-") && !text.contains(VALUE));
        };
        assert_ne!(interactive(&env, &args, "", check).code, 0);
        assert!(handle.with_store(|s| s.find_item("Example App", "NEW").unwrap().is_none()));

        let stale = interactive(&env, &args, "yes", |review| {
            check(review);
            env.human(
                &["--password-stdin", "edit", "Example App", "HUMAN_KEY"],
                &format!("{PW}\ndisposable-concurrent\n"),
            )
            .json();
        });
        assert_ne!(stale.code, 0);
        assert!(stale.stderr.contains("changed"));
        handle.with_store(|s| {
            assert!(s.find_item("Example App", "NEW").unwrap().is_none());
            assert!(
                s.reveal("Example App", "HUMAN_KEY", "human")
                    .unwrap()
                    .value
                    .expose()
                    == "disposable-concurrent"
            );
        });

        let saved = interactive(&env, &args, "y", |review| {
            check(review);
            fs::write(&file, "NEW=changed\nHUMAN_KEY=changed\nPLANTED=changed\n").unwrap();
        });
        assert_eq!(saved.json()["imported"], true);
        handle.with_store(|s| {
            assert!(s.find_item("Example App", "PLANTED").unwrap().is_none());
            for (key, expected) in [("NEW", "disposable-one"), ("HUMAN_KEY", "disposable-two")] {
                assert!(
                    s.reveal("Example App", key, "human")
                        .unwrap()
                        .value
                        .expose()
                        == expected
                );
            }
        });
    });
}

#[test]
fn offline_import_requires_the_reviewed_digest_or_an_exact_overwrite_set() {
    let env = Env::with_vault();
    let file = env.path("work/.env");
    let project = "Example App";
    let original = "NEW=disposable-one\nHUMAN_KEY=disposable-two\n";
    fs::write(&file, original).unwrap();
    let preview = env.admin(&["import", project, &file, "--dry-run"]).json();
    let digest = preview["digest"].as_str().unwrap();
    let save = ["import", project, &file, "--expect", digest];
    let vault = env.data.join("vault.enc");
    let before = fs::read(&vault).unwrap();
    for changed in [
        original.replace("disposable-one", "disposable-other"),
        format!("{original}PLANTED=disposable-extra\n"),
        format!("{original}# comment only\n"),
    ] {
        fs::write(&file, changed).unwrap();
        let refused = env.admin(&save);
        assert_ne!(refused.code, 0);
        assert!(refused.stderr.contains("--expect") && !refused.stderr.contains("disposable-"));
    }
    fs::write(&file, original).unwrap();
    assert_ne!(
        env.admin(&["import", "Other", &file, "--expect", digest])
            .code,
        0
    );
    assert_ne!(
        env.admin(&["import", project, &file, "--overwrite"]).code,
        0
    );
    assert!(fs::read(&vault).unwrap() == before);
    assert_eq!(env.admin(&save).json()["imported"], true);
    assert_ne!(env.admin(&save).code, 0);
    assert_ne!(
        env.admin(&["import", project, &file, "--overwrite", "HUMAN_KEY"])
            .code,
        0
    );
    let overwrite = env.admin(&["import", project, &file, "--overwrite", "HUMAN_KEY,NEW"]);
    assert_eq!(overwrite.json()["imported"], true);
}

#[test]
fn live_dotenv_import_previews_and_commits_one_value_free_batch() {
    let env = Env::with_vault();
    let file = env.path("work/.env.local");
    let args = ["import", "Example App", &file];
    let contents = "NEW=disposable-first\nHUMAN_KEY=disposable-next\nNEW=disposable-final\n";
    fs::write(&file, contents).unwrap();
    with_owner(&env, |handle| {
        assert_ne!(env.admin(&args).code, 0);
        env.admin(&["unlock"]).json();
        let refused = env.human(
            &[
                "--password-stdin",
                "import",
                "Example App",
                &file,
                "--overwrite",
                "HUMAN_KEY",
            ],
            "wrong\n",
        );
        assert_ne!(refused.code, 0);
        let preview = env.admin(&["import", "Example App", &file, "--dry-run"]);
        let save = env.admin(&args);
        assert_ne!(save.code, 0);
        assert!(save.stderr.contains("--overwrite"));
        assert!(serde_json::from_str::<Value>(&save.stdout).unwrap() == preview.json());
        assert_eq!(preview.json()["newKeys"], json!(["NEW"]));
        assert_eq!(preview.json()["overwrittenKeys"], json!(["HUMAN_KEY"]));
        handle.with_store(|s| {
            assert!(s.find_item("Example App", "NEW").unwrap().is_none());
            assert!(
                s.reveal("Example App", "HUMAN_KEY", "human")
                    .unwrap()
                    .value
                    .expose()
                    == VALUE
            );
        });
        for mismatch in ["OTHER", "HUMAN_KEY,NEW", "HUMAN_KEY,HUMAN_KEY", ""] {
            let result = env.admin(&["import", "Example App", &file, "--overwrite", mismatch]);
            assert_ne!(result.code, 0);
            assert!(result.stderr.contains("--overwrite"));
        }
        let after = env.admin(&["import", "Example App", &file, "--overwrite", "HUMAN_KEY"]);
        assert_eq!(after.json()["imported"], true);
        assert_eq!(after.json()["keys"], json!(["NEW", "HUMAN_KEY"]));
        assert!(after.stderr.contains("NEW") && after.stderr.contains("HUMAN_KEY"));
        for output in [refused, preview, save, after] {
            for text in [output.stdout, output.stderr] {
                assert!(!text.contains("disposable-") && !text.contains(VALUE));
            }
        }
        handle.with_store(|s| {
            assert!(
                s.reveal("Example App", "NEW", "human")
                    .unwrap()
                    .value
                    .expose()
                    == "disposable-final"
            );
            assert!(
                s.reveal("Example App", "HUMAN_KEY", "human")
                    .unwrap()
                    .value
                    .expose()
                    == "disposable-next"
            );
        });
        fs::write(&file, "GOOD=disposable-value\n__proto__=disposable-value\n").unwrap();
        let invalid = env.admin(&["import", "Not created", &file]);
        assert_ne!(invalid.code, 0);
        assert!(!invalid.stderr.contains("disposable-") && !invalid.stdout.contains("disposable-"));
        assert!(handle
            .with_store(|s| s.find_project("Not created"))
            .unwrap()
            .is_none());
        // At the file limit, JSON escaping can take the wire body over 1 MiB.
        let mut large = String::from("ONLY=disposable-value\n#");
        large.push_str(&"\\".repeat(vaultos_core::env::MAX_ENV_BYTES as usize - large.len()));
        fs::write(&file, &large).unwrap();
        let preview = env.admin(&["import", "Created", &file, "--dry-run"]).json();
        assert_ne!(env.admin(&["import", "Created", &file]).code, 0);
        let created = env
            .admin(&[
                "import",
                "Created",
                &file,
                "--expect",
                preview["digest"].as_str().unwrap(),
            ])
            .json();
        assert_eq!(created["createdProject"], true);
        assert_eq!(created["newKeys"], json!(["ONLY"]));
        large.push('x');
        fs::write(&file, &large).unwrap();
        assert_ne!(env.admin(&args).code, 0);
        let link = env.path("work/symlink");
        symlink(&file, &link).unwrap();
        assert_ne!(env.admin(&["import", "Ignored", &link]).code, 0);
        assert!(handle.is_unlocked());
    });
    assert_eq!(
        actions(&env.data, PW)
            .iter()
            .filter(|a| *a == "import")
            .count(),
        2
    );
    assert!(!fs::read_to_string(env.data.join("audit-v4.log"))
        .unwrap()
        .contains("disposable-"));
    assert_eq!(env.admin(&["keys", "Created"]).json()[0]["key"], "ONLY");
}

#[test]
fn pending_review_with_a_live_owner_rechecks_all_and_reports_stale_ids() {
    let env = fixture();
    with_owner(&env, |handle| {
        env.admin(&["unlock"]).json();
        env.admin(&["project", "create", "Other"]).json();
        let add = |p: &str, key: &str| {
            handle
                .with_store(|s| {
                    s.set_item(
                        p,
                        &vaultos_core::Fields {
                            key: key.to_owned(),
                            value: Some(VALUE.into()),
                            ..Default::default()
                        },
                        "agent:review-test",
                    )
                })
                .unwrap();
        };
        add("Example App", "ONE");
        add("Other", "TWO");
        add("Other", "THREE");
        let listed = env.admin(&["pending"]);
        assert!(!listed.stdout.contains(VALUE));
        let rows = listed.json();
        let ids: Vec<_> = rows["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), 3);
        for action in ["approve", "decline", "deny"] {
            assert_eq!(env.admin(&["pending", action, "--all"]).code, 2);
            assert_eq!(env.admin(&["pending", action, ids[0], ids[0]]).code, 2);
        }
        let cancel = interactive(&env, &["pending", "approve", "--all"], "", |review| {
            assert!(review.contains("Approve these 3"));
            assert!(!review.contains(VALUE));
        });
        assert_ne!(cancel.code, 0);
        assert_eq!(env.admin(&["pending"]).json(), rows);

        let partial = interactive(&env, &["pending", "approve", "--all"], "yes", |review| {
            assert!(review.contains("ONE") && review.contains("TWO") && review.contains("THREE"));
            add("Example App", "ONE");
            add("Other", "LATE");
        });
        assert_ne!(partial.code, 0);
        assert!(partial.stderr.contains("changed"));
        let out: Value = serde_json::from_str(&partial.stdout).unwrap();
        assert_eq!(out["decided"].as_array().unwrap().len(), 2);
        assert_eq!(out["stale"], json!([ids[0]]));
        let pending = env.admin(&["pending", "list"]).json();
        assert_eq!(pending.as_array().unwrap().len(), 2);
        let decline = env.admin(&[
            "pending",
            "decline",
            ids[0],
            pending[1]["id"].as_str().unwrap(),
        ]);
        assert_ne!(decline.code, 0);
        assert!(!decline.stdout.contains(VALUE) && !decline.stderr.contains(VALUE));
        let out: Value = serde_json::from_str(&decline.stdout).unwrap();
        assert_eq!(out["decided"][0]["key"], "LATE");
        assert_eq!(out["stale"], json!([ids[0]]));
        let last = interactive(
            &env,
            &["pending", "deny", "--all", "--project", "Example App"],
            "y",
            |review| {
                assert!(review.contains("Decline these 1") && review.contains("Trash"));
            },
        );
        assert_eq!(last.json()["decided"][0]["key"], "ONE");
        assert_eq!(env.admin(&["pending", "list"]).json(), json!([]));
    });
}
