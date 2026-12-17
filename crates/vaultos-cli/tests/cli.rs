//! `vaultos` and `vaultos-agent` as a human and an agent would run them: separate
//! processes, passwords on stdin, a real daemon over its socket. Synthetic vaults,
//! passwords and values only; every test uses its own data directory.

#![allow(clippy::unwrap_used, reason = "test")]

#[path = "support/terminal.rs"]
mod terminal;

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use vaultos_client::Client;
use vaultos_core::agents::Wildcards;
use vaultos_core::{Fields, KdfParams, SecretString, Store};
use vaultos_daemon::server::{run, Config};

const PW: &str = "synthetic-cli-password";
const VALUE: &str = "synthetic-human-value";

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn json(&self) -> Value {
        assert_eq!(self.code, 0, "{}", self.stderr);
        serde_json::from_str(&self.stdout).unwrap()
    }

    fn missing_keys(&self) {
        assert_eq!(self.code, 1);
        assert!(self.stdout.is_empty());
        assert!(self.stderr.contains("ABSENT_A") && self.stderr.contains("ABSENT_B"));
        assert!(!self.stderr.contains(VALUE) && !self.stderr.contains(PW));
    }
}

struct Env {
    _dir: tempfile::TempDir,
    root: PathBuf,
    data: PathBuf,
    work: PathBuf,
}

impl Env {
    fn new() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let data = root.join("data");
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        Env {
            _dir: dir,
            root,
            data,
            work,
        }
    }

    /// A vault with one project and one human key, at the fast KDF floor.
    fn with_vault() -> Env {
        let env = Env::new();
        let mut store = Store::new(&env.data).unwrap();
        store
            .create(&SecretString::new(PW), None, KdfParams::FLOOR)
            .unwrap();
        store.create_project("Example App", "human").unwrap();
        store
            .set_item(
                "Example App",
                &Fields {
                    key: "HUMAN_KEY".into(),
                    value: Some(SecretString::new(VALUE)),
                    ..Default::default()
                },
                "human",
            )
            .unwrap();
        env
    }

    fn run(&self, bin: &str, args: &[&str], stdin: &str, vars: &[(&str, &str)]) -> Out {
        let mut cmd = Command::new(bin);
        cmd.args(args)
            .current_dir(&self.work)
            .env("HOME", &self.root)
            .env("XDG_CONFIG_HOME", self.root.join(".config"))
            .env("VAULTOS_DATA_DIR", &self.data)
            .env_remove("VAULTOS_SYNC_REPO")
            .env_remove("VAULTOS_AGENT_TOKEN")
            .env_remove("VAULTOS_AGENT_TOKEN_FILE")
            .env_remove("VAULTOS_AGENT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.envs(vars.iter().copied());
        let mut child = cmd.spawn().unwrap();
        // A command that does not read stdin may have exited already; its result tells.
        let written = child.stdin.take().unwrap().write_all(stdin.as_bytes());
        if let Err(e) = written {
            assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
        }
        let out = child.wait_with_output().unwrap();
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8(out.stdout).unwrap(),
            stderr: String::from_utf8(out.stderr).unwrap(),
        }
    }

    fn human(&self, args: &[&str], stdin: &str) -> Out {
        self.run(env!("CARGO_BIN_EXE_vaultos"), args, stdin, &[])
    }

    fn admin(&self, args: &[&str]) -> Out {
        let mut all = vec!["--password-stdin"];
        all.extend_from_slice(args);
        self.human(&all, &format!("{PW}\n"))
    }

    fn agent(&self, args: &[&str], stdin: &str, token: &str) -> Out {
        self.run(
            env!("CARGO_BIN_EXE_vaultos-agent"),
            args,
            stdin,
            &[("VAULTOS_AGENT_TOKEN", token)],
        )
    }

    fn path(&self, rel: &str) -> String {
        self.root.join(rel).to_string_lossy().into_owned()
    }
}

fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn actions(data: &Path, password: &str) -> Vec<String> {
    let mut s = Store::new(data).unwrap();
    s.unlock(&SecretString::new(password), None).unwrap();
    let (_, entries) = s.verify_audit().unwrap();
    entries.into_iter().map(|e| e.action).collect()
}

#[test]
fn admin_commands_work_on_a_vault_this_process_owns() {
    let env = Env::with_vault();
    let work = env.work.to_string_lossy().into_owned();
    let token_file = env.path("tokens/cli.token");

    let enrolled = env
        .admin(&[
            "agents",
            "enroll",
            "CLI Agent",
            "--token-file",
            &token_file,
            "--scopes",
            "read,inject,add",
            "--projects",
            "Example App",
            "--roots",
            &work,
        ])
        .json();
    assert_eq!(enrolled["name"], "CLI Agent");
    assert_eq!(enrolled["reissued"], false);
    assert_eq!(enrolled["scopes"], json!(["read", "inject", "add"]));
    assert_eq!(mode(Path::new(&token_file)), 0o600);
    assert_eq!(mode(&env.root.join("tokens")), 0o700);
    let first = std::fs::read_to_string(&token_file).unwrap();
    assert_eq!(first.trim_end().len(), 64);
    assert!(!enrolled.to_string().contains(first.trim_end()));

    let granted = env
        .admin(&["agents", "grant", "cli agent", "--scopes", "read"])
        .json();
    assert_eq!(granted["scopes"], json!(["read"]));
    assert_eq!(granted["roots"], json!([work]), "unmentioned grants stay");
    assert_eq!(granted["projectNames"], json!(["Example App"]));
    let commands = env
        .admin(&[
            "agents",
            "grant",
            "cli agent",
            "--run-command",
            "npm  test",
            "--run-command",
            "cargo test",
        ])
        .json();
    assert_eq!(commands["runCommands"], json!(["npm test", "cargo test"]));
    let cleared = env.admin(&["agents", "grant", "cli agent", "--no-run-commands"]);
    assert_eq!(cleared.json()["runCommands"], json!([]));
    let reissued = env
        .admin(&["agents", "enroll", "CLI Agent", "--token-file", &token_file])
        .json();
    assert_eq!(reissued["reissued"], true);
    assert_ne!(std::fs::read_to_string(&token_file).unwrap(), first);
    let both = env.admin(&[
        "agents",
        "grant",
        "CLI Agent",
        "--all-projects",
        "--projects",
        "Example App",
    ]);
    assert_eq!(both.code, 2);
    assert!(both.stderr.contains("Use either --all-projects"));
    assert_eq!(env.admin(&["agents", "list"]).json()[0]["revoked"], false);

    assert_eq!(env.admin(&["pending", "list"]).json(), json!([]));
    assert_eq!(env.admin(&["pending", "approve"]).code, 2);
    let relay = env.path("tokens/relay.token");
    assert_eq!(
        env.admin(&["approver", "set", "--token-file", &relay])
            .json()["approverConfigured"],
        true
    );
    assert_eq!(mode(Path::new(&relay)), 0o600);
    assert_eq!(
        env.admin(&["approver", "status"]).json()["approverConfigured"],
        true
    );
    assert_eq!(
        env.admin(&["approver", "clear"]).json()["approverConfigured"],
        false
    );

    let keys = env.admin(&["keys", "Example App"]);
    assert_eq!(keys.json()[0]["key"], "HUMAN_KEY");
    assert!(!keys.stdout.contains(VALUE));
    let target = env.work.join("app.env");
    let injected = env.admin(&["inject", "Example App", target.to_str().unwrap()]);
    assert_eq!(injected.json()["count"], 1);
    assert!(!injected.stdout.contains(VALUE));
    assert_eq!(
        std::fs::read_to_string(&target).unwrap(),
        format!("HUMAN_KEY='{VALUE}'\n")
    );
    assert_eq!(env.admin(&["inject", "Example App", "rel.env"]).code, 2);

    let backup = env.root.join("backup");
    let b = env.human(&["backup", backup.to_str().unwrap()], "");
    assert_eq!(b.code, 0, "{}", b.stderr);
    assert_eq!(
        std::fs::read(backup.join("vault.enc")).unwrap(),
        std::fs::read(env.data.join("vault.enc")).unwrap()
    );
    assert_eq!(
        std::fs::read(backup.join("audit-v4.log")).unwrap(),
        std::fs::read(env.data.join("audit-v4.log")).unwrap()
    );

    // A relative sync checkout would differ by working directory, so it is refused.
    let relative = env.run(
        env!("CARGO_BIN_EXE_vaultos"),
        &["sync", "status"],
        "",
        &[("VAULTOS_SYNC_REPO", "relative/checkout")],
    );
    assert_ne!(relative.code, 0);
    assert!(
        relative.stderr.contains("must be an absolute path"),
        "{}",
        relative.stderr
    );

    let wrong = env.human(
        &["--password-stdin", "projects"],
        "synthetic-wrong-password\n",
    );
    assert_eq!(wrong.code, 1);
    assert!(wrong.stderr.contains("password or Secret Key is wrong"));

    let next = "synthetic-cli-password-2";
    let same = env.human(
        &["--password-stdin", "rotate-password"],
        &format!("{PW}\n{PW}\n"),
    );
    assert!(same.stderr.contains("must differ"));
    let rotated = env.human(
        &["--password-stdin", "rotate-password"],
        &format!("{PW}\n{next}\n"),
    );
    assert_eq!(rotated.json()["ok"], true);
    assert_eq!(env.admin(&["projects"]).code, 1, "the old password fails");
    let revoked = env.human(
        &["--password-stdin", "agents", "revoke", "CLI Agent"],
        &format!("{next}\n"),
    );
    assert_eq!(revoked.json()["revoked"], true);

    let log = actions(&env.data, next);
    for a in [
        "enrol_agent",
        "grant_agent",
        "reissue_agent",
        "rotate_master_password",
        "revoke_agent",
    ] {
        assert!(log.iter().any(|x| x == a), "{a} is audited: {log:?}");
    }
}

#[test]
fn grant_edits_preserve_other_projects_and_reject_ambiguous_changes() {
    let env = Env::with_vault();
    let first = env
        .admin(&["agents", "enroll", "worker", "--projects", "Example App"])
        .json();
    let api = env.admin(&["project", "create", "API"]).json();
    let web = env.admin(&["project", "create", "Web"]).json();
    let grant = |flags: &[&str]| {
        let mut args = vec!["agents", "grant", "worker"];
        args.extend_from_slice(flags);
        env.admin(&args)
    };
    let id = api["id"].as_str().unwrap();
    let added = grant(&[
        "--add-project",
        "api",
        "--add-project",
        "Web",
        "--add-project",
        id,
    ])
    .json();
    assert_eq!(
        added["projects"],
        json!([first["projects"][0], id, web["id"]])
    );
    assert_eq!(added["projectNames"], json!(["Example App", "API", "Web"]));
    for conflicts in [
        &["--projects", "Web", "--add-project", "API"][..],
        &["--no-projects", "--remove-project", "API"],
        &["--all-projects", "--add-project", "Web"],
    ] {
        assert_eq!(grant(conflicts).code, 2);
    }
    assert_eq!(
        grant(&["--add-project", "api", "--remove-project", id]).code,
        1
    );
    assert_eq!(
        grant(&["--remove-project", "Web", "--add-project", "Unknown"]).code,
        1
    );
    assert_eq!(
        grant(&["--scopes", "read"]).json()["projects"],
        added["projects"]
    );
    let edited = grant(&["--remove-project", "Example App", "--remove-project", id]).json();
    assert_eq!(edited["projectNames"], json!(["Web"]));
    let replaced = grant(&["--projects", "Web,API"]).json();
    assert_eq!(replaced["projects"], json!([web["id"], id]));
    assert_eq!(replaced["projectNames"], json!(["Web", "API"]));
    let all = grant(&["--all-projects"]).json();
    assert_eq!(all["allProjects"], true);
    assert_eq!(all["projectNames"], added["projectNames"]);
    assert_eq!(grant(&["--remove-project", "API"]).code, 1);
    assert_eq!(grant(&["--no-projects"]).json()["projectNames"], json!([]));
}

#[test]
fn the_daemon_serves_the_agent_cli() {
    let env = Env::with_vault();
    let issued = {
        let mut store = Store::new(&env.data).unwrap();
        store.unlock(&SecretString::new(PW), None).unwrap();
        let scopes = ["read", "inject", "add", "run"].map(str::to_owned);
        let issued = store
            .enrol_agent(
                "Shell Agent",
                Some(&scopes),
                &["Example App".to_owned()],
                &[env.work.to_string_lossy().into_owned()],
                Wildcards::default(),
            )
            .unwrap();
        store
            .set_agent_run_commands(&issued.id, &["/bin/sh -c".to_owned()])
            .unwrap();
        issued
    };
    let token = issued.token.expose().to_owned();
    let cfg = Config {
        data_dir: env.data.clone(),
        idle_lock: None,
        wait_for_owner: false,
        sync_repo: None,
        confirm: None,
    };
    let daemon = std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(cfg))
    });
    let owner = Client::with_token(env.data.clone(), None);
    let deadline = Instant::now() + Duration::from_secs(10);
    while owner.live(Duration::from_millis(500)).is_none() {
        assert!(Instant::now() < deadline, "the daemon did not start");
        std::thread::sleep(Duration::from_millis(50));
    }

    let check = || env.human(&["status", "--check"], "").code;
    assert_eq!(check(), 4);
    let status = env.human(&["status"], "").json();
    assert_eq!(
        (
            &status["running"],
            &status["unlocked"],
            &status["fileVersion"]
        ),
        (&json!(true), &json!(false), &json!(4))
    );
    // The owner's status carries autosync's full fields; an agent's has none of them.
    assert!(
        status["sync"].get("intervalSeconds").is_some(),
        "{}",
        status["sync"]
    );
    let locked = env.admin(&["projects"]);
    assert_eq!(locked.code, 4);
    assert!(locked.stderr.contains("locked"), "{}", locked.stderr);
    assert_eq!(env.agent(&["whoami"], "", &token).code, 4, "locked");
    assert_eq!(env.admin(&["unlock"]).json()["locked"], false);
    let off = env.human(&["status", "--check"], "");
    assert_eq!(off.code, 5);
    assert!(off.stderr.contains("sync is off") && off.stdout.is_empty());
    let summary = |running| {
        json!({
            "running": running, "unlocked": running, "autoSyncEnabled": false,
            "lastSyncAt": null, "lastSyncError": null, "version": env!("CARGO_PKG_VERSION"),
        })
    };
    assert_eq!(env.human(&["status", "--json"], "").json(), summary(true));
    let checked = env.human(&["status", "--json", "--check"], "");
    assert_eq!(checked.code, 5);
    assert_eq!(
        serde_json::from_str::<Value>(&checked.stdout).unwrap(),
        summary(true)
    );
    assert!(checked.stderr.is_empty());

    assert_eq!(
        env.agent(&["whoami"], "", &token).json()["name"],
        "Shell Agent"
    );
    let agent_status = env.agent(&["status"], "", &token).json();
    assert!(
        agent_status["sync"].get("intervalSeconds").is_none(),
        "{agent_status}"
    );
    let keys = env.agent(&["keys", "Example App"], "", &token);
    assert_eq!(keys.json()[0]["key"], "HUMAN_KEY");
    assert!(!keys.stdout.contains(VALUE));
    let added = env
        .agent(
            &[
                "add",
                "Example App",
                "AGENT_KEY",
                "--note",
                "synthetic note",
            ],
            "synthetic-agent-value\n",
            &token,
        )
        .json();
    assert_eq!(
        added,
        json!({"project": "Example App", "stored": "AGENT_KEY", "owner": issued.reference, "injectApproved": false})
    );
    let keys = "ABSENT_B,HUMAN_KEY,ABSENT_A,AGENT_KEY";
    for command in [&["exec"][..], &["run"], &["job", "start"]] {
        let mut args = command.to_vec();
        args.extend([
            "Example App",
            "--keys",
            keys,
            "--",
            "/bin/sh",
            "-c",
            "touch ran",
        ]);
        env.agent(&args, "", &token).missing_keys();
    }
    assert_eq!(env.agent(&["job", "list"], "", &token).json(), json!([]));
    assert!(!env.work.join("ran").exists());
    assert!(!env.root.join("data-secrets").exists());
    let target = env.work.join("existing.env");
    std::fs::write(&target, "untouched").unwrap();
    for output in ["existing.env", "--temp"] {
        let result = env.agent(
            &["inject", "Example App", output, "--keys", keys],
            "",
            &token,
        );
        result.missing_keys();
        assert!(result.stderr.contains("AGENT_KEY"));
        assert!(!result.stderr.contains("synthetic-agent-value"));
    }
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    // A value passed as an argument is refused and never echoed.
    for args in [
        &["add", "Example App", "K2", "synthetic-leaked-value"][..],
        &["add", "Example App", "K2", "--value=synthetic-leaked-value"][..],
    ] {
        let leaked = env.agent(args, "", &token);
        assert_eq!(leaked.code, 2);
        assert!(!leaked.stderr.contains("synthetic-leaked-value"));
        assert!(!leaked.stdout.contains("synthetic-leaked-value"));
    }
    let injected = env
        .agent(&["inject", "Example App", "rel/.env"], "", &token)
        .json();
    assert_eq!(injected["wrote"], 1);
    assert_eq!(injected["heldForApproval"], json!(["AGENT_KEY"]));
    assert_eq!(
        injected["file"],
        json!(env.work.join("rel/.env").to_string_lossy())
    );
    let waiting = env.agent(&["pending"], "", &token).json();
    assert_eq!(waiting[0]["key"], "AGENT_KEY");
    assert!(waiting[0].get("id").is_none());
    let ran = env.agent(
        &[
            "run",
            "Example App",
            "--",
            "/bin/sh",
            "-c",
            r#"printf %s "$HUMAN_KEY"; exit 5"#,
        ],
        "",
        &token,
    );
    assert_eq!(
        (ran.code, ran.stdout.as_str()),
        (5, "<concealed by VaultOS>")
    );
    assert!(
        ran.stderr.contains("AGENT_KEY"),
        "held keys are named: {}",
        ran.stderr
    );
    let refused = env.agent(&["run", "Example App", "--", "/bin/echo", "x"], "", &token);
    assert_eq!(refused.code, 1);
    assert!(
        refused.stderr.contains("not one the human allowed"),
        "{}",
        refused.stderr
    );
    let invalid = env.agent(
        &[
            "run",
            "Example App",
            "--timeout-seconds",
            "601",
            "--",
            "/bin/sh",
            "-c",
            "true",
        ],
        "",
        &token,
    );
    assert_eq!(invalid.code, 2);
    // Separate CLI processes can follow a job. The human uses the authenticated
    // admin path and can stop it without the agent's token.
    let start = env
        .agent(
            &[
                "job",
                "start",
                "Example App",
                "--keys",
                "HUMAN_KEY",
                "--timeout-seconds",
                "7200",
                "--",
                "/bin/sh",
                "-c",
                r#"printf '%s' "$HUMAN_KEY"; sleep 30"#,
            ],
            "",
            &token,
        )
        .json();
    assert_eq!(start["timeoutSeconds"], 7200);
    assert_eq!(start["heldForApproval"], json!(["AGENT_KEY"]));
    let id = start["jobId"].as_str().expect("job id");
    assert_eq!(
        env.agent(&["job", "list"], "", &token).json()[0]["jobId"],
        id
    );
    assert_eq!(
        env.agent(&["job", "status", id], "", &token).json()["state"],
        "running"
    );
    assert_eq!(env.admin(&["job", "list"]).json()[0]["jobId"], id);
    let deadline = Instant::now() + Duration::from_secs(10);
    let logs = loop {
        let page = env
            .agent(&["job", "logs", id, "--offset", "0"], "", &token)
            .json();
        if page["nextOffset"] != 0 {
            break page;
        }
        assert!(Instant::now() < deadline, "job output was not ready");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(logs["output"] == "<concealed by VaultOS>");
    assert!(env.admin(&["job", "logs", id]).json()["output"] == logs["output"]);
    let next = logs["nextOffset"].to_string();
    assert!(
        env.agent(&["job", "logs", id, "--offset", &next], "", &token)
            .json()["output"]
            == ""
    );
    assert_eq!(
        env.admin(&["job", "stop", id]).json()["stopReason"],
        "owner"
    );
    assert_eq!(
        env.agent(&["job", "stop", id], "", &token).json()["stopReason"],
        "owner"
    );
    let found = env.agent(&["search", "human"], "", &token).json();
    assert_eq!(found.as_array().unwrap().len(), 1);
    let sync = env.agent(&["sync"], "", &token);
    assert_eq!(sync.code, 1);
    assert!(sync.stderr.contains("Sync is an owner action"));

    let review = env.admin(&["pending"]).json();
    let id = review["keys"][0]["id"].as_str().unwrap();
    assert_eq!(env.human(&["lock"], "").json()["locked"], true);
    // Admin commands can stop the daemon first when asked to. The reviewed
    // version must still identify the same key after the change of owner.
    let approved = env.admin(&["--stop-backend", "pending", "approve", id]);
    assert_eq!(approved.json()["decided"][0]["key"], "AGENT_KEY");
    daemon.join().unwrap().unwrap();

    assert_eq!(check(), 3);
    assert_eq!(env.human(&["status", "--json"], "").json(), summary(false));
    let down = env.agent(&["status"], "", &token).json();
    assert_eq!(down["running"], false);
    assert_eq!(env.agent(&["whoami"], "", &token).code, 3);
    let no_token = env.run(env!("CARGO_BIN_EXE_vaultos-agent"), &["whoami"], "", &[]);
    assert_eq!(no_token.code, 5);
}

#[test]
fn the_human_adds_and_imports_keys_without_values_in_arguments_or_output() {
    let env = Env::with_vault();
    let added = env.human(
        &[
            "--password-stdin",
            "add",
            "New Project",
            "NEW_KEY",
            "--note",
            "synthetic note",
        ],
        &format!("{PW}\nsynthetic-added-value\n"),
    );
    assert!(!added.stdout.contains("synthetic-added-value"));
    let added = added.json();
    assert_eq!(
        (&added["stored"], &added["createdProject"]),
        (&json!("NEW_KEY"), &json!(true))
    );
    let refused = env.admin(&["add", "Example App", "K", "synthetic-argument-value"]);
    assert_eq!(refused.code, 2);
    assert!(!refused.stderr.contains("synthetic-argument-value"));
    let empty = env.human(
        &["--password-stdin", "add", "Example App", "K"],
        &format!("{PW}\n"),
    );
    assert_eq!(empty.code, 2, "{}", empty.stderr);

    let file = env.work.join("import.env");
    std::fs::write(&file, "A_KEY=synthetic-a\nB_KEY=synthetic-b\n").unwrap();
    let file = file.to_string_lossy().into_owned();
    let preview = env.admin(&["import", "Imported", &file, "--dry-run"]);
    let review = preview.json();
    assert_eq!(review["newKeys"], json!(["A_KEY", "B_KEY"]));
    assert_eq!(review["imported"], false);
    let digest = review["digest"].as_str().unwrap();
    let imported = env.admin(&["import", "Imported", &file, "--expect", digest]);
    for output in [
        &preview.stdout,
        &preview.stderr,
        &imported.stdout,
        &imported.stderr,
    ] {
        assert!(!output.contains("synthetic-a") && !output.contains("synthetic-b"));
    }
    let imported = imported.json();
    assert_eq!(imported["keys"], json!(["A_KEY", "B_KEY"]));
    assert_eq!(imported["createdProject"], true);
    assert_eq!(env.admin(&["import", "Imported", "import.env"]).code, 2);

    let mut s = Store::new(&env.data).unwrap();
    s.unlock(&SecretString::new(PW), None).unwrap();
    let mut value = |p: &str, k: &str| s.reveal(p, k, "human").unwrap().value.expose().to_owned();
    assert_eq!(value("New Project", "NEW_KEY"), "synthetic-added-value");
    assert_eq!(value("Imported", "B_KEY"), "synthetic-b");
    drop(s);
    assert!(actions(&env.data, PW).iter().any(|a| a == "import"));
}

#[test]
fn generates_imports_other_managers_and_prints_one_time_codes() {
    let env = Env::with_vault();
    let pin = env.human(&["generate", "--pin", "--length", "8"], "");
    assert_eq!(pin.code, 0, "{}", pin.stderr);
    let pin = pin.stdout.trim();
    assert!(pin.len() == 8 && pin.bytes().all(|b| b.is_ascii_digit()));
    // Some EFF words contain the separator. Check that the phrase can be
    // parsed as exactly four dictionary entries without printing the result.
    fn has_words(text: &str, count: usize) -> bool {
        let list = vaultos_core::generator::words();
        if count == 1 {
            return list.contains(&text);
        }
        text.match_indices('-')
            .any(|(i, _)| list.contains(&&text[..i]) && has_words(&text[i + 1..], count - 1))
    }
    assert!(has_words("drop-down-felt-tip-t-shirt-yo-yo", 4));
    assert!(!has_words("abacus-abacus-abacus-abacus-abacus", 4));
    let words = env.human(&["generate", "--words", "4"], "");
    assert_eq!(words.code, 0, "{}", words.stderr);
    assert!(has_words(words.stdout.trim(), 4));
    assert_eq!(env.human(&["generate", "--length", "4"], "").code, 1);

    let file = env.work.join("export.csv");
    std::fs::write(
        &file,
        "title,username,password,url,otpauth\nSynthetic Site,synthetic-user,synthetic-imported-password,https://example.com,otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP\n",
    )
    .unwrap();
    let file = file.to_string_lossy().into_owned();
    let imported = env.admin(&["import-items", "Imported", &file]);
    assert!(!imported.stdout.contains("synthetic-imported-password"));
    let imported = imported.json();
    assert_eq!(imported["imported"], 1, "{imported}");
    let code = env.admin(&["otp", "Imported", "Synthetic Site"]);
    assert_eq!(code.code, 0, "{}", code.stderr);
    let code = code.stdout.trim();
    assert!(code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(env.admin(&["otp", "Example App", "HUMAN_KEY"]).code, 1);
    assert_eq!(
        env.admin(&["import-items", "Imported", "export.csv"]).code,
        2
    );
}

#[test]
fn init_secret_keys_and_upgrade() {
    let env = Env::new();
    let kit = env.path("kit/secret-key.txt");
    let created = env
        .human(
            &["--password-stdin", "init", "--new-secret-key-file", &kit],
            &format!("{PW}\n"),
        )
        .json();
    assert_eq!(created["created"], true);
    let key = std::fs::read_to_string(&kit).unwrap();
    assert!(key.starts_with("VK1-"));
    assert_eq!(mode(Path::new(&kit)), 0o600);
    assert!(!created.to_string().contains(key.trim_end()));
    assert!(env.admin(&["init"]).stderr.contains("already exists"));

    let missing = env.admin(&["projects"]);
    assert_eq!(missing.code, 2);
    assert!(missing.stderr.contains("--secret-key-file"));
    assert_eq!(
        env.admin(&["--secret-key-file", &kit, "projects"]).json(),
        json!([])
    );

    let next = env.path("kit/secret-key-2.txt");
    let replaced = env.admin(&[
        "--secret-key-file",
        &kit,
        "secret-key",
        "set",
        "--new-secret-key-file",
        &next,
    ]);
    assert_eq!(replaced.json()["ok"], true);
    assert_eq!(
        env.admin(&["--secret-key-file", &kit, "projects"]).code,
        1,
        "the old Secret Key no longer opens the vault"
    );
    let taken = env.admin(&[
        "--secret-key-file",
        &next,
        "secret-key",
        "set",
        "--new-secret-key-file",
        &kit,
    ]);
    assert!(taken.stderr.contains("already exists"), "{}", taken.stderr);
    // The Emergency Kit: a new private PDF with the current key, never over another file.
    let pdf = env.path("kit/emergency-kit.pdf");
    let saved = env.admin(&["--secret-key-file", &next, "secret-key", "kit", &pdf]);
    assert_eq!(saved.json()["ok"], true);
    let bytes = std::fs::read(&pdf).unwrap();
    let next_key = std::fs::read_to_string(&next).unwrap();
    assert!(bytes.starts_with(b"%PDF-1.4\n"));
    assert!(bytes
        .windows(next_key.trim_end().len())
        .any(|w| w == next_key.trim_end().as_bytes()));
    assert_eq!(mode(Path::new(&pdf)), 0o600);
    assert!(!saved.stdout.contains(next_key.trim_end()));
    let again = env.admin(&["--secret-key-file", &next, "secret-key", "kit", &pdf]);
    assert!(again.stderr.contains("already exists"), "{}", again.stderr);
    assert_eq!(
        env.admin(&["--secret-key-file", &next, "secret-key", "remove"])
            .json()["secretKey"],
        false
    );
    assert_eq!(env.admin(&["projects"]).json(), json!([]));
    let none = env.admin(&["secret-key", "kit", &env.path("kit/none.pdf")]);
    assert!(
        none.stderr.contains("does not use a Secret Key"),
        "{}",
        none.stderr
    );

    // A v3 vault from the JavaScript app.
    let old = Env::new();
    std::fs::create_dir_all(&old.data).unwrap();
    std::fs::write(
        old.data.join("vault.enc"),
        include_str!("../../vaultos-core/tests/fixtures/v3-vault.json").trim_end(),
    )
    .unwrap();
    let fixture = "synthetic-fixture-password\n";
    let before = old.human(&["--password-stdin", "projects"], fixture);
    assert!(
        before.stderr.contains("Upgrade it first"),
        "{}",
        before.stderr
    );
    let upgraded = old.human(&["--password-stdin", "upgrade"], fixture).json();
    assert_eq!(
        (&upgraded["projects"], &upgraded["items"]),
        (&json!(2), &json!(4))
    );
    assert!(Path::new(upgraded["backup"].as_str().unwrap()).is_file());
    let projects = old.human(&["--password-stdin", "projects"], fixture).json();
    assert_eq!(projects.as_array().unwrap().len(), 2);
}

#[test]
fn sync_commands_enrol_report_and_refuse_without_printing_values() {
    let env = Env::with_vault();
    let id = env.admin(&["sync", "init", "Laptop"]).json();
    assert_eq!(id["label"], "Laptop");
    assert!(id["agePublicKey"].as_str().unwrap().starts_with("age1"));
    let me = env.admin(&["sync", "identity"]).json();
    assert_eq!(me["id"], id["id"]);
    assert_eq!(me["fingerprint"].as_str().unwrap().len(), 64);

    let plan = env.admin(&["sync", "plan"]).json();
    assert_eq!(plan["added"], json!([]));

    // Without Git, a push stays on this machine and says so (exit 2).
    let push = env.admin(&["sync", "push"]);
    assert_eq!(push.code, 2, "{}", push.stderr);
    let pushed: Value = serde_json::from_str(&push.stdout).unwrap();
    assert_eq!(pushed["transport"], "none");
    assert_eq!(pushed["delivered"], false);
    let status = env.admin(&["sync", "status"]);
    assert_eq!(status.code, 2);
    assert!(status.stdout.contains("NO_GIT_REPO"));
    for out in [&push.stdout, &status.stdout] {
        assert!(!out.contains(VALUE) && !out.contains("HUMAN_KEY"));
    }

    let auto = env
        .admin(&["sync", "auto", "on", "--interval", "60"])
        .json();
    assert_eq!(
        auto["autoSync"],
        json!({ "enabled": true, "intervalSeconds": 60 })
    );
    assert_eq!(
        env.admin(&["sync", "auto", "on", "--interval", "5"]).code,
        2
    );

    let bad = env.root.join("peer.json");
    std::fs::write(
        &bad,
        br#"{"id":"0123456789abcdef","label":"Peer","agePublicKey":"age1nope","signingPublicKey":"AA=="}"#,
    )
    .unwrap();
    let trust = env.admin(&["sync", "trust", bad.to_str().unwrap(), "--code", "wrong"]);
    assert_eq!(trust.code, 1);
    assert!(
        trust.stderr.contains("Invalid peer identity"),
        "{}",
        trust.stderr
    );

    // `sync now` asks a running daemon; there is none.
    assert_eq!(env.human(&["sync", "now"], "").code, 3);

    let mut store = Store::new(&env.data).unwrap();
    store.unlock(&SecretString::new(PW), None).unwrap();
    let (_, entries) = store.verify_audit().unwrap();
    assert!(entries
        .iter()
        .any(|e| e.action == "sync_init" && e.detail == "Laptop"));
}

#[test]
fn explicit_human_keys_are_all_required_before_running_or_writing() {
    let env = Env::with_vault();
    let target = env.path("work/existing.env");
    std::fs::write(&target, "untouched").unwrap();
    std::fs::write(env.work.join("template"),
        "{{vault://Example App/ABSENT_A}} {{vault://Example App/HUMAN_KEY}} {{vault://Example App/ABSENT_B}}"
    ).unwrap();
    let keys = "HUMAN_KEY,ABSENT_A,ABSENT_B";
    env.admin(&["render", "template", "-o", &target])
        .missing_keys();
    env.admin(&["inject", "Example App", &target, "--keys", keys])
        .missing_keys();
    env.admin(&[
        "run",
        "--project",
        "Example App",
        "--keys",
        "ABSENT_B",
        "--keys",
        "HUMAN_KEY,ABSENT_A",
        "--",
        "/bin/sh",
        "-c",
        "touch ran",
    ])
    .missing_keys();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched");
    assert!(!env.work.join("ran").exists());
    assert_eq!(
        env.admin(&["inject", "Example App", &target, "--keys", "HUMAN_KEY"])
            .json()["count"],
        1
    );
    let empty = env.admin(&[
        "run",
        "--project",
        "Example App",
        "--keys",
        "",
        "--",
        "/bin/sh",
        "-c",
        r#"test -z "$HUMAN_KEY""#,
    ]);
    assert_eq!(empty.code, 0);
    for verb in ["show", "otp"] {
        let absent = env.admin(&[verb, "Example App", "ABSENT_A"]);
        assert_eq!(absent.code, 1);
        assert!(absent.stderr.contains("ABSENT_A"));
    }
}

#[test]
fn reads_renders_and_runs_with_the_vault_opened_here() {
    let env = Env::with_vault();
    let reference = "vault://Example App/HUMAN_KEY";
    let read = env.admin(&["read", reference]);
    assert_eq!(read.code, 0, "{}", read.stderr);
    assert_eq!(read.stdout, format!("{VALUE}\n"));
    assert_eq!(env.admin(&["read", "-n", reference]).stdout, VALUE);
    let missing = env.admin(&["read", "vault://Example App/NOPE"]);
    assert_eq!(missing.code, 1);
    assert!(
        missing.stderr.contains("was not found"),
        "{}",
        missing.stderr
    );

    std::fs::write(
        env.work.join("app.env.tpl"),
        "KEY={{ vault://Example%20App/HUMAN_KEY }}\nNAME={{ name }}\n",
    )
    .unwrap();
    let rendered = env
        .admin(&["render", "app.env.tpl", "-o", "app.env"])
        .json();
    assert_eq!(rendered["references"], 1);
    let out = env.work.join("app.env");
    assert_eq!(
        env.admin(&["render", "app.env.tpl", "-o", "missing/app.env"])
            .code,
        2
    );
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        format!("KEY={VALUE}\nNAME={{{{ name }}}}\n")
    );
    assert_eq!(mode(&out), 0o600);
    assert!(env.admin(&["render", "app.env.tpl"]).stdout.contains(VALUE));
    // A folder that leads into the data directory through a symlink is refused too.
    std::os::unix::fs::symlink(&env.data, env.work.join("into-data")).unwrap();
    let refused = env.admin(&["render", "app.env.tpl", "-o", "into-data/app.env"]);
    assert_eq!(refused.code, 2, "{}", refused.stderr);
    assert!(!env.data.join("app.env").exists());

    // The command gets the value; its output shows it masked.
    let script = r#"printf '%s|%s' "$HUMAN_KEY" "${#HUMAN_KEY}""#;
    let ran = env.admin(&[
        "run",
        "--project",
        "Example App",
        "--",
        "/bin/sh",
        "-c",
        script,
    ]);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    assert_eq!(
        ran.stdout,
        format!("<concealed by VaultOS>|{}", VALUE.len())
    );
    let by_ref = env.run(
        env!("CARGO_BIN_EXE_vaultos"),
        &[
            "--password-stdin",
            "run",
            "--no-masking",
            "--",
            "/bin/sh",
            "-c",
            r#"printf %s "$DB""#,
        ],
        &format!("{PW}\n"),
        &[("DB", reference)],
    );
    assert_eq!(by_ref.stdout, VALUE, "{}", by_ref.stderr);
    std::fs::write(
        env.work.join(".env"),
        format!("DB={reference}\nMODE=development\n"),
    )
    .unwrap();
    let from_file = env.admin(&[
        "run",
        "--env-file",
        ".env",
        "--",
        "/bin/sh",
        "-c",
        r#"printf '%s %s' "$DB" "$MODE"; exit 7"#,
    ]);
    assert_eq!(from_file.code, 7, "{}", from_file.stderr);
    assert_eq!(from_file.stdout, "<concealed by VaultOS> development");
    assert_eq!(env.admin(&["run", "--", "/bin/true"]).code, 2);
}

#[test]
fn asks_the_running_owner_to_confirm() {
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::{Arc, Mutex};
    use vaultos_daemon::server::Confirm;

    let env = Env::with_vault();
    // 0 confirms, 1 declines, 2 has no way to confirm (no Touch ID).
    let answer = Arc::new(AtomicU8::new(0));
    let reasons = Arc::new(Mutex::new(Vec::<String>::new()));
    let (a, r) = (answer.clone(), reasons.clone());
    let cfg = Config {
        data_dir: env.data.clone(),
        idle_lock: None,
        wait_for_owner: false,
        sync_repo: None,
        confirm: Some(Confirm(Arc::new(move |reason: &str| {
            r.lock().unwrap().push(reason.to_owned());
            match a.load(Ordering::SeqCst) {
                0 => Some(true),
                1 => Some(false),
                _ => None,
            }
        }))),
    };
    let daemon = std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(cfg))
    });
    let owner = Client::with_token(env.data.clone(), None);
    let deadline = Instant::now() + Duration::from_secs(10);
    while owner.live(Duration::from_millis(500)).is_none() {
        assert!(Instant::now() < deadline, "the daemon did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    let reference = "vault://Example App/HUMAN_KEY";
    assert_eq!(env.human(&["read", reference], "").code, 4, "locked");
    assert_eq!(env.admin(&["unlock"]).json()["locked"], false);

    let read = env.human(&["read", reference], "");
    assert_eq!(read.stdout, format!("{VALUE}\n"), "{}", read.stderr);
    env.admin(&[
        "run",
        "--project",
        "Example App",
        "--keys",
        "ABSENT_A,HUMAN_KEY,ABSENT_B",
        "--",
        "/bin/true",
    ])
    .missing_keys();
    let reason = reasons.lock().unwrap().last().cloned().unwrap();
    // VaultOS's own programs are undumpable on Linux, so their path cannot be read there.
    let to = if cfg!(target_os = "linux") {
        "to a program (pid "
    } else {
        "to /"
    };
    assert!(
        reason.starts_with(&format!("give 1 secret from Example App {to}")),
        "{reason}"
    );
    assert!(reason.ends_with("for “read”"), "{reason}");
    let ran = env.human(
        &[
            "run",
            "--project",
            "Example App",
            "--",
            "/bin/sh",
            "-c",
            r#"printf %s "$HUMAN_KEY""#,
        ],
        "",
    );
    assert_eq!(ran.stdout, "<concealed by VaultOS>", "{}", ran.stderr);

    answer.store(1, Ordering::SeqCst);
    let declined = env.human(&["read", reference], "");
    assert_eq!(declined.code, 1);
    assert!(
        declined.stderr.contains("not confirmed"),
        "{}",
        declined.stderr
    );
    assert!(declined.stdout.is_empty());

    // Without Touch ID the password confirms; a wrong one is refused.
    answer.store(2, Ordering::SeqCst);
    assert_eq!(env.admin(&["read", "-n", reference]).stdout, VALUE);
    let wrong = env.human(
        &["--password-stdin", "read", reference],
        "synthetic-wrong\n",
    );
    assert_eq!(wrong.code, 1);
    assert!(wrong.stdout.is_empty());
    let before = reasons.lock().unwrap().len();
    assert_eq!(env.admin(&["read", reference]).code, 0);
    assert_eq!(
        reasons.lock().unwrap().len(),
        before,
        "a password needs no sheet"
    );

    assert_eq!(env.human(&["stop"], "").code, 0);
    daemon.join().unwrap().unwrap();
}

#[test]
fn scans_folders_staged_changes_and_history_for_values() {
    let env = Env::with_vault();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=Synthetic",
                "-c",
                "user.email=synthetic@example.com",
            ])
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .current_dir(&env.work)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}");
    };
    let none = env.admin(&["scan"]);
    assert_eq!(none.code, 2);
    assert!(none.stderr.contains("--update-index"), "{}", none.stderr);

    std::fs::write(env.work.join("clean.txt"), "nothing to see\n").unwrap();
    let clean = env.admin(&["scan", "--update-index"]);
    assert_eq!(clean.code, 0, "{}", clean.stderr);
    assert_eq!(clean.json()["findings"], json!([]));
    let index = std::fs::read_to_string(env.data.join("leak-index.json")).unwrap();
    assert!(!index.contains(VALUE) && !index.contains("HUMAN_KEY"));
    assert_eq!(mode(&env.data.join("leak-index.json")), 0o600);

    git(&["init", "-q"]);
    std::fs::write(
        env.work.join("app.env"),
        format!("# config\nTOKEN={VALUE}\n"),
    )
    .unwrap();
    // The index works without the vault: no password is given here.
    let found = env.human(&["scan"], "");
    assert_eq!(found.code, 1, "{}", found.stderr);
    let report: Value = serde_json::from_str(&found.stdout).unwrap();
    let f = &report["findings"][0];
    assert!(f["path"].as_str().unwrap().ends_with("app.env"), "{report}");
    assert_eq!((&f["line"], &f["column"]), (&json!(2), &json!(7)));
    assert!(!found.stdout.contains(VALUE));
    let named = env.admin(&["scan", "--names", "app.env"]);
    let named: Value = serde_json::from_str(&named.stdout).unwrap();
    assert_eq!(
        named["findings"][0]["items"],
        json!([{ "project": "Example App", "item": "HUMAN_KEY", "field": "value" }])
    );

    git(&["add", "app.env"]);
    let staged = env.human(&["scan", "--staged"], "");
    assert_eq!(staged.code, 1);
    let staged: Value = serde_json::from_str(&staged.stdout).unwrap();
    assert_eq!(staged["findings"][0]["path"], "app.env");
    git(&["commit", "-qm", "add config"]);
    std::fs::write(env.work.join("app.env"), "# config\nTOKEN=\n").unwrap();
    git(&["commit", "-qam", "remove the value"]);
    assert_eq!(env.human(&["scan", "--staged"], "").code, 0);
    let history = env.human(&["scan", "--history"], "");
    assert_eq!(history.code, 1, "{}", history.stderr);
    let history: Value = serde_json::from_str(&history.stdout).unwrap();
    let f = &history["findings"][0];
    assert_eq!((&f["path"], &f["line"]), (&json!("app.env"), &json!(2)));
    assert_eq!(f["commit"].as_str().unwrap().len(), 40);

    // In the patch, an added line that starts with "++ " reads like a file header.
    std::fs::write(
        env.work.join("notes.md"),
        format!("++ heading\nTOKEN={VALUE}\n"),
    )
    .unwrap();
    git(&["add", "notes.md"]);
    git(&["commit", "-qm", "add notes"]);
    let history = env.human(&["scan", "--history"], "");
    let history: Value = serde_json::from_str(&history.stdout).unwrap();
    assert!(
        history["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "notes.md" && f["line"] == 2),
        "{history}"
    );
}

#[test]
fn live_enrollment_requires_review_and_saves_private_tokens() {
    use std::sync::{mpsc, Arc};
    use vaultos_daemon::enrollment::Review;
    use vaultos_daemon::server::run_embedded;

    let env = Env::with_vault();
    let cfg = Config {
        data_dir: env.data.clone(),
        idle_lock: None,
        wait_for_owner: false,
        sync_repo: None,
        confirm: None,
    };
    let (ready, handle) = mpsc::channel();
    let daemon = std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(run_embedded(cfg, |handle| ready.send(handle).unwrap()))
    });
    let handle = handle.recv_timeout(Duration::from_secs(5)).unwrap();
    let human = Client::with_token(env.data.clone(), None);
    human
        .owner("POST", "/unlock", Some(&json!({"password": PW})))
        .unwrap();

    let ask = |args: &[&str]| {
        env.run(
            env!("CARGO_BIN_EXE_vaultos-agent"),
            args,
            "",
            &[("VAULTOS_AGENT_TOKEN_FILE", "ignored-for-enrollment")],
        )
    };
    let no_desktop = ask(&["request-enroll", "codex"]);
    assert_eq!(no_desktop.code, 1);
    assert!(no_desktop.stderr.contains("Open and unlock VaultOS.app"));
    let default_file = env.data.join("agents/codex.token");
    assert!(!default_file.exists());

    let (reviewed, reviews) = mpsc::channel();
    handle.set_enrollment_review(
        Review(Arc::new(move |text, _| {
            reviewed.send(text.to_owned()).unwrap();
            Some(true)
        })),
        Duration::from_secs(5),
    );
    let work = env.path("work");
    let enrolled = ask(&[
        "request-enroll",
        "codex",
        "--scopes",
        "read",
        "--projects",
        "Example App",
        "--roots",
        &work,
    ]);
    assert_eq!(enrolled.json()["name"], "codex");
    assert_eq!(enrolled.json()["reissued"], false);
    assert!(enrolled.json().get("token").is_none());
    assert_eq!(mode(&default_file), 0o600);
    assert_eq!(mode(default_file.parent().unwrap()), 0o700);
    let first = vaultos_client::read_token_file(&default_file).unwrap();
    assert!(!enrolled.stdout.contains(first.expose()));
    assert!(!enrolled.stderr.contains(first.expose()));
    let review = reviews.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(review.contains("Agent: \"codex\""));
    assert!(review.contains("Projects: \"Example App\""));
    assert!(review.contains("Scopes: \"read\""));
    assert!(review.contains(&work));
    assert!(review.contains("Process ID: ") && !review.contains("Process ID: unavailable"));
    #[cfg(target_os = "macos")]
    assert!(review.contains("vaultos-agent"), "{review}");
    assert_eq!(
        env.agent(&["whoami"], "", first.expose()).json()["name"],
        "codex"
    );

    // The human CLI asks the same owner instead of prompting for the master password.
    let custom_file = env.path("tokens/cli.token");
    let reissue = env.human(
        &["agents", "enroll", "codex", "--token-file", &custom_file],
        "",
    );
    assert_eq!(reissue.json()["reissued"], true);
    assert_eq!(reissue.json()["scopes"], json!(["read"]));
    assert_eq!(mode(Path::new(&custom_file)), 0o600);
    let second = vaultos_client::read_token_file(Path::new(&custom_file)).unwrap();
    assert!(!reissue.stdout.contains(second.expose()));
    assert!(!reissue.stderr.contains(second.expose()));
    let review = reviews.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(review.contains("old token stops working"));
    assert!(review.contains("Projects: \"Example App\""));
    assert!(review.contains(&work));
    assert_ne!(env.agent(&["whoami"], "", first.expose()).code, 0);
    assert_eq!(
        env.agent(&["whoami"], "", second.expose()).json()["name"],
        "codex"
    );

    handle.set_enrollment_review(Review(Arc::new(|_, _| Some(false))), Duration::from_secs(5));
    let denied = env.human(
        &[
            "agents",
            "enroll",
            "codex",
            "--token-file",
            &custom_file,
            "--any-root",
        ],
        "",
    );
    assert_eq!(denied.code, 1);
    assert!(denied.stderr.contains("declined enrollment"));
    assert_eq!(
        vaultos_client::read_token_file(Path::new(&custom_file))
            .unwrap()
            .expose(),
        second.expose()
    );
    assert_eq!(
        env.agent(&["whoami"], "", second.expose()).json()["name"],
        "codex"
    );

    // The password route cannot bypass a desktop enrollment decision.
    let refused = human
        .owner(
            "POST",
            "/human/admin",
            Some(&json!({
                "password": PW, "command": {"enroll": {"name": "codex"}}
            })),
        )
        .unwrap_err();
    assert_eq!(refused.status, Some(403));
    assert_eq!(env.agent(&["whoami"], "", second.expose()).code, 0);

    // An agent credential or a caller-supplied approval cannot authorize enrollment.
    let agent = Client::with_token(env.data.clone(), Some(second.clone()));
    let error = agent
        .request("POST", "/agents/enroll", Some(&json!({"name": "codex"})))
        .unwrap_err();
    assert_eq!(error.status, Some(403));
    let error = human
        .owner(
            "POST",
            "/agents/enroll",
            Some(&json!({
                "name": "codex", "approved": true,
            })),
        )
        .unwrap_err();
    assert_eq!(error.status, Some(400));

    let owner = handle.clone();
    handle.set_enrollment_review(
        Review(Arc::new(move |_, _| {
            owner.with_store(|store| {
                store.lock();
                store.unlock(&SecretString::new(PW), None).unwrap();
            });
            Some(true)
        })),
        Duration::from_secs(5),
    );
    let relocked = ask(&["request-enroll", "antigravity"]);
    assert_eq!(relocked.code, 1);
    assert!(relocked.stderr.contains("locked during review"));
    assert!(!env.data.join("agents/antigravity.token").exists());

    let (finish, wait) = mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    handle.set_enrollment_review(
        Review(Arc::new(move |_, _| {
            let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(5));
            Some(true)
        })),
        Duration::from_millis(100),
    );
    let timed_out = ask(&["request-enroll", "antigravity"]);
    assert_eq!(timed_out.code, 1);
    assert!(timed_out.stderr.contains("timed out"));
    assert!(!env.data.join("agents/antigravity.token").exists());
    let pending = ask(&["request-enroll", "antigravity"]);
    assert_eq!(pending.code, 1);
    assert!(pending.stderr.contains("Another request is waiting"));
    finish.send(()).unwrap();
    let agents = handle.with_store(|s| s.list_agents()).unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].name, "codex");

    handle.shutdown();
    daemon.join().unwrap().unwrap();
    let audit = actions(&env.data, PW);
    assert_eq!(
        audit
            .iter()
            .filter(|action| *action == "enrol_agent")
            .count(),
        1
    );
    assert_eq!(
        audit
            .iter()
            .filter(|action| *action == "reissue_agent")
            .count(),
        1
    );
}

/// `exec` gives a command the values in its environment only, or as a 0600 file in the
/// VaultOS secrets folder that is gone when it ends; `inject --temp` writes to that folder.
#[test]
fn the_agent_execs_with_values_only_in_its_environment() {
    const PEM: &str = "-----BEGIN PRIVATE KEY-----\nsynthetic-pem-body\n-----END PRIVATE KEY-----";
    let env = Env::with_vault();
    let token = {
        let mut store = Store::new(&env.data).unwrap();
        store.unlock(&SecretString::new(PW), None).unwrap();
        store
            .set_item(
                "Example App",
                &Fields {
                    key: "PEM_KEY".into(),
                    value: Some(SecretString::new(PEM)),
                    ..Default::default()
                },
                "human",
            )
            .unwrap();
        for (name, value) in [("PIN", "42"), ("BLANK", " \t")] {
            store
                .set_item(
                    "Example App",
                    &Fields {
                        key: name.into(),
                        value: Some(SecretString::new(value)),
                        ..Default::default()
                    },
                    "human",
                )
                .unwrap();
        }
        let scopes = ["read", "inject"].map(str::to_owned);
        store
            .enrol_agent(
                "Exec Agent",
                Some(&scopes),
                &["Example App".to_owned()],
                &[env.work.to_string_lossy().into_owned()],
                Wildcards::default(),
            )
            .unwrap()
            .token
            .expose()
            .to_owned()
    };
    let cfg = Config {
        data_dir: env.data.clone(),
        idle_lock: None,
        wait_for_owner: false,
        sync_repo: None,
        confirm: None,
    };
    let daemon = std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(run(cfg))
    });
    let owner = Client::with_token(env.data.clone(), None);
    let deadline = Instant::now() + Duration::from_secs(10);
    while owner.live(Duration::from_millis(500)).is_none() {
        assert!(Instant::now() < deadline, "the daemon did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(env.admin(&["unlock"]).json()["locked"], false);
    let secrets = env.root.join("data-secrets");
    let uses = || std::fs::read_dir(&secrets).map(|d| d.count()).unwrap_or(0);
    let no_value = |o: &Out| {
        for v in [VALUE, "synthetic-pem-body"] {
            assert!(!o.stdout.contains(v) && !o.stderr.contains(v));
        }
    };

    // Values reach the command's environment, its output is masked and no file is left.
    let check = r#"test "$HUMAN_KEY" = synthetic-human-value || exit 9
        test -z "$VAULTOS_AGENT_TOKEN" || exit 8
        printf %s "$HUMAN_KEY"; exit 7"#;
    let ran = env.agent(
        &["exec", "Example App", "--", "/bin/sh", "-c", check],
        "",
        &token,
    );
    no_value(&ran);
    assert_eq!(
        (ran.code, ran.stdout.as_str()),
        (7, "<concealed by VaultOS>"),
        "{}",
        ran.stderr
    );
    assert!(
        !secrets.exists(),
        "exec without --file needs no secrets folder"
    );
    assert!(ran.stderr.contains("BLANK"));
    assert_eq!(ran.stderr.lines().count(), 1);
    assert!(!ran.stderr.contains(" \t"));

    let short =
        r#"printf 'pin=\033[1m%s\033[0m a42b' "$PIN"; printf '“%s” PIN：%s' "$PIN" "$PIN" >&2"#;
    for output in [
        env.agent(
            &[
                "exec",
                "Example App",
                "--keys",
                "PIN",
                "--",
                "/bin/sh",
                "-c",
                short,
            ],
            "",
            &token,
        ),
        env.admin(&[
            "run",
            "--project",
            "Example App",
            "--keys",
            "PIN",
            "--",
            "/bin/sh",
            "-c",
            short,
        ]),
    ] {
        assert_eq!(output.code, 0);
        assert!(output.stdout == "pin=\x1b[1m<concealed by VaultOS>\x1b[0m a42b");
        assert!(output.stderr == "“<concealed by VaultOS>” PIN：<concealed by VaultOS>");
    }

    // A key asked for as a file is a 0600 file in the secrets folder, not a variable, and it
    // is removed when the command ends.
    let check = r#"test -z "$PEM_KEY" || exit 9
        test -n "$(find "$KEY_PATH" -perm 600)" || exit 8
        test "$(cat "$KEY_PATH")" = "$(printf '%s\n%s\n%s' '-----BEGIN PRIVATE KEY-----' synthetic-pem-body '-----END PRIVATE KEY-----')" || exit 7
        cat "$KEY_PATH" >&2
        printf %s "$KEY_PATH""#;
    let ran = env.agent(
        &[
            "exec",
            "Example App",
            "--keys",
            "HUMAN_KEY",
            "--file",
            "PEM_KEY=KEY_PATH",
            "--",
            "/bin/sh",
            "-c",
            check,
        ],
        "",
        &token,
    );
    no_value(&ran);
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    assert!(ran.stderr == "<concealed by VaultOS>");
    assert_eq!(mode(&secrets), 0o700);
    let key_path = PathBuf::from(&ran.stdout);
    assert!(key_path.starts_with(&secrets), "{}", ran.stdout);
    assert!(!key_path.exists() && uses() == 0, "the key file is removed");

    let run_file = |args: &[&str]| {
        let mut cmd = vec![
            "exec",
            "Example App",
            "--keys",
            "PIN",
            "--file",
            "PIN",
            "--",
        ];
        cmd.extend_from_slice(args);
        env.agent(&cmd, "", &token)
    };
    assert_eq!(run_file(&["./does-not-exist"]).code, 1);
    assert_eq!(uses(), 0);
    let signalled = run_file(&["/bin/sh", "-c", r#"cat "$PIN_FILE"; kill -TERM $$"#]);
    assert_eq!(signalled.code, 143);
    assert!(signalled.stdout == "<concealed by VaultOS>");
    assert_eq!(uses(), 0);

    // Kill just the wrapper while the command has its file. The owner sees
    // the socket close and removes the folder without waiting for a TTL.
    {
        use std::io::Read;
        let mut wrapper = Command::new(env!("CARGO_BIN_EXE_vaultos-agent"))
            .args([
                "exec",
                "Example App",
                "--keys",
                "PIN",
                "--file",
                "PIN",
                "--",
                "/bin/sh",
                "-c",
                r#"test -f "$PIN_FILE" || exit 9; printf y; read -r unused"#,
            ])
            .env("VAULTOS_DATA_DIR", &env.data)
            .env("VAULTOS_AGENT_TOKEN", &token)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut ready = [0];
        wrapper
            .stdout
            .take()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(ready, *b"y");
        assert_eq!(uses(), 1);
        wrapper.kill().unwrap();
        wrapper.wait().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while uses() != 0 {
            assert!(Instant::now() < deadline, "key file survived the wrapper");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    // A missing file key runs nothing and leaves nothing.
    let missing = env.agent(
        &[
            "exec",
            "Example App",
            "--file",
            "NO_SUCH_KEY",
            "--",
            "/bin/sh",
            "-c",
            "exit 0",
        ],
        "",
        &token,
    );
    assert_eq!(missing.code, 1);
    assert!(
        missing.stderr.contains("nothing was run"),
        "{}",
        missing.stderr
    );
    assert_eq!(uses(), 0);
    assert_eq!(
        env.agent(
            &["exec", "Example App", "--file", "a-b", "--", "true"],
            "",
            &token
        )
        .code,
        2
    );

    // inject --temp: the owner picks a private file in the secrets folder.
    let temp = env.agent(
        &[
            "inject",
            "Example App",
            "--temp",
            "--ttl-minutes",
            "1",
            "--keys",
            "HUMAN_KEY",
        ],
        "",
        &token,
    );
    no_value(&temp);
    let temp = temp.json();
    assert_eq!(
        (&temp["wrote"], &temp["deleteAfterSeconds"]),
        (&json!(1), &json!(60))
    );
    let file = PathBuf::from(temp["file"].as_str().unwrap());
    assert!(file.starts_with(&secrets), "{file:?}");
    assert_eq!((mode(&file), mode(file.parent().unwrap())), (0o600, 0o700));
    // FILE or --temp, not both or neither.
    assert_eq!(env.agent(&["inject", "Example App"], "", &token).code, 2);
    assert_eq!(
        env.agent(&["inject", "Example App", "x.env", "--temp"], "", &token)
            .code,
        2
    );
    // The old way still writes the file it is given.
    let old = env
        .agent(
            &["inject", "Example App", "old.env", "--format", "dotenv"],
            "",
            &token,
        )
        .json();
    assert_eq!(old["wrote"], 4);

    assert_eq!(env.human(&["lock"], "").json()["locked"], true);
    assert_eq!(env.admin(&["--stop-backend", "projects"]).code, 0);
    daemon.join().unwrap().unwrap();
}

#[cfg(target_os = "linux")]
fn headless_unit(env: &Env) -> PathBuf {
    let units = env.root.join(".config/systemd/user");
    std::fs::create_dir_all(&units).unwrap();
    std::fs::write(units.join("vaultosd.service"), format!(
        "# VaultOS headless: /bin\n[Service]\nEnvironment=\"VAULTOS_DATA_DIR={}\"\nExecStart=\"/bin/vaultosd\"\n",
        env.data.display()
    )).unwrap();
    units.join("vaultosd.service.d/50-vaultos-auto-unlock.conf")
}

#[cfg(target_os = "linux")]
#[test]
fn auto_unlock_sweeps_only_abandoned_credential_files_under_the_lock() {
    use std::fs;
    use std::os::unix::fs::symlink;
    use vaultos_core::fs_safe;
    let env = Env::with_vault();
    headless_unit(&env);
    let dir = env.root.join(".config/vaultos-headless");
    fs_safe::private_dir(&dir).unwrap();
    let suffix = "0123456789abcdef01234567";
    let orphans = ["vaultos-password", "vaultos-password.cred"]
        .map(|name| dir.join(format!(".{name}.{suffix}")));
    let leave_orphans = || {
        for path in &orphans {
            fs_safe::atomic_write(path, b"synthetic").unwrap();
        }
    };
    let clean = || assert!(orphans.iter().all(|p| !p.exists()));
    let unrelated = [
        format!(".vaultos-password.{suffix}.bak"),
        format!(".vaultos-password.{suffix}0"),
        format!(".vaultos-password.cred.old.{suffix}"),
        format!("vaultos-password.{suffix}"),
        ".vaultos-password.0123456789abcdef0123456g".to_owned(),
        ".vaultos-password.cred.1234".to_owned(),
        "health.env".to_owned(),
    ];
    for name in &unrelated {
        fs::write(dir.join(name), b"keep").unwrap();
    }
    let link = dir.join(format!(".vaultos-password.{}", "a".repeat(24)));
    symlink(dir.join("health.env"), &link).unwrap();
    let folder = dir.join(format!(".vaultos-password.cred.{}", "b".repeat(24)));
    fs::create_dir(&folder).unwrap();
    let hard = dir.join(format!(".vaultos-password.{}", "c".repeat(24)));
    fs::hard_link(dir.join("health.env"), &hard).unwrap();
    let disable = || env.human(&["server", "auto-unlock", "disable"], "");
    let lock = fs_safe::claim(&dir, "configure.lock").unwrap();
    leave_orphans();
    assert_ne!(disable().code, 0);
    assert!(orphans.iter().all(|p| p.is_file()));
    drop(lock);
    let enabled = env.human(&["server", "auto-unlock", "enable", "--plaintext-file"], PW);
    assert_eq!(enabled.code, 0);
    clean();
    leave_orphans();
    let rotated = env.human(
        &["--password-stdin", "rotate-password"],
        &format!("{PW}\nsynthetic-next-password\n"),
    );
    assert_eq!(rotated.code, 0);
    clean();
    leave_orphans();
    assert_eq!(disable().code, 0);
    clean();
    // A crash during initial setup can leave a file without a live drop-in.
    leave_orphans();
    let rotated = env.human(
        &["--password-stdin", "rotate-password"],
        &format!("synthetic-next-password\n{PW}\n"),
    );
    assert_eq!(rotated.code, 0);
    clean();
    assert!(link.is_symlink() && folder.is_dir() && hard.is_file());
    for name in unrelated {
        assert_eq!(fs::read(dir.join(name)).unwrap(), b"keep");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn interrupt_during_rotation_waits_for_both_replacements_and_cleanup() {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    use std::fs;
    use std::os::unix::process::ExitStatusExt;
    use vaultos_core::fs_safe;
    let env = Env::with_vault();
    headless_unit(&env);
    let enabled = env.human(&["server", "auto-unlock", "enable", "--plaintext-file"], PW);
    assert_eq!(enabled.code, 0);
    let dir = env.root.join(".config/vaultos-headless");
    let staged = || {
        fs::read_dir(&dir).unwrap().any(|entry| {
            fs_safe::StagedWrite::is_temporary_for(&entry.unwrap().file_name(), "vaultos-password")
        })
    };
    // Keep the vault save waiting so we can signal the real CLI after staging.
    let lock = fs_safe::claim(&env.data, "write.lock").unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_vaultos"))
        .args(["--password-stdin", "rotate-password"])
        .env("HOME", &env.root)
        .env("XDG_CONFIG_HOME", env.root.join(".config"))
        .env("VAULTOS_DATA_DIR", &env.data)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let next = "synthetic-next-password";
    writeln!(child.stdin.take().unwrap(), "{PW}\n{next}").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !staged() {
        assert!(child.try_wait().unwrap().is_none() && Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    kill(Pid::from_raw(child.id() as i32), Signal::SIGTERM).unwrap();
    drop(lock);
    assert_eq!(child.wait().unwrap().signal(), Some(Signal::SIGTERM as i32));
    assert!(!staged());
    assert!(!dir.join("configure.lock").exists() && !env.data.join("owner.lock").exists());
    assert!(fs::read(dir.join("vaultos-password")).unwrap() == next.as_bytes());
    assert!(actions(&env.data, next)
        .iter()
        .any(|a| a == "rotate_master_password"));
}

#[cfg(target_os = "linux")]
#[test]
fn unattended_unlock_is_explicit_and_manual_lock_survives_a_restart() {
    use std::os::unix::fs::MetadataExt;
    use vaultos_daemon::{server::run_with_unlock, unlock::Source};
    let env = Env::with_vault();
    let drop_in = headless_unit(&env);
    let setup = |args: &[&str], password| {
        let mut cmd = vec!["server", "auto-unlock"];
        cmd.extend_from_slice(args);
        env.run(
            env!("CARGO_BIN_EXE_vaultos"),
            &cmd,
            password,
            &[("PATH", &env.path(""))],
        )
    };
    let password = env.root.join(".config/vaultos-headless/vaultos-password");
    assert_eq!(setup(&["status"], "").stdout.trim(), "disabled");
    assert_ne!(setup(&["enable"], PW).code, 0, "missing systemd-creds");
    assert_ne!(setup(&["enable", "--plaintext-file"], "wrong").code, 0);
    assert!(!drop_in.exists() && !password.exists());
    let enabled = setup(&["enable", "--plaintext-file"], PW);
    assert_eq!(enabled.code, 0);
    assert!(!enabled.stdout.contains(PW) && !enabled.stderr.contains(PW));
    assert_eq!(mode(&password), 0o600);
    assert!(std::fs::read_to_string(&drop_in)
        .unwrap()
        .contains("--unlock-password-file"));
    assert!(setup(&["status"], "").stdout.contains("plaintext"));

    let owner = Client::with_token(env.data.clone(), None);
    let serve = |expected, action: &str| {
        let cfg = Config {
            data_dir: env.data.clone(),
            idle_lock: None,
            wait_for_owner: false,
            sync_repo: Some(env.work.clone()),
            confirm: None,
        };
        let source = Source::PasswordFile(password.clone());
        let daemon = std::thread::spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap()
                .block_on(run_with_unlock(cfg, Some(source)))
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let check = env.human(&["status", "--json", "--check"], "");
            if check.code == expected {
                break;
            }
            if daemon.is_finished() {
                let result = daemon.join().unwrap();
                panic!("Owner exited before health {expected}: {result:?}");
            }
            assert!(
                Instant::now() < deadline,
                "expected {expected}, got {}",
                check.code
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        if !action.is_empty() {
            assert_eq!(env.admin(&[action]).code, 0);
        }
        owner.owner("POST", "/shutdown", None).unwrap();
        daemon.join().unwrap().unwrap();
    };
    serve(5, "lock");
    serve(4, "unlock");
    env.admin(&["sync", "auto", "on"]).json();
    serve(6, ""); // Enabled but unconfigured.
    let before = std::fs::metadata(&password).unwrap().ino();
    let next = "synthetic-rotated-password";
    let rotated = env.human(
        &["--password-stdin", "rotate-password"],
        &format!("{PW}\n{next}\n"),
    );
    assert_eq!(rotated.code, 0);
    for secret in [PW, next] {
        assert!(!rotated.stdout.contains(secret) && !rotated.stderr.contains(secret));
    }
    assert!(rotated.stdout.contains("auto-unlock"));
    assert_ne!(std::fs::metadata(&password).unwrap().ino(), before);
    assert_eq!(mode(&password), 0o600);
    assert!(!password.with_extension("cred").exists());
    assert_eq!(env.admin(&["projects"]).code, 1);
    serve(6, ""); // A fresh owner unlocks from the replaced password file.
    assert_eq!(setup(&["disable"], "").code, 0);
    assert!(!drop_in.exists() && !password.exists());
}

#[cfg(target_os = "linux")]
#[test]
fn rotation_uses_the_installed_credential_method_and_never_falls_back() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let env = Env::with_vault();
    let drop_in = headless_unit(&env);
    let bin = env.path("tools");
    fs::create_dir(&bin).unwrap();
    let helper = Path::new(&bin).join("systemd-creds");
    // Record only a digest of stdin. No systemd user manager or host key is used.
    fs::write(
        &helper,
        r#"#!/bin/sh
test "$*" = 'encrypt --user --name=vaultos-password - -' || exit 1
exec /usr/bin/sha256sum
"#,
    )
    .unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
    let invoke = |args: &[&str], input: &str| {
        env.run(
            env!("CARGO_BIN_EXE_vaultos"),
            args,
            input,
            &[("PATH", &bin)],
        )
    };
    let next = "synthetic-next-password";
    let rotate = || {
        invoke(
            &["--password-stdin", "rotate-password"],
            &format!("{PW}\n{next}\n"),
        )
    };
    assert_eq!(invoke(&["server", "auto-unlock", "enable"], PW).code, 0);
    let config = fs::read(&drop_in).unwrap();
    let plain = env.root.join(".config/vaultos-headless/vaultos-password");
    let credential = plain.with_extension("cred");
    let matches = |pw: &str| {
        fs::read_to_string(&credential)
            .unwrap()
            .starts_with(&vaultos_core::crypto::sha256_hex(pw.as_bytes()))
    };
    assert!(matches(PW));
    fs::rename(&helper, helper.with_extension("off")).unwrap();
    let refused = rotate();
    assert_ne!(refused.code, 0);
    assert!(refused.stderr.contains("vaultos server auto-unlock enable"));
    assert!(!refused.stderr.contains("--plaintext-file"));
    assert!(matches(PW) && !plain.exists());
    assert_eq!(env.admin(&["projects"]).code, 0);
    fs::rename(helper.with_extension("off"), &helper).unwrap();
    let done = rotate();
    assert_eq!(done.code, 0);
    for output in [refused, done] {
        for secret in [PW, next] {
            assert!(!output.stdout.contains(secret) && !output.stderr.contains(secret));
        }
    }
    assert!(matches(next) && !plain.exists());
    assert_eq!(mode(&credential), 0o600);
    assert!(fs::read(drop_in).unwrap() == config);
    assert_eq!(env.human(&["--password-stdin", "projects"], next).code, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn rotation_refuses_unsafe_files_and_preserves_another_vaults_credential() {
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    let env = Env::with_vault();
    let drop_in = headless_unit(&env);
    let enabled = env.human(&["server", "auto-unlock", "enable", "--plaintext-file"], PW);
    assert_eq!(enabled.code, 0);
    let secrets = env.root.join(".config/vaultos-headless");
    let file = secrets.join("vaultos-password");
    let other = env.root.join("other");
    let args = ["--password-stdin", "rotate-password"];
    let input = format!("{PW}\nsynthetic-new-password\n");
    let refuse = || {
        let result = env.human(&args, &input);
        assert_ne!(result.code, 0);
        assert!(result
            .stderr
            .contains("vaultos server auto-unlock enable --plaintext-file"));
    };
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    refuse();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&file, &other).unwrap();
    refuse();
    fs::remove_file(&file).unwrap();
    symlink(&other, &file).unwrap();
    refuse();
    fs::remove_file(&file).unwrap();
    fs::rename(&other, &file).unwrap();
    let entries = || fs::read_dir(&secrets).unwrap().count();
    let before = entries();
    // A malformed managed drop-in must not silently disable the rotation check.
    let config = fs::read(&drop_in).unwrap();
    fs::write(&drop_in, "[Service]\n").unwrap();
    let refused = env.human(&args, &input);
    assert_ne!(refused.code, 0);
    assert!(refused.stderr.contains("vaultos server auto-unlock status"));
    fs::write(&drop_in, config).unwrap();
    assert_ne!(env.human(&args, &format!("{PW}\nshort\n")).code, 0);
    // Hold the save lock so replacing the vault fails after the credential is staged.
    let lock = vaultos_core::fs_safe::claim(&env.data, "write.lock").unwrap();
    let failed = env.human(&args, &input);
    drop(lock);
    assert_ne!(failed.code, 0);
    assert!(failed.stderr.contains("writing this vault"));
    assert!(fs::read_to_string(&file).unwrap() == PW);
    assert_eq!(entries(), before);
    assert_eq!(env.admin(&["projects"]).code, 0);
    let second = Env::with_vault();
    let rotated = second.run(
        env!("CARGO_BIN_EXE_vaultos"),
        &args,
        &input,
        &[("XDG_CONFIG_HOME", &env.path(".config"))],
    );
    assert_eq!(rotated.code, 0);
    assert!(fs::read_to_string(&file).unwrap() == PW);
}

#[test]
fn human_admin_routes_to_the_running_store_and_falls_back_after_shutdown() {
    use vaultos_daemon::server::run_embedded;
    let env = Env::with_vault();
    let before = env.admin(&["projects"]);
    assert_eq!(before.code, 0);
    let cfg = Config {
        data_dir: env.data.clone(),
        idle_lock: None,
        wait_for_owner: false,
        sync_repo: None,
        confirm: None,
    };
    let (ready, handle) = std::sync::mpsc::channel();
    let daemon = std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(run_embedded(cfg, |handle| ready.send(handle).unwrap()))
    });
    let handle = handle.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(env.admin(&["unlock"]).code, 0);
    assert_eq!(env.admin(&["projects"]).stdout, before.stdout);
    let refused = env.human(
        &["--password-stdin", "project", "create", "Live"],
        "wrong\n",
    );
    assert_eq!(refused.code, 1);
    let project = env.admin(&["project", "create", "Live"]).json();
    let file = env.path("tokens/live.token");
    let enrolled = env.admin(&[
        "agents",
        "enroll",
        "live",
        "--token-file",
        &file,
        "--projects",
        "Example App",
        "--scopes",
        "read,inject,add",
    ]);
    assert_eq!(enrolled.json()["reissued"], false);
    assert_eq!(mode(Path::new(&file)), 0o600);
    let token = vaultos_client::read_token_file(Path::new(&file)).unwrap();
    assert!(!enrolled.stdout.contains(token.expose()));
    let agent = |args: &[&str]| env.agent(args, "", token.expose());
    let put = |verb: &str, value: &str| {
        env.human(
            &["--password-stdin", verb, "Live", "NEW", "--note", "example"],
            &format!("{PW}\n{value}\n"),
        )
    };
    assert_eq!(put("edit", VALUE).code, 1);
    assert_eq!(put("add", VALUE).json()["createdProject"], false);
    assert_eq!(put("edit", "synthetic-edit").json()["stored"], "NEW");
    let shown = env.admin(&["show", "Live", "NEW"]);
    assert_eq!(shown.json()["note"], "example");
    assert!(!shown.stdout.contains("synthetic-edit"));
    assert_eq!(env.admin(&["keys", "Live"]).json()[0], shown.json());
    assert_ne!(agent(&["keys", "Live"]).code, 0);
    let increment = env
        .admin(&["agents", "grant", "live", "--add-project", "Live"])
        .json();
    assert_eq!(increment["projectNames"], json!(["Example App", "Live"]));
    assert_eq!(agent(&["keys", "Live"]).code, 0);
    assert_eq!(agent(&["keys", "Example App"]).code, 0);
    let edited = env
        .admin(&[
            "agents",
            "grant",
            "live",
            "--remove-project",
            "Live",
            "--add-project",
            "Example App",
        ])
        .json();
    assert_eq!(edited["projectNames"], json!(["Example App"]));
    assert_ne!(agent(&["keys", "Live"]).code, 0);
    let grant = env
        .admin(&["agents", "grant", "live", "--projects", "Live"])
        .json();
    assert_eq!(grant["scopes"], enrolled.json()["scopes"]);
    assert_eq!(grant["projectNames"], json!(["Live"]));
    assert_ne!(agent(&["keys", "Example App"]).code, 0);
    assert_eq!(agent(&["keys", "Live"]).json()[0]["key"], "NEW");
    assert_eq!(
        env.admin(&["project", "rename", "Live", "Next"]).json()["id"],
        project["id"]
    );
    assert_eq!(
        env.admin(&["project", "show", "Next"]).json()["id"],
        project["id"]
    );
    assert_eq!(agent(&["keys", "Next"]).json()[0]["key"], "NEW");
    assert_eq!(
        env.agent(&["add", "Next", "PENDING"], VALUE, token.expose())
            .code,
        0
    );
    let pending = env.admin(&["pending", "list"]).json();
    assert_eq!(pending[0]["key"], "PENDING");
    assert_eq!(
        env.admin(&["pending", "approve", "Next", "PENDING"]).code,
        2
    );
    env.admin(&["pending", "approve", pending[0]["id"].as_str().unwrap()])
        .json();
    assert_eq!(
        env.admin(&["remove", "Next", "PENDING"]).json()["removed"],
        "PENDING"
    );
    assert_eq!(env.admin(&["show", "Next", "PENDING"]).code, 1);
    assert_eq!(env.admin(&["project", "delete", "Example App"]).code, 2);
    assert_eq!(
        env.admin(&["project", "delete", "Example App", "--yes"])
            .code,
        0
    );
    assert_eq!(
        env.admin(&["agents", "revoke", "live"]).json()["revoked"],
        true
    );
    assert_ne!(agent(&["whoami"]).code, 0);
    let listed = env.admin(&["agents", "list"]);
    assert_eq!(listed.json()[0]["revoked"], true);
    assert!(!listed.stdout.contains(token.expose()));
    handle.with_store(|store| {
        assert!(store.reveal("Next", "NEW", "human").unwrap().value.expose() == "synthetic-edit");
    });
    let key = vaultos_core::SecretKey::generate();
    let kit = env.path("test-key");
    vaultos_core::fs_safe::atomic_write(Path::new(&kit), key.display().expose().as_bytes())
        .unwrap();
    handle.with_store(|s| {
        s.set_secret_key(&SecretString::new(PW), None, Some(&key))
            .unwrap()
    });
    assert_eq!(env.admin(&["projects"]).code, 2);
    let client = Client::with_token(env.data.clone(), None);
    let missing = client
        .owner(
            "POST",
            "/human/admin",
            Some(&json!({
                "password": PW, "command": "projects"
            })),
        )
        .unwrap_err();
    assert_eq!(missing.status, Some(401));
    assert_eq!(env.admin(&["--secret-key-file", &kit, "projects"]).code, 0);
    handle.with_store(|s| {
        s.set_secret_key(&SecretString::new(PW), Some(&key), None)
            .unwrap()
    });
    // Only the running owner wrote the vault. Reopen independently after it releases the lock.
    handle.shutdown();
    daemon.join().unwrap().unwrap();
    assert_eq!(env.admin(&["agents", "list"]).stdout, listed.stdout);
    assert_eq!(env.admin(&["projects"]).json().as_array().unwrap().len(), 1);
    assert_eq!(env.admin(&["show", "Next", "NEW"]).json(), shown.json());
    let log = actions(&env.data, PW);
    for action in [
        "enrol_agent",
        "grant_agent",
        "approve_inject",
        "revoke_agent",
    ] {
        assert!(log.iter().any(|a| a == action));
    }
    assert_eq!(env.admin(&["remove", "Next", "NEW"]).code, 0);
    assert_eq!(env.admin(&["keys", "Next"]).json(), json!([]));
}

#[path = "cli/onboarding.rs"]
mod onboarding;

#[path = "cli/remote.rs"]
mod remote;
#[path = "cli/activity.rs"]
mod activity;
