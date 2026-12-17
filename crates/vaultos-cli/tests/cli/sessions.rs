use super::onboarding::{fixture, with_owner};
use super::terminal::{command, command_for, piped, Pty};
use super::{Env, Out, PW, VALUE};
use serde_json::{json, Value};
use std::fs;
use vaultos_client::Client;
use vaultos_core::{KdfParams, SecretKey, SecretString, Store};

const PROMPT: &str = "vaultos> ";
const NEW: &str = "synthetic-only-new-value";

fn session(env: &Env, args: &[&str]) -> Pty {
    let mut cmd = command(env);
    cmd.arg("admin").args(args);
    let mut tty = Pty::start(cmd);
    tty.until("Master password: ");
    tty.line(PW);
    tty
}

fn batch(env: &Env, plan: &str, input: &str) -> (Out, Value) {
    let file = env.path("work/batch");
    fs::write(&file, plan).unwrap();
    let mut cmd = command(env);
    cmd.args(["admin", "--batch", &file, "--json", "--password-stdin"]);
    let dry = piped(
        command(env).args([
            "admin",
            "--batch",
            &file,
            "--dry-run",
            "--password-stdin",
            "--json",
        ]),
        PW,
    );
    let review: Value = serde_json::from_str(&dry.stdout).unwrap();
    if review["ok"] == true && review["requiresExpectPlan"] == true {
        cmd.args(["--expect-plan", review["planDigest"].as_str().unwrap()]);
    }
    let out = piped(&mut cmd, input);
    for text in [&out.stdout, &out.stderr] {
        for secret in [PW, VALUE, NEW] {
            assert!(!text.contains(secret));
        }
    }
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(report["ok"], out.code == 0);
    (out, report)
}

#[test]
fn one_prompt_handles_quotes_editing_hidden_values_and_secret_key_without_history() {
    let env = Env::new();
    let key = SecretKey::generate();
    let mut store = Store::new(&env.data).unwrap();
    store
        .create(&SecretString::new(PW), Some(&key), KdfParams::FLOOR)
        .unwrap();
    store.lock();
    let mut tty = session(&env, &[]);
    tty.until("Secret Key: ");
    tty.line(key.display().expose());
    tty.until(PROMPT);
    tty.line("help");
    tty.until("agents list");
    tty.until(PROMPT);
    // Correct a typo with backspace, move left and insert the missing 't'.
    tty.line("projecsx\x7f\x1b[Dt");
    tty.until("[]");
    tty.until(PROMPT);
    tty.line("add 'My App' ITEM");
    tty.until("Value: ");
    tty.line(VALUE);
    tty.until("\"stored\"");
    tty.until(PROMPT);
    tty.line("edit 'My App' ITEM");
    tty.until("Value: ");
    tty.line(NEW);
    tty.until(PROMPT);
    tty.line("show 'My App' ITEM");
    tty.until("\"hasValue\": true");
    tty.until(PROMPT);
    // The editor keeps no recall buffer, including after an up arrow.
    tty.line("\x1b[A");
    tty.until(PROMPT);
    tty.line("run --project 'My App' -- /usr/bin/env");
    tty.until("Not an admin command");
    tty.until(PROMPT);
    tty.line("exit");
    let text = tty.finish(0);
    assert_eq!(text.matches("Master password: ").count(), 1);
    assert_eq!(text.matches("Secret Key: ").count(), 1);
    for secret in [PW, key.display().expose(), VALUE, NEW] {
        assert!(!text.contains(secret));
    }
    assert!(!text.contains("VAULTOS_DATA_DIR="));
    assert!(!env.data.join("daemon.json").exists());
    assert!(!env.data.join("vaultosd.sock").exists());
    assert!(fs::read_dir(&env.root).unwrap().all(|entry| {
        let name = entry.unwrap().file_name();
        name == "data" || name == "work"
    }));
    store.unlock(&SecretString::new(PW), Some(&key)).unwrap();
    assert!(
        store
            .reveal("My App", "ITEM", "human")
            .unwrap()
            .value
            .expose()
            == NEW
    );
}

#[test]
fn idle_expiry_during_command_secret_and_review_and_eof_release_the_vault() {
    let env = Env::with_vault();
    for (command, prompt) in [
        ("", PROMPT),
        ("add New ITEM", "Value: "),
        ("import New input", "[y/N] "),
        ("agents enroll helper", " to confirm: "),
    ] {
        let mut tty = session(&env, &["--idle-timeout", "1"]);
        tty.until(PROMPT);
        if !command.is_empty() {
            fs::write(env.work.join("input"), "NEW=synthetic\n").unwrap();
            tty.line(&command.replace(" input", &format!(" {}", env.path("work/input"))));
            tty.until(prompt);
        }
        let out = tty.finish(124);
        assert!(out.contains("idle timeout") && !out.contains(PW));
    }
    let mut tty = session(&env, &[]);
    tty.until(PROMPT);
    tty.send("\x04");
    tty.finish(0);
    assert!(!env.data.join("agents/helper.token").exists());
    assert_eq!(env.admin(&["projects"]).json().as_array().unwrap().len(), 1);
}

#[test]
fn wrong_password_and_a_second_process_without_credentials_cannot_authorize() {
    let env = Env::with_vault();
    let check = || {
        let mut cmd = command(&env);
        cmd.arg("admin");
        let mut tty = Pty::start(cmd);
        tty.until("Master password: ");
        tty.line("incorrect-synthetic-password");
        let out = tty.finish(1);
        assert!(!out.contains(PROMPT) && !out.contains("incorrect-synthetic-password"));
    };
    check();
    let mut tty = session(&env, &[]);
    tty.until(PROMPT);
    let other = piped(command(&env).args(["--password-stdin", "projects"]), "");
    assert_ne!(other.code, 0);
    assert!(!other.stdout.contains("Example App"));
    tty.line("exit");
    tty.finish(0);
    with_owner(&env, |_| {
        env.admin(&["unlock"]).json();
        check();
        let mut tty = session(&env, &[]);
        tty.until(PROMPT);
        let other = piped(command(&env).args(["--password-stdin", "projects"]), "");
        assert_ne!(other.code, 0);
        let owner = Client::with_token(env.data.clone(), None);
        let get = owner.owner("GET", "/human/admin", None).unwrap();
        let replay =
            json!({"command":"projects","password":"","ifUnlocked":get["unlockGeneration"]});
        assert_eq!(
            owner
                .owner("POST", "/human/admin", Some(&replay))
                .unwrap_err()
                .status,
            Some(401)
        );
        tty.line("job list");
        tty.until("[]");
        tty.until(PROMPT);
        tty.line("exit");
        tty.finish(0);
    });
}

#[test]
fn live_lock_ends_a_waiting_session_even_after_immediate_unlock() {
    let env = Env::with_vault();
    with_owner(&env, |handle| {
        env.admin(&["unlock"]).json();
        let mut tty = session(&env, &[]);
        tty.until(PROMPT);
        tty.line("add Denied KEY");
        tty.until("Value: ");
        let owner = Client::with_token(env.data.clone(), None);
        let get = owner.owner("GET", "/human/admin", None).unwrap();
        handle.with_store(|s| {
            s.lock();
            s.unlock(&SecretString::new(PW), None).unwrap();
        });
        let stale = json!({"command":{"createProject":{"name":"Denied"}},"password":PW,
            "ifUnlocked":get["unlockGeneration"]});
        assert_eq!(
            owner
                .owner("POST", "/human/admin", Some(&stale))
                .unwrap_err()
                .status,
            Some(423)
        );
        assert!(tty.finish(4).contains("locked"));
        assert!(handle.with_store(|s| s.find_project("Denied").unwrap().is_none()));
        let mut tty = session(&env, &[]);
        tty.until(PROMPT);
        env.human(&["lock"], "").json();
        assert!(tty.finish(4).contains("locked"));
    });
}

#[test]
fn batch_checks_every_line_and_input_before_changes_and_never_echoes_bad_arguments() {
    let env = Env::with_vault();
    let original = fs::read(env.data.join("vault.enc")).unwrap();
    for invalid in [
        "approve --all",
        "approve",
        "pending approve --all",
        "import P /no/review",
        "admin",
        "run -- /bin/true",
        "read vault://P/K",
        "start",
        "unlock",
        "projects --stop-backend",
        "projects --password-stdin",
        "agents grant tool",
        "agents grant tool --scopes invalid",
        "agents grant tool --roots relative",
        "agents enroll tool --scopes invalid",
        "agents enroll tool --roots /",
        "add P KEY",
        "edit P KEY",
        "add P KEY synthetic-only-new-value",
        "edit P KEY --value-stdin synthetic-only-new-value",
        "bad 'quote",
        "projects --unknown",
    ] {
        let (_, report) = batch(
            &env,
            &format!("project create P\n{invalid}"),
            &format!("{PW}\n"),
        );
        assert_eq!(report["phase"], "validation", "{invalid}");
        assert_eq!(report["line"], 2);
        assert_eq!(report["results"], json!([]));
    }
    let plan = "agents enroll tool\nadd P KEY --value-stdin";
    for input in [format!("{PW}\n"), format!("{PW}\n{NEW}\nextra\n")] {
        assert_eq!(batch(&env, plan, &input).1["phase"], "input");
    }
    assert!(!env.data.join("agents").exists());
    assert_eq!(
        batch(&env, plan, &format!("wrong\n{NEW}")).1["phase"],
        "authorization"
    );
    assert!(fs::read(env.data.join("vault.enc")).unwrap() == original);
}

#[test]
fn batch_has_a_value_free_plan_and_reports_first_failure_and_completed_changes() {
    let env = Env::with_vault();
    // Project conflicts are caught in preflight. A job can disappear after
    // review, so this exercises an actual execution-time failure.
    let plan = "# One line per command\nproject create 'New App'\nadd 'New App' A --value-stdin\nedit 'New App' A --value-stdin\njob status missing\nproject create Skipped";
    with_owner(&env, |_| {
        env.admin(&["unlock"]).json();
        let (out, report) = batch(&env, plan, &format!("{PW}\n{VALUE}\n{NEW}\n"));
        assert_ne!(out.code, 0);
        let shown: Value = serde_json::from_str(&out.stderr).unwrap();
        assert_eq!(shown["plan"], report["plan"]);
        assert_eq!(report["plan"].as_array().unwrap().len(), 5);
        assert_eq!(report["results"].as_array().unwrap().len(), 4);
        assert_eq!(report["results"][2]["ok"], true);
        assert_eq!(report["results"][3]["ok"], false);
        assert_eq!(report["phase"], "execution");
        assert_eq!(report["line"], 5);
    });
    let mut store = Store::new(&env.data).unwrap();
    store.unlock(&SecretString::new(PW), None).unwrap();
    assert!(store.find_project("Skipped").unwrap().is_none());
    assert!(
        store
            .reveal("New App", "A", "human")
            .unwrap()
            .value
            .expose()
            == NEW
    );
}

#[test]
fn batch_enforces_the_same_exact_reviews_before_any_command_runs() {
    let env = fixture();
    let file = env.path("work/input.env");
    fs::write(&file, format!("HUMAN_KEY={NEW}\nNEW={VALUE}\n")).unwrap();
    let request = super::onboarding::connect(&env, &["codex", "--project", "Example App"]).json();
    let id = request["requestId"].as_str().unwrap();
    with_owner(&env, |_| {
        env.admin(&["unlock"]).json();
        let preview = format!("import 'Example App' {file} --dry-run");
        let digest = batch(&env, &preview, PW).1["results"][0]["result"]["digest"]
            .as_str()
            .unwrap()
            .to_owned();
        for invalid in [
            "approve missing".to_string(),
            format!("approve {id} {id}"),
            format!("import 'Example App' {file} --expect incorrect"),
            format!("import 'Example App' {file} --overwrite HUMAN_KEY,NEW"),
        ] {
            let (_, report) = batch(&env, &format!("project create Blocked\n{invalid}"), PW);
            assert_eq!(report["phase"], "review");
            assert_eq!(report["results"], json!([]));
        }
        assert_ne!(env.admin(&["project", "show", "Blocked"]).code, 0);
        let (_, report) = batch(
            &env,
            &format!("approve {id}\nimport 'Example App' {file} --expect {digest}\njob list"),
            PW,
        );
        assert_eq!(report["results"][0]["result"]["approved"], true);
        assert_eq!(report["results"][1]["result"]["imported"], true);
        assert_eq!(report["results"][2]["result"], json!([]));
        let (_, report) = batch(
            &env,
            &format!("import 'Example App' {file} --overwrite NEW,HUMAN_KEY"),
            PW,
        );
        assert_eq!(report["ok"], true);
    });
}

#[test]
fn batch_dry_run_checks_review_rules_without_password_or_vault_side_effects() {
    let env = Env::new();
    let file = env.path("work/batch");
    let run = |text: &str| {
        fs::write(&file, text).unwrap();
        let out = piped(
            command(&env).args(["admin", "--batch", &file, "--dry-run", "--json"]),
            "",
        );
        assert!(!out.stdout.contains(NEW));
        assert!(!out.stderr.contains(NEW));
        serde_json::from_str::<Value>(&out.stdout).unwrap()
    };
    assert_eq!(run("approve --all")["ok"], false);
    assert_eq!(
        run("edit P K --value-stdin synthetic-only-new-value")["ok"],
        false
    );
    let verified = run("project create New\nadd New KEY --value-stdin\nkeys New");
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["plan"].as_array().unwrap().len(), 3);
    assert_eq!(verified["results"], json!([]));
    assert_eq!(verified["resolved"], false);
    assert!(verified["planDigest"].is_null());
    assert!(!env.data.exists());
}

#[test]
fn interrupting_hidden_input_closes_the_session_without_storing_it() {
    let env = Env::with_vault();
    let mut tty = session(&env, &[]);
    tty.until(PROMPT);
    tty.line("add Cancelled KEY");
    tty.until("Value: ");
    tty.send(NEW);
    tty.send("\x03");
    let out = tty.finish(130);
    assert!(!out.contains(NEW) && !out.contains(PW));
    assert_ne!(env.admin(&["project", "show", "Cancelled"]).code, 0);
}

#[test]
fn an_expired_terminal_cannot_accept_a_key_queued_while_suspended() {
    use nix::sys::signal::Signal;
    let env = Env::with_vault();
    let mut tty = session(&env, &["--idle-timeout", "1"]);
    tty.until(PROMPT);
    tty.signal(Signal::SIGSTOP);
    std::thread::sleep(std::time::Duration::from_millis(1250));
    tty.line("project create Expired");
    tty.signal(Signal::SIGCONT);
    assert!(tty.finish(124).contains("idle timeout"));
    assert_ne!(env.admin(&["project", "show", "Expired"]).code, 0);
}

fn add_pending(env: &Env) -> String {
    let mut store = Store::new(&env.data).unwrap();
    store.unlock(&SecretString::new(PW), None).unwrap();
    store
        .set_item(
            "Example App",
            &vaultos_core::Fields {
                key: "REVIEW_ME".into(),
                value: Some(SecretString::new(VALUE)),
                ..Default::default()
            },
            "agent:review-test",
        )
        .unwrap();
    store.pending_reviews().unwrap().remove(0).id
}

#[test]
fn access_changes_require_fresh_terminal_confirmation_after_flushing_queued_answers() {
    let env = fixture();
    let requested = super::onboarding::connect(&env, &["codex", "--project", "Example App"]).json();
    let key = add_pending(&env);
    let mut cmd = command_for(&env, &env.path("tools with spaces/vaultos"));
    cmd.arg("admin");
    let mut tty = Pty::start(cmd);
    tty.until("Master password: ");
    tty.line(PW);
    tty.until(PROMPT);
    let token = env.data.join("agents/helper.token");
    tty.send("agents enroll helper --all-projects --scopes read,inject\nyes\n");
    tty.until(" to confirm: ");
    assert!(!token.exists());
    assert!(
        tty.output().contains("Agent \"helper\" · new") && tty.output().contains("all projects")
    );
    // A queued answer must have been discarded, so this one is still read
    // as the response to this specific challenge, not as another command.
    tty.line("incorrect");
    tty.until("Confirmation did not match");
    tty.until(PROMPT);
    assert!(!token.exists());
    tty.line("agents enroll helper");
    tty.confirm_change();
    tty.until(PROMPT);
    assert!(token.exists());
    for line in [
        "agents grant helper --all-projects",
        "connect claude",
        &format!("pending approve {key}"),
        "pending approve --all",
    ] {
        tty.line(line);
        tty.until(" to confirm: ");
        tty.line("y");
        tty.until("Confirmation did not match");
        tty.until(PROMPT);
    }
    assert!(!env.data.join("agents/claude.token").exists());
    tty.line(&format!(
        "approve {}",
        requested["requestId"].as_str().unwrap()
    ));
    tty.until("Approve these 1");
    tty.confirm_change();
    tty.until(PROMPT);
    tty.line("projects");
    tty.until(PROMPT);
    tty.line("exit");
    let text = tty.finish(0);
    assert_eq!(text.matches("Master password: ").count(), 1);
    assert_eq!(text.matches(" to confirm: ").count(), 7);
    assert!(!text.contains(PW) && !text.contains(VALUE));
    assert!(!text.contains(fs::read_to_string(&token).unwrap().trim()));
    assert_eq!(env.admin(&["requests"]).json(), json!([]));
    let agents = env.admin(&["agents", "list"]).json();
    assert!(agents
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["allProjects"] == false));
}

#[test]
fn multiplexers_require_a_hidden_password_for_access_changes_only() {
    fn check(env: &Env, var: &str, value: &str, agent: &str) {
        let mut cmd = command(env);
        cmd.arg("admin").env(var, value);
        let mut tty = Pty::start(cmd);
        tty.until("Master password: ");
        tty.line(PW);
        tty.until(PROMPT);
        tty.line("keys 'Example App'");
        tty.until(PROMPT);
        let token = env.data.join(format!("agents/{agent}.token"));
        for answer in ["wrong-multiplexer-confirmation", PW] {
            tty.line(&format!("agents enroll {agent}"));
            tty.until("Re-enter the master password to confirm: ");
            assert!(!token.exists());
            tty.line(answer);
            tty.until(PROMPT);
        }
        tty.line("exit");
        let text = tty.finish(0);
        assert!(token.exists());
        assert!(!text.contains(PW) && !text.contains("wrong-multiplexer-confirmation"));
        assert_eq!(text.matches("Re-enter the master password").count(), 2);
        assert_eq!(text.matches(" to confirm: ").count(), 2);
    }
    let env = Env::with_vault();
    check(&env, "TMUX", "test", "one");
    check(&env, "ZELLIJ", "0", "zellij-example");
    check(&env, "TERM", "screen-256color", "two");
    with_owner(&env, |_| {
        env.admin(&["unlock"]).json();
        check(&env, "STY", "test", "three");
    });
}

#[test]
fn multiline_paste_is_never_echoed_or_committed_as_a_first_line() {
    let env = Env::with_vault();
    let mut tty = session(&env, &[]);
    tty.until(PROMPT);
    let block = (0..52)
        .map(|i| format!("synthetic-private-line-{i:02}\n"))
        .collect::<String>();
    tty.line("add Paste RAW");
    tty.until("Value: ");
    tty.send(&block);
    tty.until("Multiple input lines discarded");
    tty.until(PROMPT);
    tty.line("add Paste PARTIAL");
    tty.until("Value: ");
    tty.send(&format!("{NEW}\n{VALUE}"));
    tty.until("Multiple input lines discarded");
    tty.until(PROMPT);
    tty.line("add Paste WHOLE");
    tty.until("Value: ");
    tty.send("\x1b[200~");
    tty.send(&block.replace('\n', "\r\n"));
    tty.send("\x1b[201~\r");
    tty.until("\"stored\"");
    tty.until(PROMPT);
    tty.line("exit");
    let text = tty.finish(0);
    assert!(text.contains("\x1b[?2004h") && text.contains("\x1b[?2004l"));
    assert!(!text.contains("synthetic-private-line") && !text.contains(PW));
    let mut store = Store::new(&env.data).unwrap();
    store.unlock(&SecretString::new(PW), None).unwrap();
    assert!(!text.contains(NEW) && !text.contains(VALUE));
    assert!(store.find_item("Paste", "RAW").unwrap().is_none());
    assert!(store.find_item("Paste", "PARTIAL").unwrap().is_none());
    assert!(
        store
            .reveal("Paste", "WHOLE", "human")
            .unwrap()
            .value
            .expose()
            == block.strip_suffix('\n').unwrap()
    );
}

#[test]
fn displayed_plans_and_results_escape_terminal_and_direction_controls_losslessly() {
    let env = Env::with_vault();
    let name = "Test\u{009b}2J\u{202e}\u{200b}\u{2066}\u{feff}\u{2069}";
    let invalid = piped(command(&env).args(["admin", "--idle-timeout", name]), "");
    assert_ne!(invalid.code, 0);
    assert!(!invalid
        .stderr
        .contains(['\u{009b}', '\u{202e}', '\u{200b}']));
    let file = env.path("work/control-plan");
    fs::write(
        &file,
        format!("project create Safe\nproject create '{name}'\nprojects"),
    )
    .unwrap();
    for json in [false, true] {
        let mut cmd = command(&env);
        cmd.args(["admin", "--batch", &file]);
        if json {
            cmd.args(["--json", "--password-stdin"]);
        } else {
            cmd.arg("--dry-run");
        }
        let out = piped(&mut cmd, PW);
        for text in [&out.stdout, &out.stderr] {
            assert!(text.contains("Safe") && text.contains("\\u009b2J"));
            assert!(text.contains("\\u202e") && text.contains("\\u200b"));
            assert!(!text.contains([
                '\u{009b}', '\u{202e}', '\u{200b}', '\u{2066}', '\u{feff}', '\u{2069}'
            ]));
        }
        let report = out.json();
        assert_eq!(report["plan"][1]["command"][2], name);
        if json {
            assert_eq!(report["results"][1]["result"]["name"], name);
        }
    }
    let mut tty = session(&env, &[]);
    tty.until(PROMPT);
    tty.line(&format!("project show '{name}'"));
    tty.until(PROMPT);
    tty.line("exit");
    let text = tty.finish(0);
    assert!(text.contains("\\u009b2J") && !text.contains('\u{009b}'));
    assert!(!text.contains('\u{202e}'));
}

#[test]
fn access_batches_require_the_reviewed_digest_and_check_it_after_unlock_before_mutation() {
    let env = fixture();
    let request = super::onboarding::connect(&env, &["codex", "--project", "Example App"]).json();
    let approve = format!("approve {}", request["requestId"].as_str().unwrap());
    let mut store = Store::new(&env.data).unwrap();
    store.unlock(&SecretString::new(PW), None).unwrap();
    let actor = store.find_agent("codex").unwrap().unwrap().reference();
    store
        .set_item(
            "Example App",
            &vaultos_core::Fields {
                key: "PENDING".into(),
                value: Some(SecretString::new(NEW)),
                ..Default::default()
            },
            &actor,
        )
        .unwrap();
    let pending_id = store.pending_reviews().unwrap().remove(0).id;
    store.lock();
    let file = env.path("work/reviewed");
    let run = |options: &[&str], input: &str| {
        let out = piped(
            command(&env)
                .args(["admin", "--batch", &file, "--json"])
                .args(options),
            input,
        );
        let result: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(result["ok"], out.code == 0);
        result
    };
    for command in [
        "agents enroll helper",
        "agents grant codex --all-projects",
        &format!("pending approve {pending_id}"),
        &approve,
    ] {
        fs::write(&file, format!("project create First\n{command}\n")).unwrap();
        let report = run(&["--password-stdin"], PW);
        assert_eq!(report["requiresExpectPlan"], true);
        assert_eq!(report["phase"], "validation");
        assert!(report["error"].as_str().unwrap().contains("--expect-plan"));
    }
    let original = "project create First\nagents enroll helper\n";
    fs::write(&file, original).unwrap();
    let reviewed = run(&["--dry-run", "--password-stdin"], PW);
    let digest = reviewed["planDigest"].as_str().unwrap();
    assert_eq!(digest.len(), 64);
    let apply = ["--password-stdin", "--expect-plan", digest];
    fs::write(
        &file,
        format!("{original}agents grant helper --all-projects\n"),
    )
    .unwrap();
    let mismatch = run(&apply, PW);
    assert_eq!(mismatch["phase"], "validation");
    assert_eq!(mismatch["results"], json!([]));
    assert!(!env.data.join("agents/helper.token").exists());
    assert_ne!(env.admin(&["project", "show", "First"]).code, 0);
    fs::write(&file, "projects\n").unwrap();
    assert_eq!(run(&apply, PW)["phase"], "validation");
    fs::write(&file, original).unwrap();
    let applied = run(&apply, PW);
    assert_eq!(applied["ok"], true);
    assert_eq!(applied["planDigest"], digest);
    assert!(env.data.join("agents/helper.token").is_file());
}

#[test]
fn an_import_invalidated_by_an_earlier_operation_is_refused_before_execution() {
    let env = Env::with_vault();
    let path = env.path("work/to-import.env");
    fs::write(&path, format!("HUMAN_KEY={NEW}\n")).unwrap();
    let preview = env.admin(&["import", "B1", &path, "--dry-run"]).json();
    let digest = preview["digest"].as_str().unwrap();
    let original = fs::read(env.data.join("vault.enc")).unwrap();
    for prior in [
        "project create B1",
        "project rename 'Example App' b1",
        "add B1 OTHER --value-stdin",
    ] {
        let plan = format!("{prior}\nimport B1 '{path}' --expect {digest}");
        let input = if prior.starts_with("add") {
            format!("{PW}\n{NEW}\n")
        } else {
            PW.to_owned()
        };
        let (_, report) = batch(&env, &plan, &input);
        assert_eq!(report["phase"], "validation");
        assert_eq!(report["line"], 2);
        assert_eq!(report["results"], json!([]));
        assert!(report["error"].as_str().unwrap().contains("invalidate"));
    }
    let id = env.admin(&["projects"]).json()[0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let plan =
        format!("remove {id} HUMAN_KEY\nimport 'Example App' '{path}' --overwrite HUMAN_KEY");
    let (_, report) = batch(&env, &plan, PW);
    assert_eq!(report["phase"], "validation");
    assert_eq!(report["line"], 2);
    assert!(fs::read(env.data.join("vault.enc")).unwrap() == original);
    let item = env.admin(&["show", &id, "HUMAN_KEY"]).json();
    let key_id = item["id"].as_str().unwrap();
    let plan = format!("remove {id} {key_id}\nimport 'Example App' '{path}' --overwrite HUMAN_KEY");
    let (_, report) = batch(&env, &plan, PW);
    assert_eq!(report["phase"], "validation");
    assert_eq!(report["line"], 2);
    assert!(fs::read(env.data.join("vault.enc")).unwrap() == original);
    let plan = format!("edit 'Example App' HUMAN_KEY --value-stdin\nimport 'Example App' '{path}' --overwrite HUMAN_KEY");
    assert_eq!(
        batch(&env, &plan, &format!("{PW}\n{NEW}\n")).1["phase"],
        "validation"
    );
    assert!(fs::read(env.data.join("vault.enc")).unwrap() == original);
}

#[test]
fn connect_plan_binds_the_actual_config_edits_without_printing_credentials() {
    let env = fixture();
    let file = env.path("work/plan.txt");
    fs::write(&file, "connect codex\n").unwrap();
    let run = |options: &[&str], input: &str| {
        let mut cmd = command_for(&env, &env.path("tools with spaces/vaultos"));
        cmd.args(["admin", "--batch", &file, "--json"])
            .args(options);
        let out = piped(&mut cmd, input);
        assert!(!out.stdout.contains(NEW) && !out.stderr.contains(NEW));
        let result: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(result["requiresExpectPlan"], true);
        (out, result)
    };
    let (_, reviewed) = run(&["--dry-run", "--password-stdin"], PW);
    let digest = reviewed["planDigest"].as_str().unwrap();
    let config = env.root.join(".codex/config.toml");
    fs::create_dir(config.parent().unwrap()).unwrap();
    fs::write(&config, format!("private_setting = '{NEW}'\n")).unwrap();
    let token = env.data.join("agents/codex.token");
    let (_, mismatch) = run(&["--password-stdin", "--expect-plan", digest], PW);
    assert_eq!(mismatch["phase"], "validation");
    assert_eq!(mismatch["results"], json!([]));
    assert!(!token.exists());
    let (_, fresh) = run(&["--dry-run", "--password-stdin"], PW);
    let changed = fresh["planDigest"].as_str().unwrap();
    assert_ne!(digest, changed);
    let (_, applied) = run(&["--password-stdin", "--expect-plan", changed], PW);
    assert_eq!(applied["ok"], true);
    let token = fs::read_to_string(token).unwrap();
    let (preview, _) = run(&["--dry-run", "--password-stdin"], PW);
    assert!(!preview.stdout.contains(token.trim()) && !preview.stderr.contains(token.trim()));
}

#[test]
fn a_keyed_multiplexer_checks_the_password_without_asking_for_the_key_again() {
    let env = Env::new();
    let key = SecretKey::generate();
    let mut store = Store::new(&env.data).unwrap();
    store
        .create(&SecretString::new(PW), Some(&key), KdfParams::FLOOR)
        .unwrap();
    store.lock();
    let mut cmd = command(&env);
    cmd.arg("admin").env("TERM", "tmux-256color");
    let mut tty = Pty::start(cmd);
    tty.until("Master password: ");
    tty.line(PW);
    tty.until("Secret Key: ");
    tty.line(key.display().expose());
    tty.until(PROMPT);
    tty.line("agents enroll helper");
    tty.until("Re-enter the master password to confirm: ");
    tty.line(PW);
    tty.until(PROMPT);
    tty.line("exit");
    let text = tty.finish(0);
    assert!(env.data.join("agents/helper.token").is_file());
    assert_eq!(text.matches("Secret Key: ").count(), 1);
    assert!(!text.contains(PW) && !text.contains(key.display().expose()));
}

#[test]
fn paste_strips_one_final_line_ending_from_password_and_value_only() {
    let env = Env::with_vault();
    for ending in ["\n", "\r\n", "\r"] {
        let mut cmd = command(&env);
        cmd.arg("admin");
        let mut tty = Pty::start(cmd);
        tty.until("Master password: ");
        tty.line(&format!("\x1b[200~{PW}{ending}\x1b[201~"));
        tty.until(PROMPT);
        for (key, value) in [
            ("TOKEN", NEW.to_string()),
            ("PEM", format!("{NEW}{ending}{VALUE}{ending}")),
        ] {
            tty.line(&format!("add Paste {key}"));
            tty.until("Value: ");
            tty.line(&format!("\x1b[200~{value}{ending}\x1b[201~"));
            tty.until("\"stored\"");
            tty.until(PROMPT);
        }
        tty.line("exit");
        let text = tty.finish(0);
        assert!(!text.contains(NEW) && !text.contains(VALUE) && !text.contains(PW));
        let mut store = Store::new(&env.data).unwrap();
        store.unlock(&SecretString::new(PW), None).unwrap();
        assert!(
            store
                .reveal("Paste", "TOKEN", "human")
                .unwrap()
                .value
                .expose()
                == NEW
        );
        assert!(
            store
                .reveal("Paste", "PEM", "human")
                .unwrap()
                .value
                .expose()
                == format!("{NEW}\n{VALUE}\n")
        );
    }
}

#[test]
fn ordinary_typeahead_is_retained_and_a_stray_key_cannot_replace_a_hidden_value() {
    let env = Env::with_vault();
    let mut tty = session(&env, &[]);
    tty.until(PROMPT);
    tty.send("projects\nkeys 'Example App'\n");
    tty.until("\"Example App\"");
    tty.until("\"HUMAN_KEY\"");
    tty.until(PROMPT);
    tty.line("add Paste TOKEN");
    tty.until("Value: ");
    tty.line(NEW);
    std::thread::sleep(std::time::Duration::from_millis(40));
    tty.send("~");
    tty.until("\"stored\"");
    tty.until(PROMPT);
    tty.line("exit");
    let text = tty.finish(0);
    assert!(!text.contains(NEW) && !text.contains('~'));
    let mut store = Store::new(&env.data).unwrap();
    store.unlock(&SecretString::new(PW), None).unwrap();
    assert!(
        store
            .reveal("Paste", "TOKEN", "human")
            .unwrap()
            .value
            .expose()
            == NEW
    );
}

#[test]
fn delayed_unmarked_paste_is_drained_without_echo_or_a_partial_commit() {
    use std::time::{Duration, Instant};
    // The CLI hides a paste until input pauses for 300 ms. If a busy machine
    // stalls this sender for that long, it is no longer one paste: start over.
    // The whole paste must outlast that limit, so every line has to extend it.
    // macOS runners often stall for 100 ms, so leave them more room.
    let gap = Duration::from_millis(if cfg!(target_os = "macos") { 50 } else { 160 });
    'attempt: for _ in 0..20 {
        let env = Env::with_vault();
        let mut tty = session(&env, &[]);
        tty.until(PROMPT);
        tty.line("add Paste SECRET");
        tty.until("Value: ");
        let started = Instant::now();
        let mut sent = started;
        for i in 0..12 {
            tty.line(&format!("{NEW}-{i}"));
            if sent.elapsed() > Duration::from_millis(250) {
                continue 'attempt;
            }
            sent = Instant::now();
            std::thread::sleep(gap);
        }
        assert!(started.elapsed() > Duration::from_millis(550));
        tty.until("Multiple input lines discarded");
        tty.until(PROMPT);
        tty.line("exit");
        assert!(!tty.finish(0).contains(NEW));
        assert_ne!(env.admin(&["project", "show", "Paste"]).code, 0);
        return;
    }
    panic!("this machine is too busy to send a paste without long pauses");
}

#[test]
fn terminal_is_restored_on_termination_signals_and_a_closed_stderr_reader() {
    use nix::sys::signal::Signal;
    use nix::sys::termios::LocalFlags;
    let env = Env::with_vault();
    for signal in [Signal::SIGHUP, Signal::SIGTERM, Signal::SIGINT] {
        let mut cmd = command(&env);
        cmd.arg("admin");
        let mut tty = Pty::start_hosted(cmd);
        tty.until("Master password: ");
        tty.line(PW);
        tty.until(PROMPT);
        assert!(!tty
            .termios()
            .local_flags
            .intersects(LocalFlags::ECHO | LocalFlags::ISIG));
        tty.signal(signal);
        tty.assert_restored(128 + signal as i32);
    }
    let mut cmd = command(&env);
    cmd.arg("admin");
    let mut tty = Pty::closed_stderr(cmd);
    tty.until("Master password: ");
    tty.line(PW);
    tty.until(PROMPT);
    tty.line("not-a-command");
    tty.until(PROMPT);
    tty.line("exit");
    tty.assert_restored(0);
}

#[test]
fn ctrl_c_interrupts_a_stalled_owner_without_claiming_the_operation_was_canceled() {
    use std::time::Duration;
    let env = Env::with_vault();
    with_owner(&env, |handle| {
        env.admin(&["unlock"]).json();
        let mut tty = session(&env, &[]);
        tty.until(PROMPT);
        handle.with_store(|_| {
            tty.line("project create Interrupted");
            tty.until("Interrupted");
            std::thread::sleep(Duration::from_millis(200));
            tty.send("\x03");
            tty.until_within("may still complete", Duration::from_secs(2));
            tty.until_within(PROMPT, Duration::from_secs(2));
        });
        tty.line("projects");
        tty.until("\"Example App\"");
        tty.until(PROMPT);
        tty.line("exit");
        assert!(!tty.finish(0).contains(PW));
    });
}

#[test]
fn local_multiplexer_ancestors_are_recognized_even_without_environment_markers() {
    let env = Env::with_vault();
    for name in ["tmux", "screen", "zellij"] {
        let shell = env.work.join(name);
        // Create the file in a separate process so a concurrent test fork
        // cannot transiently hold it open for writing across this exec.
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            piped(
                std::process::Command::new("cp").arg("/bin/sh").arg(&shell),
                ""
            )
            .code,
            0
        );
        // macOS 15 kills copies of its arm64e system shells, so build a parent
        // that takes the same arguments and runs the command after them.
        #[cfg(target_os = "macos")]
        {
            let source = env.work.join("parent.c");
            std::fs::write(
                &source,
                "#include <sys/wait.h>\n\
                 #include <unistd.h>\n\
                 int main(int argc, char **argv) {\n\
                   int status;\n\
                   pid_t child;\n\
                   if (argc < 5 || (child = fork()) < 0) return 125;\n\
                   if (child == 0) { execv(argv[4], argv + 4); _exit(127); }\n\
                   if (waitpid(child, &status, 0) != child) return 125;\n\
                   return WIFEXITED(status) ? WEXITSTATUS(status) : 126;\n\
                 }\n",
            )
            .unwrap();
            let mut cc = std::process::Command::new("cc");
            assert_eq!(piped(cc.arg("-o").arg(&shell).arg(&source), "").code, 0);
        }
        let mut cmd = command_for(&env, shell.to_str().unwrap());
        cmd.env("TERM", "dumb").args([
            "-c",
            "\"$@\"; exit $?",
            name,
            env!("CARGO_BIN_EXE_vaultos"),
            "admin",
        ]);
        let mut tty = Pty::start(cmd);
        tty.until("Master password: ");
        tty.line(PW);
        tty.until(PROMPT);
        tty.line("agents enroll helper");
        tty.until("Re-enter the master password to confirm: ");
        tty.line("declined");
        tty.until(PROMPT);
        tty.line("exit");
        let text = tty.finish(0);
        assert!(!text.contains(PW) && !text.contains("declined"));
        assert!(!env.data.join("agents/helper.token").exists());
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_builtin_screen_is_detected_without_markers() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct ScreenGuard {
        dir: PathBuf,
        name: String,
    }
    impl Drop for ScreenGuard {
        fn drop(&mut self) {
            let mut quit = std::process::Command::new("/usr/bin/screen");
            quit.env_clear()
                .env("SCREENDIR", &self.dir)
                .args(["-S", &self.name, "-X", "quit"]);
            let _ = piped(&mut quit, "");
        }
    }

    let env = Env::with_vault();
    let screendir = env.root.join("s");
    std::fs::create_dir(&screendir).unwrap();
    std::fs::set_permissions(&screendir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let screenrc = env.root.join("screenrc");
    std::fs::write(&screenrc, "startup_message off\ndeflogin on\n").unwrap();
    let name = format!("vtest-{}", std::process::id());
    let _guard = ScreenGuard {
        dir: screendir.clone(),
        name: name.clone(),
    };

    let mut cmd = command_for(&env, "/usr/bin/screen");
    cmd.env("SCREENDIR", &screendir)
        .env("TERM", "xterm-256color")
        .env("PATH", "/usr/bin:/bin")
        .args(["-c", screenrc.to_str().unwrap(), "-S", &name]);
    for key in ["USER", "LOGNAME"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    let mut tty = Pty::start(cmd);
    let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while tty.output().is_empty() && std::time::Instant::now() < ready_deadline {
        let _ = tty.try_drain();
    }
    let mut next_probe = std::time::Instant::now();
    while !tty.output().contains("SCREEN_READY") {
        assert!(
            std::time::Instant::now() < ready_deadline,
            "screen login shell did not become ready"
        );
        if std::time::Instant::now() >= next_probe {
            tty.line("printf '%s_%s\\n' SCREEN READY");
            next_probe = std::time::Instant::now() + std::time::Duration::from_secs(1);
        }
        let _ = tty.try_drain();
    }
    tty.until("SCREEN_READY");
    // /usr/bin/login resets HOME from passwd, so explicitly bind every temp dir
    // on the command line so vaultos never touches the real user's environment.
    let run = format!(
        "unset STY TMUX ZELLIJ ZELLIJ_SESSION_NAME; \
         HOME='{root}' XDG_CONFIG_HOME='{root}/.config' XDG_DATA_HOME='{root}/data-home' \
         XDG_STATE_HOME='{root}/state' XDG_CACHE_HOME='{root}/cache' XDG_RUNTIME_DIR='{root}/runtime' \
         TERM=dumb VAULTOS_DATA_DIR='{data}' VAULTOS_SYNC_NUDGE=off '{bin}' admin; exit",
        root = env.root.display(),
        data = env.data.display(),
        bin = env!("CARGO_BIN_EXE_vaultos")
    );
    tty.line(&run);
    tty.until("Master password: ");
    tty.line(PW);
    tty.until(PROMPT);
    tty.line("agents enroll helper");
    tty.until("Re-enter the master password to confirm: ");
    tty.line("declined");
    tty.until(PROMPT);
    tty.line("exit");
    let text = tty.finish(0);
    assert!(!text.contains(PW) && !text.contains("declined"));
    assert!(!env.data.join("agents/helper.token").exists());
}

#[test]
fn an_incorrect_code_and_a_previous_challenge_cannot_confirm_a_new_grant() {
    let env = Env::with_vault();
    env.admin(&["agents", "enroll", "helper"]).json();
    let mut tty = session(&env, &[]);
    tty.until(PROMPT);
    let grant = "agents grant helper --all-projects";
    tty.line(grant);
    tty.until(" to confirm: ");
    let previous = super::terminal::confirmation_code(tty.output()).to_owned();
    // A well-formed but deliberately different six-digit answer.
    let guess = if previous == "000000" {
        "000001"
    } else {
        "000000"
    };
    tty.line(guess);
    tty.until("Confirmation did not match");
    tty.until(PROMPT);
    tty.line(grant);
    tty.until(" to confirm: ");
    let current = super::terminal::confirmation_code(tty.output());
    assert_ne!(current, previous);
    tty.line(&previous);
    tty.until("Confirmation did not match");
    tty.until(PROMPT);
    tty.line("exit");
    tty.finish(0);
    assert_eq!(
        env.admin(&["agents", "list"]).json()[0]["allProjects"],
        false
    );
}
