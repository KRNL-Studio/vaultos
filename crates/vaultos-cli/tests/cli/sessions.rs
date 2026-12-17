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
        command(env).args(["admin", "--batch", &file, "--dry-run", "--json"]),
        "",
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
    let plan = "# One line per command\nproject create 'New App'\nadd 'New App' A --value-stdin\nedit 'New App' A --value-stdin\nproject create 'New App'\nproject create Skipped";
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
    assert!(tty.output().contains("enrollOrReissue") && tty.output().contains("\"all\""));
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
    assert!(store.find_item("Paste", "RAW").unwrap().is_none());
    assert!(
        store
            .reveal("Paste", "WHOLE", "human")
            .unwrap()
            .value
            .expose()
            == block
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
fn access_batches_require_the_reviewed_digest_and_check_it_before_input_or_mutation() {
    let env = Env::with_vault();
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
        "agents grant helper --all-projects",
        &format!("pending approve {}", add_pending(&env)),
        "approve abc",
    ] {
        fs::write(&file, format!("project create First\n{command}\n")).unwrap();
        let report = run(&["--password-stdin"], "");
        assert_eq!(report["requiresExpectPlan"], true);
        assert_eq!(report["phase"], "validation");
        assert!(report["error"].as_str().unwrap().contains("--expect-plan"));
    }
    let original = "project create First\nagents enroll helper\n";
    fs::write(&file, original).unwrap();
    let reviewed = run(&["--dry-run"], "");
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
    let (_, reviewed) = run(&["--dry-run"], "");
    let digest = reviewed["planDigest"].as_str().unwrap();
    let config = env.root.join(".codex/config.toml");
    fs::create_dir(config.parent().unwrap()).unwrap();
    fs::write(&config, format!("private_setting = '{NEW}'\n")).unwrap();
    let token = env.data.join("agents/codex.token");
    let (_, mismatch) = run(&["--password-stdin", "--expect-plan", digest], PW);
    assert_eq!(mismatch["phase"], "validation");
    assert_eq!(mismatch["results"], json!([]));
    assert!(!token.exists());
    let (_, fresh) = run(&["--dry-run"], "");
    let changed = fresh["planDigest"].as_str().unwrap();
    assert_ne!(digest, changed);
    let (_, applied) = run(&["--password-stdin", "--expect-plan", changed], PW);
    assert_eq!(applied["ok"], true);
    let token = fs::read_to_string(token).unwrap();
    let (preview, _) = run(&["--dry-run"], "");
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
