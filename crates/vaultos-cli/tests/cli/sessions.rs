use super::onboarding::{fixture, with_owner};
use super::terminal::{command, piped, Pty};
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
    assert_eq!(env.admin(&["projects"]).json().as_array().unwrap().len(), 1);
}

#[test]
fn wrong_password_never_opens_a_prompt_and_no_other_process_can_use_one() {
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
