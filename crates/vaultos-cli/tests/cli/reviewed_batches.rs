//! The reviewed outcome, not just the command words, must survive from
//! preflight through execution. All fixtures are disposable local vaults.
use super::onboarding::{connect, fixture, with_owner};
use super::terminal::{command, command_for, piped, Pty};
use super::{Env, PW, VALUE};
use serde_json::{json, Value};
use std::fs;

const PROMPT: &str = "vaultos> ";
const MARKER: &str = "synthetic-replacement-for-review";

fn plan(env: &Env, contents: &str) {
    fs::write(env.work.join("commands"), contents).unwrap();
}

fn run(env: &Env, args: &[&str]) -> Value {
    let mut cmd = command_for(env, &env.path("tools with spaces/vaultos"));
    cmd.args(["admin", "--batch", "commands", "--password-stdin", "--json"])
        .args(args);
    let out = piped(&mut cmd, PW);
    for text in [&out.stdout, &out.stderr] {
        assert!(!text.contains(PW) && !text.contains(VALUE) && !text.contains(MARKER));
    }
    let report: Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(report["ok"], out.code == 0);
    report
}

fn dry(env: &Env) -> Value {
    let review = run(env, &["--dry-run"]);
    assert_eq!(review["ok"], true, "{}", review["error"]);
    assert_eq!(review["resolved"], true);
    assert_eq!(review["results"], json!([]));
    assert_eq!(review["planDigest"].as_str().unwrap().len(), 64);
    review
}

fn apply(env: &Env, review: &Value) -> Value {
    run(
        env,
        &["--expect-plan", review["planDigest"].as_str().unwrap()],
    )
}

fn unchanged(env: &Env, review: &Value) {
    let before = fs::read(env.data.join("vault.enc")).unwrap();
    let rejected = apply(env, review);
    assert_eq!(rejected["ok"], false);
    assert_eq!(rejected["results"], json!([]));
    assert!(rejected["error"]
        .as_str()
        .unwrap()
        .contains("--expect-plan"));
    assert!(fs::read(env.data.join("vault.enc")).unwrap() == before);
}

#[test]
fn digest_binds_project_identity_even_when_the_same_name_moves_to_a_different_project() {
    let env = fixture();
    env.admin(&["agents", "enroll", "helper"]).json();
    env.admin(&["project", "create", "Second"]).json();
    let id = env.admin(&["project", "show", "Example App"]).json()["id"].clone();
    plan(
        &env,
        "project create Unapplied\nagents grant helper --add-project 'Example App'",
    );
    with_owner(&env, |_| {
        env.admin(&["unlock"]).json();
        let reviewed = dry(&env);
        assert_eq!(
            reviewed["plan"][1]["newGrants"]["projects"][0],
            json!({"id": id, "name":"Example App"})
        );
        env.admin(&["project", "rename", "Example App", "Original"])
            .json();
        env.admin(&["project", "rename", "Second", "Example App"])
            .json();
        unchanged(&env, &reviewed);
        assert_ne!(dry(&env)["planDigest"], reviewed["planDigest"]);
        assert_ne!(env.admin(&["project", "show", "Unapplied"]).code, 0);
        assert_eq!(
            env.admin(&["agents", "list"]).json()[0]["projects"],
            json!([])
        );
    });
}

#[test]
fn digest_distinguishes_new_enrollment_from_reissue_and_binds_current_credentials() {
    let env = fixture();
    plan(&env, "agents enroll helper");
    let reviewed = dry(&env);
    assert_eq!(reviewed["plan"][0]["identity"], "new");
    assert!(!env.data.join("agents").exists());
    env.admin(&["agents", "enroll", "helper", "--all-projects"])
        .json();
    let path = env.data.join("agents/helper.token");
    let token = fs::read_to_string(&path).unwrap();
    unchanged(&env, &reviewed);
    assert!(fs::read_to_string(&path).unwrap() == token);
    let reissue = dry(&env);
    assert_eq!(reissue["plan"][0]["identity"], "reissue existing");
    for grants in ["currentGrants", "newGrants"] {
        assert_eq!(reissue["plan"][0][grants]["allProjects"], true);
        assert_eq!(
            reissue["plan"][0][grants]["projects"][0]["name"],
            "Example App"
        );
    }
    assert!(!reissue.to_string().contains(token.trim()));
    env.admin(&["agents", "enroll", "helper"]).json();
    unchanged(&env, &reissue);
    let same_grants = dry(&env);
    assert_eq!(same_grants["plan"], reissue["plan"]);
    assert_ne!(same_grants["planDigest"], reissue["planDigest"]);
}

#[test]
fn digest_binds_import_bytes_even_with_exact_overwrite_and_never_exposes_a_plain_hash() {
    let env = fixture();
    let file = env.path("work/review.env");
    let contents = format!("HUMAN_KEY={MARKER}\nEXTRA={VALUE}\n");
    fs::write(&file, &contents).unwrap();
    plan(
        &env,
        &format!("agents enroll helper\nimport 'Example App' '{file}' --overwrite HUMAN_KEY"),
    );
    let reviewed = dry(&env);
    let import = &reviewed["plan"][1]["import"];
    assert_eq!(import["newKeys"], json!(["EXTRA"]));
    assert_eq!(import["overwrittenKeys"], json!(["HUMAN_KEY"]));
    assert!(!reviewed
        .to_string()
        .contains(&vaultos_core::crypto::sha256_hex(contents.as_bytes())));
    assert_ne!(
        reviewed["planDigest"],
        vaultos_core::crypto::sha256_hex(&serde_json::to_vec(&reviewed["plan"]).unwrap())
    );
    fs::write(&file, format!("HUMAN_KEY={VALUE}\nEXTRA={VALUE}\n")).unwrap();
    unchanged(&env, &reviewed);
    assert!(!env.data.join("agents").exists());
    let fresh = dry(&env);
    assert_ne!(fresh["planDigest"], reviewed["planDigest"]);
    assert_eq!(apply(&env, &fresh)["ok"], true);
}

#[test]
fn interactive_batch_shows_the_resolved_plan_after_unlock_and_asks_only_one_code() {
    let env = fixture();
    let file = env.path("work/review.env");
    fs::write(&file, format!("HUMAN_KEY={MARKER}\nEXTRA={VALUE}\n")).unwrap();
    plan(&env, &format!("agents enroll helper\nagents grant helper --add-project 'Example App'\nimport 'Example App' '{file}'"));
    let project = env.admin(&["project", "show", "Example App"]).json();
    let mut cmd = command(&env);
    cmd.args(["admin", "--batch", "commands"]);
    let mut tty = Pty::start(cmd);
    tty.until("Master password: ");
    tty.line(PW);
    tty.until("Review this access change");
    for marker in [
        "Agent \"helper\" · new",
        "Permissions",
        "Projects · none →",
        "Example App",
        project["id"].as_str().unwrap(),
        "New keys",
        "Overwrite",
    ] {
        tty.until(marker);
    }
    assert!(!env.data.join("agents").exists());
    tty.confirm_change();
    let text = tty.finish(0);
    assert_eq!(text.matches("Master password: ").count(), 1);
    assert_eq!(text.matches(" to confirm: ").count(), 1);
    assert!(
        !text.contains("--expect-plan")
            && !text.contains(PW)
            && !text.contains(MARKER)
            && !text.contains(VALUE)
    );
    assert_eq!(
        env.admin(&["agents", "list"]).json()[0]["projects"],
        json!([project["id"]])
    );
}

#[test]
fn a_concurrent_owner_change_between_review_and_confirmation_aborts_before_the_first_write() {
    let env = fixture();
    env.admin(&["agents", "enroll", "helper"]).json();
    plan(
        &env,
        "project create First\nagents grant helper --add-project 'Example App'",
    );
    with_owner(&env, |_| {
        env.admin(&["unlock"]).json();
        let mut cmd = command(&env);
        cmd.args(["admin", "--batch", "commands"]);
        let mut tty = Pty::start(cmd);
        tty.until("Master password: ");
        tty.line(PW);
        tty.until(" to confirm: ");
        env.admin(&["project", "rename", "Example App", "Different"])
            .json();
        let code = super::terminal::confirmation_code(tty.output()).to_owned();
        tty.line(&code);
        let text = tty.finish(1);
        assert!(text.contains("vault changed"));
        assert_ne!(env.admin(&["project", "show", "First"]).code, 0);
        assert_eq!(
            env.admin(&["agents", "list"]).json()[0]["projects"],
            json!([])
        );
    });
}

#[test]
fn grants_and_renames_before_an_approval_use_only_the_original_requested_projects() {
    for (prior, expected_name, already) in [
        ("agents grant codex --scopes read", "Example App", false),
        (
            "agents grant codex --add-project Second",
            "Example App",
            false,
        ),
        ("project rename 'Example App' Renamed", "Renamed", false),
        (
            "agents grant codex --projects 'Example App,Second'",
            "Example App",
            true,
        ),
    ] {
        let env = fixture();
        env.admin(&["project", "create", "Second"]).json();
        let requested = connect(
            &env,
            &["codex", "--project", "Example App", "--project", "Second"],
        )
        .json();
        let id = requested["requestId"].as_str().unwrap();
        plan(&env, &format!("{prior}\napprove {id}"));
        with_owner(&env, |_| {
            env.admin(&["unlock"]).json();
            let reviewed = dry(&env);
            if !already {
                let effective = &reviewed["plan"][1]["effectiveRequests"][0];
                assert_eq!(effective["id"], id);
                assert_eq!(effective["projects"][0]["name"], expected_name);
            }
            let result = apply(&env, &reviewed);
            assert_eq!(result["ok"], true, "{prior}: {}", result["error"]);
            assert_eq!(
                result["results"][1]["result"]["alreadyGranted"] == true,
                already
            );
            assert_eq!(env.admin(&["requests"]).json(), json!([]));
            assert_eq!(
                env.admin(&["agents", "list"]).json()[0]["projects"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
        });
    }
}

#[test]
fn stale_conflicting_and_expanded_decisions_fail_before_any_mutations() {
    let env = fixture();
    env.admin(&["project", "create", "Second"]).json();
    let requested = connect(&env, &["codex", "--project", "Example App"]).json();
    let id = requested["requestId"].as_str().unwrap();
    let before = fs::read(env.data.join("vault.enc")).unwrap();
    for prior in [
        format!("approve {id}"),
        format!("deny {id}"),
        "agents revoke codex".into(),
        "agents enroll codex".into(),
        "connect codex --project Second".into(),
    ] {
        for decision in ["approve", "deny"] {
            plan(
                &env,
                &format!("project create Blocked\n{prior}\n{decision} {id}"),
            );
            let result = run(&env, &[]);
            assert_eq!(result["ok"], false, "{prior} then {decision}");
            assert_eq!(result["phase"], "review");
            assert_eq!(result["line"], 3);
            assert_eq!(result["results"], json!([]));
            assert!(fs::read(env.data.join("vault.enc")).unwrap() == before);
        }
    }
}

#[test]
fn reductions_do_not_need_a_code_or_digest_but_mixed_changes_do() {
    let env = fixture();
    env.admin(&["project", "create", "Second"]).json();
    env.admin(&[
        "agents",
        "enroll",
        "helper",
        "--all-projects",
        "--any-root",
        "--scopes",
        "read,run,inject",
    ])
    .json();
    env.admin(&["agents", "grant", "helper", "--run-command", "npm"])
        .json();
    let changes = [
        "--projects 'Example App,Second'",
        "--remove-project Second",
        "--no-projects",
        "--no-roots",
        "--run-command 'npm test'",
        "--no-run-commands",
        "--scopes read",
    ];
    let commands = changes
        .iter()
        .map(|s| format!("agents grant helper {s}"))
        .collect::<Vec<_>>();
    plan(&env, &commands.join("\n"));
    let preview = dry(&env);
    assert_eq!(preview["requiresExpectPlan"], false);
    assert!(preview["plan"]
        .as_array()
        .unwrap()
        .iter()
        .all(|step| step["widensAccess"] == false));
    let mut cmd = command(&env);
    cmd.arg("admin");
    let mut tty = Pty::start(cmd);
    tty.until("Master password: ");
    tty.line(PW);
    tty.until(PROMPT);
    for line in &commands {
        tty.line(line);
        tty.until("\"projectNames\"");
        tty.until(PROMPT);
    }
    tty.line("agents grant helper --scopes inject --add-project Second");
    tty.until("Review this access change");
    tty.line("exit");
    tty.until("Confirmation did not match");
    tty.until(PROMPT);
    tty.line("exit");
    assert_eq!(tty.finish(0).matches(" to confirm: ").count(), 1);
    assert_eq!(
        env.admin(&["agents", "list"]).json()[0]["scopes"],
        json!(["read"])
    );
    plan(
        &env,
        "agents grant helper --scopes inject --add-project Second",
    );
    assert_eq!(run(&env, &[])["requiresExpectPlan"], true);
    plan(
        &env,
        "agents grant helper --no-projects --no-roots --no-run-commands",
    );
    assert_eq!(run(&env, &[])["ok"], true);
}

#[test]
fn one_shot_grant_displays_the_edit_before_its_only_password_even_in_a_multiplexer() {
    let env = fixture();
    env.admin(&["agents", "enroll", "helper"]).json();
    for (term, project) in [("xterm", "Example App"), ("tmux-256color", "Second")] {
        if project == "Second" {
            env.admin(&["project", "create", project]).json();
        }
        let mut cmd = command(&env);
        cmd.env("TERM", term)
            .args(["agents", "grant", "helper", "--add-project", project]);
        let mut tty = Pty::start(cmd);
        tty.until("Review this access change");
        tty.until("helper");
        tty.until(project);
        tty.until("Master password: ");
        tty.line(PW);
        let text = tty.finish(0);
        assert_eq!(text.matches("Master password: ").count(), 1);
        assert!(!text.contains(" to confirm: ") && !text.contains(PW));
    }
}

#[test]
fn approver_set_is_reviewed_and_the_token_never_appears_in_output() {
    let env = fixture();
    let path = env.path("work/relay");
    let line = format!("approver set --token-file '{path}'");
    plan(&env, &line);
    assert_eq!(run(&env, &[])["requiresExpectPlan"], true);
    assert!(!env.work.join("relay").exists());
    with_owner(&env, |_| {
        env.admin(&["unlock"]).json();
        let mut cmd = command(&env);
        cmd.arg("admin");
        let mut tty = Pty::start(cmd);
        tty.until("Master password: ");
        tty.line(PW);
        tty.until(PROMPT);
        tty.line(&line);
        tty.until("can approve pending keys");
        tty.until(" to confirm: ");
        assert!(!env.work.join("relay").exists());
        tty.line("incorrect");
        tty.until(PROMPT);
        assert!(!env.work.join("relay").exists());
        tty.line(&line);
        tty.confirm_change();
        tty.until(PROMPT);
        tty.line("approver status");
        tty.until("\"approverConfigured\": true");
        tty.until(PROMPT);
        tty.line("exit");
        let text = tty.finish(0);
        let token = fs::read_to_string(&path).unwrap();
        assert!(!text.contains(token.trim()) && !text.contains(PW));
    });
}

#[test]
fn a_canceled_batch_value_prompt_leaves_even_earlier_confirmed_steps_unapplied() {
    let env = fixture();
    plan(
        &env,
        "agents enroll helper\nadd 'Example App' FIRST\nadd 'Example App' SECOND",
    );
    let mut cmd = command(&env);
    cmd.args(["admin", "--batch", "commands"]);
    let mut tty = Pty::start(cmd);
    tty.until("Master password: ");
    tty.line(PW);
    tty.confirm_change();
    tty.until("Line 2 ");
    tty.until("FIRST");
    tty.until("Value: ");
    tty.line(MARKER);
    tty.until("Line 3 ");
    tty.until("SECOND");
    tty.until("Value: ");
    tty.send("\x03");
    let text = tty.finish(130);
    assert!(!text.contains(PW) && !text.contains(MARKER));
    assert!(!env.data.join("agents/helper.token").exists());
    assert_eq!(env.admin(&["agents", "list"]).json(), json!([]));
    assert_eq!(
        env.admin(&["keys", "Example App"])
            .json()
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn the_same_public_plan_has_different_digests_in_different_vaults() {
    let first = fixture();
    let second = fixture();
    for env in [&first, &second] {
        plan(env, "projects");
    }
    let reviewed = dry(&first);
    let other = dry(&second);
    assert_eq!(reviewed["plan"], other["plan"]);
    assert_ne!(reviewed["planDigest"], other["planDigest"]);
    unchanged(&second, &reviewed);
}

#[test]
fn a_credential_or_configuration_target_cannot_be_replaced_by_an_earlier_line() {
    let env = fixture();
    for commands in [
        "connect codex\nconnect codex",
        "agents enroll codex\nconnect codex",
        "connect codex\nconnect codex --name second",
    ] {
        plan(&env, commands);
        let result = run(&env, &[]);
        assert_eq!(result["phase"], "validation");
        assert_eq!(result["line"], 2);
        assert_eq!(result["results"], json!([]));
        assert!(!env.data.join("agents").exists() && !env.root.join(".codex").exists());
    }
}

#[test]
fn an_intervening_relay_reissue_invalidates_an_otherwise_identical_review() {
    let env = fixture();
    let path = env.path("work/relay");
    let issue = ["approver", "set", "--token-file", &path];
    env.admin(&issue).json();
    plan(&env, &format!("approver set --token-file '{path}'"));
    let reviewed = dry(&env);
    env.admin(&issue).json();
    let current = fs::read(&path).unwrap();
    unchanged(&env, &reviewed);
    assert!(fs::read(&path).unwrap() == current);
}
