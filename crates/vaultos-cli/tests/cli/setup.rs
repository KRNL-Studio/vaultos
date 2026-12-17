//! All manager commands run in a private PATH. A marker drives an embedded
//! owner using the test vault, never a real service, account or tailnet.
use super::{
    headless_unit, mode, onboarding,
    terminal::{command, command_for, piped, Pty},
    Env, Out, PW, VALUE,
};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use vaultos_core::store::VAULT_FILE;
use vaultos_daemon::server::{run_embedded, Config};

const CREDENTIAL: &str = ".config/vaultos-headless/vaultos-password.cred";
const DROP_IN: &str = ".config/systemd/user/vaultosd.service.d/50-vaultos-auto-unlock.conf";
const LIMIT: Duration = Duration::from_secs(15);
const FULL: &[&str] = &[
    "--no-sync",
    "--auto-unlock",
    "--enable-linger",
    "--connect",
    "codex",
    "--connect",
    "claude",
];

// No fallback to the real systemctl, loginctl, systemd-creds or tailscale.
// Never record stdin or arbitrary argv/environment data in the action log.
const FAKE: &str = r#"#!/bin/sh
set -eu
cd "$HOME"
if /usr/bin/env | /usr/bin/grep -Eq 'synthetic-cli-password|synthetic-human-value|VK1-' || /usr/bin/printf '%s' "$*" | /usr/bin/grep -Eq 'synthetic-cli-password|synthetic-human-value|VK1-'; then
    : > leaked
    exit 41
fi
action() {
    echo "$1" >> actions
    [ ! -e "fail-$1" ] || exit 1
}
case "${0##*/} $1" in
"systemctl --user")
    if [ "$2" = show ]; then
        [ ! -e no-manager ] || exit 1
        if [ "$3" = --property=Version ]; then
            if [ -f old ]; then echo 255; else echo 257.4-1; fi
            exit 0
        fi
        echo 'LoadState=loaded'
        if [ -e active ]; then echo ActiveState=active; echo "MainPID=$FAKE_PID"; else echo ActiveState=inactive; echo MainPID=0; fi
        if [ -e enabled ]; then echo UnitFileState=enabled; else echo UnitFileState=disabled; fi
        echo "FragmentPath=$XDG_CONFIG_HOME/systemd/user/vaultosd.service"
        if [ -e .config/systemd/user/vaultosd.service.d/50-vaultos-auto-unlock.conf ] && [ ! -e loaded ]; then echo NeedDaemonReload=yes; fi
        exit 0
    fi
    action "$2"
    case "$2" in
    daemon-reload) : > loaded ;;
    start) : > active ;;
    stop)
        /bin/rm -f active
        n=0
        while [ -e running ]; do
            n=$((n+1)); [ "$n" -lt 1000 ] || exit 1
            /bin/sleep 0.01
        done
        # Only the test CLI, which launched this fake systemctl.
        for sig in INT TERM HUP; do
            if [ -e "during-stop-$sig" ]; then kill -s "$sig" "$PPID"; fi
        done ;;
    enable) : > enabled ;;
    *) exit 1 ;;
    esac ;;
"loginctl show-user") if [ -f linger ]; then echo yes; else echo no; fi ;;
"loginctl enable-linger")
    action linger
    : > linger
    if [ -e edit-config ]; then
        /bin/mkdir -p .codex
        echo '# another editor' > .codex/config.toml
    fi ;;
"systemd-creds --version") echo 'systemd 258 (test)' ;;
"systemd-creds encrypt")
    action encrypt
    [ "$*" = 'encrypt --user --name=vaultos-password - -' ] || exit 1
    [ "$(/bin/cat)" = 'synthetic-cli-password' ] || exit 1
    if [ -e competing-credential ]; then
        (umask 077; echo 'created during encryption' > .config/vaultos-headless/vaultos-password.cred)
    fi
    if [ -e competing-drop-in ]; then
        echo '# another manager' > .config/systemd/user/vaultosd.service.d/50-vaultos-auto-unlock.conf
    fi
    echo 'synthetic encrypted bytes' ;;
*) : > unexpected; exit 1 ;;
esac
"#;

struct Server {
    env: Env,
    done: mpsc::Receiver<()>,
}

impl Server {
    fn new(env: Env) -> Self {
        onboarding::install_tools(&env);
        headless_unit(&env);
        let bin = env.root.join("fake-bin");
        fs::create_dir(&bin).unwrap();
        let script = bin.join("helper");
        fs::write(&script, FAKE).unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["systemctl", "loginctl", "systemd-creds", "codex", "claude"] {
            symlink(&script, bin.join(name)).unwrap();
        }
        symlink("/usr/bin/git", bin.join("git")).unwrap();
        let (finished, done) = mpsc::channel();
        let root = env.root.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(180);
            while !root.join("done").exists() {
                assert!(
                    Instant::now() < deadline,
                    "fake manager exceeded its deadline"
                );
                if !root.join("active").exists() {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                fs::write(root.join("running"), []).unwrap();
                let cfg = Config {
                    data_dir: root.join("data"),
                    idle_lock: None,
                    wait_for_owner: false,
                    sync_repo: Some(root.join("data/sync-repository")),
                    confirm: None,
                };
                let dir = root.clone();
                runtime
                    .block_on(run_embedded(cfg, move |handle| {
                        tokio::spawn(async move {
                            while dir.join("active").exists()
                                && !dir.join("done").exists()
                                && Instant::now() < deadline
                            {
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                            handle.shutdown();
                        });
                    }))
                    .unwrap();
                fs::remove_file(root.join("running")).unwrap();
            }
            finished.send(()).unwrap();
        });
        Self { env, done }
    }

    fn path(&self, file: &str) -> PathBuf {
        self.env.root.join(file)
    }

    fn mark(&self, file: &str) {
        fs::write(self.path(file), []).unwrap();
    }

    fn command(&self) -> Command {
        let mut cmd = command_for(&self.env, &self.env.path("tools with spaces/vaultos"));
        cmd.env("PATH", self.path("fake-bin"))
            .env("FAKE_PID", std::process::id().to_string())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .args(["server", "setup"]);
        cmd
    }

    fn run(&self, args: &[&str]) -> Out {
        let out = piped(
            self.command()
                .args(["--non-interactive", "--password-stdin"])
                .args(args),
            &format!("{PW}\n"),
        );
        assert_private(&out);
        out
    }

    fn actions(&self) -> String {
        fs::read_to_string(self.path("actions")).unwrap_or_default()
    }

    fn succeeds(&self, args: &[&str]) -> Out {
        let out = self.run(args);
        assert_eq!(out.code, 0, "{}", out.stderr);
        assert!(out.stdout.contains("Health check passed"));
        out
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.mark("done");
        let clean = self.done.recv_timeout(LIMIT).is_ok();
        if !std::thread::panicking() {
            assert!(clean);
            assert!(!self.path("leaked").exists());
            assert!(!self.path("unexpected").exists());
        }
    }
}

fn assert_private(out: &Out) {
    for text in [&out.stdout, &out.stderr] {
        assert!(!text.contains(PW));
        assert!(!text.contains(VALUE));
    }
}

#[test]
fn dry_run_and_missing_prerequisites_never_create_a_vault_or_change_services() {
    let s = Server::new(Env::new());
    let dry = piped(
        s.command()
            .arg("--dry-run")
            .args(FULL)
            .env("VAULTOS_SYNC_NUDGE", "127.0.0.1:41995"),
        "",
    );
    assert_eq!(dry.code, 0, "{}", dry.stderr);
    assert!(dry.stderr.contains("127.0.0.1"));
    assert!(dry.stderr.contains("create the vault"));
    assert!(dry.stdout.contains("Dry run complete"));
    assert!(!s.path(".codex").exists());
    assert!(!s.path(".config/vaultos-headless").exists());
    s.mark("no-manager");
    let missing = s.run(FULL);
    assert_ne!(missing.code, 0);
    assert!(missing.stderr.contains("Log in directly"));
    fs::remove_file(s.path("no-manager")).unwrap();
    s.mark("old");
    let old = s.run(FULL);
    assert_ne!(old.code, 0);
    assert!(old.stderr.contains("256 or later"));
    assert!(old.stderr.contains("No Tailscale address"));
    fs::remove_file(s.path("fake-bin/git")).unwrap();
    let no_git = s.run(&["--repo", "repo"]);
    assert_ne!(no_git.code, 0);
    assert!(no_git.stderr.contains("Install Git"));
    assert!(!s.env.data.exists());
    assert!(s.actions().is_empty());
    s.succeeds(&["--no-sync"]);
}

#[test]
fn interactive_creation_confirms_once_and_repeat_verifies_the_password_once() {
    let s = Server::new(Env::new());
    for new in [true, false] {
        let mut cmd = s.command();
        cmd.arg("--no-sync");
        let mut tty = Pty::start(cmd);
        for question in [
            "Enable encrypted unattended unlock?",
            "Enable linger",
            "Review connecting codex",
            "Review connecting claude",
        ] {
            tty.until(question);
            tty.line("n");
        }
        if new {
            tty.until("New master password: ");
            tty.line(PW);
            tty.until("Confirm new password: ");
        } else {
            tty.until("Master password: ");
        }
        tty.line(PW);
        let text = tty.finish(0);
        assert!(!text.contains(PW));
        assert!(text.contains("Health check passed"));
        assert_eq!(
            text.matches("master password: ").count() + text.matches("Master password: ").count(),
            1
        );
    }
    assert_eq!(s.actions(), "enable\nstart\n");
    assert!(!s.path(CREDENTIAL).exists());
}

#[test]
fn interrupted_setup_resumes_each_service_step_without_replacing_secrets_or_config() {
    let s = Server::new(Env::new());
    let mut original_vault = None;
    for name in ["encrypt", "daemon-reload", "enable", "start", "linger"] {
        let fail = format!("fail-{name}");
        s.mark(&fail);
        let out = s.run(FULL);
        assert_ne!(out.code, 0, "{name}");
        assert!(
            s.actions().ends_with(&format!("{name}\n")),
            "{}",
            out.stderr
        );
        let vault = s.env.data.join(VAULT_FILE);
        assert!(vault.is_file());
        if name != "linger" {
            let bytes = fs::read(&vault).unwrap();
            assert!(*original_vault.get_or_insert_with(|| bytes.clone()) == bytes);
        }
        if name != "encrypt" {
            assert_eq!(mode(&s.path(CREDENTIAL)), 0o600);
            assert!(s.path(DROP_IN).exists());
        }
        fs::remove_file(s.path(fail.as_str())).unwrap();
    }
    let out = s.succeeds(FULL);
    for name in ["codex", "claude"] {
        let token = fs::read_to_string(s.path(&format!("data/agents/{name}.token"))).unwrap();
        assert!(!out.stdout.contains(token.trim()));
        assert!(!out.stderr.contains(token.trim()));
    }
    assert_eq!(s.actions().matches("encrypt").count(), 2);
    let before = s.actions();
    let files = [
        CREDENTIAL,
        DROP_IN,
        "data/agents/codex.token",
        "data/agents/claude.token",
        ".codex/config.toml",
        ".claude.json",
    ];
    let snapshot = || {
        files.map(|file| {
            (
                fs::read(s.path(file)).unwrap(),
                fs::metadata(s.path(file)).unwrap().modified().unwrap(),
            )
        })
    };
    let original = snapshot();
    s.succeeds(FULL);
    assert!(original == snapshot());
    assert_eq!(before, s.actions());
    let wrong = piped(
        s.command()
            .args(["--non-interactive", "--password-stdin"])
            .args(FULL),
        "incorrect\n",
    );
    assert_ne!(wrong.code, 0);
    assert!(original == snapshot());
    assert_eq!(before, s.actions());
}

#[test]
fn existing_config_and_orphaned_credential_need_a_separate_decision() {
    let s = Server::new(Env::with_vault());
    let config = s.path(".codex/config.toml");
    fs::create_dir(config.parent().unwrap()).unwrap();
    fs::write(&config, "# unrelated user setting\n").unwrap();
    let args = ["--no-sync", "--connect", "codex"];
    let refused = s.run(&args);
    assert_eq!(refused.code, 2);
    assert!(refused.stderr.contains("--update-config"));
    assert!(s.actions().is_empty());
    let credential = s.path(CREDENTIAL);
    fs::create_dir(credential.parent().unwrap()).unwrap();
    fs::write(&credential, "old encrypted bytes").unwrap();
    let kept = s.run(&["--no-sync", "--auto-unlock"]);
    assert_ne!(kept.code, 0);
    assert!(kept.stderr.contains("--replace-credential"));
    assert!(fs::read_to_string(&credential).unwrap() == "old encrypted bytes");
    assert!(!s.path(DROP_IN).exists());
    let args = [
        "--no-sync",
        "--connect",
        "codex",
        "--update-config",
        "--auto-unlock",
        "--replace-credential",
    ];
    s.succeeds(&args);
    assert_eq!(
        fs::read_to_string(s.path(".codex/config.toml.vaultos.bak")).unwrap(),
        "# unrelated user setting\n"
    );
    assert!(fs::read_to_string(&config).unwrap().contains("vaultos"));
    assert_eq!(mode(&credential), 0o600);
    fs::write(s.path(DROP_IN), "# unmanaged").unwrap();
    let before = s.actions();
    let refused = s.run(&args);
    assert_ne!(refused.code, 0);
    assert!(refused.stderr.contains("Unrecognized"));
    assert_eq!(fs::read_to_string(s.path(DROP_IN)).unwrap(), "# unmanaged");
    assert_eq!(before, s.actions());
}

#[test]
fn keyed_vault_stays_manual_and_never_installs_a_password_credential() {
    use vaultos_core::{KdfParams, SecretKey, SecretString, Store};
    let s = Server::new(Env::new());
    let key = SecretKey::generate();
    Store::new(&s.env.data)
        .unwrap()
        .create(&SecretString::new(PW), Some(&key), KdfParams::FLOOR)
        .unwrap();
    let file = s.env.path("second-factor");
    fs::write(&file, key.display().expose()).unwrap();
    assert_ne!(s.run(&["--no-sync"]).code, 0);
    let denied = s.run(&["--no-sync", "--secret-key-file", &file, "--auto-unlock"]);
    assert_ne!(denied.code, 0);
    assert!(denied.stderr.contains("password-only"));
    assert!(!s.path(CREDENTIAL).exists());
    assert!(s.actions().is_empty());
    let out = s.succeeds(&["--no-sync", "--secret-key-file", &file]);
    assert!(!out.stdout.contains(key.display().expose()));
    assert!(!out.stderr.contains(key.display().expose()));
}

fn local_git(env: &Env, args: &[&str]) {
    let status = piped(
        command_for(env, "git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .args(args),
        "",
    );
    assert_eq!(status.code, 0, "{}", status.stderr);
}

fn human(env: &Env, args: &[&str]) -> serde_json::Value {
    let out = piped(
        command(env)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .arg("--password-stdin")
            .args(args),
        &format!("{PW}\n"),
    );
    assert_private(&out);
    out.json()
}

fn group(owner: &Env) -> (String, String) {
    let remote = owner.path("group.git");
    local_git(owner, &["init", "--bare", "--quiet", "-b", "main", &remote]);
    let me = human(
        owner,
        &[
            "sync",
            "pair",
            "--repo",
            &remote,
            "--label",
            "Owner",
            "--non-interactive",
        ],
    );
    (remote, me["identity"]["code"].as_str().unwrap().to_owned())
}

fn pending_ids(out: &Out) -> (&str, &str) {
    assert_eq!(out.code, 2, "{}", out.stderr);
    pairing_code(&out.stdout)
}

fn pairing_code(text: &str) -> (&str, &str) {
    let line = text
        .lines()
        .find_map(|line| line.strip_prefix("Server pairing code "))
        .unwrap();
    let (code, rest) = line.split_once(" (device ").unwrap();
    let id = rest.strip_suffix(").").unwrap();
    assert_eq!(code.len(), 19);
    (code, id)
}

#[test]
fn pairing_resumes_clone_identity_request_and_approval_and_preserves_running_service() {
    let owner = Env::with_vault();
    let (remote, code) = group(&owner);
    let s = Server::new(Env::new());
    let checkout = s.env.path("data/sync-repository");
    // An interruption immediately after cloning, before saving a device key.
    fs::create_dir(&s.env.data).unwrap();
    local_git(&s.env, &["clone", "--quiet", "--", &remote, &checkout]);
    let args = ["--repo", &remote, "--label", "Server", "--code", &code];
    let wrong_repo = s.run(&["--repo", "different", "--label", "Server", "--code", &code]);
    assert_ne!(wrong_repo.code, 0);
    assert!(!s.env.data.join(VAULT_FILE).exists());
    let wrong_code = s.run(&["--repo", &remote, "--label", "Server", "--code", "wrong"]);
    assert!(
        wrong_code.stderr.contains("codes do not match"),
        "{}",
        wrong_code.stderr
    );
    let me = human(&s.env, &["sync", "identity"]);
    let id = me["id"].as_str().unwrap();
    // Simulate losing the last public write of init. No secret keys are changed.
    fs::remove_file(Path::new(&checkout).join(format!("machines/{id}.json"))).unwrap();
    let request = s.run(&args);
    let (server_code, server_id) = pending_ids(&request);
    assert_eq!(server_id, id);
    assert_eq!(server_code, me["code"]);
    assert!(request.stdout.contains("agent-server"));
    let blocked = s.run(&args);
    assert!(blocked.stderr.contains("--stop-backend"));
    assert!(!s.actions().contains("stop"));
    let mut resume = args.to_vec();
    resume.push("--stop-backend");
    let retry = s.run(&resume);
    assert_eq!(pending_ids(&retry), (server_code, server_id));
    let approval = human(
        &owner,
        &[
            "sync",
            "pair",
            server_id,
            "--code",
            server_code,
            "--role",
            "agent-server",
            "--non-interactive",
        ],
    );
    assert_eq!(approval["delivered"], true);
    let finish = s.succeeds(&resume);
    assert!(finish.stdout.contains("Verified the agent-server role"));
    let projects = human(&s.env, &["projects"]);
    assert!(projects
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "Example App"));
    let before = s.actions();
    let repeat = s.succeeds(&args);
    assert!(repeat.stdout.contains("existing agent-server pairing"));
    assert_eq!(before, s.actions());
}

#[test]
fn an_empty_remote_cannot_turn_a_server_into_an_owner() {
    let s = Server::new(Env::with_vault());
    let remote = s.env.path("empty.git");
    local_git(
        &s.env,
        &["init", "--bare", "--quiet", "-b", "main", &remote],
    );
    let err = s.run(&["--repo", &remote, "--label", "Server", "--code", "wrong"]);
    assert_ne!(err.code, 0);
    assert!(err.stderr.contains("remote is empty"), "{}", err.stderr);
    assert!(!s.path("data/sync-repository/.git").exists());
    assert!(s.actions().is_empty());
    s.succeeds(&["--no-sync"]);
}

#[test]
fn guided_pairing_in_one_session_respects_the_owners_project_review() {
    let owner = Env::with_vault();
    let shared = piped(
        command(&owner).args(["--password-stdin", "add", "Shared", "SHARED_KEY"]),
        &format!("{PW}\n{VALUE}\n"),
    );
    assert_private(&shared);
    assert_eq!(shared.code, 0);
    let (remote, code) = group(&owner);
    let s = Server::new(Env::new());
    let mut cmd = s.command();
    cmd.args([
        "--repo",
        &remote,
        "--label",
        "Server",
        "--auto-sync",
        "--auto-unlock",
        "--enable-linger",
        "--connect",
        "codex",
        "--connect",
        "claude",
    ]);
    let mut tty = Pty::start(cmd);
    tty.until("New master password: ");
    tty.line(PW);
    tty.until("Confirm new password: ");
    tty.line(PW);
    tty.until("Enter the pairing code displayed on that device");
    tty.line(&code);
    tty.confirm_change();
    assert!(tty.output().contains("Enable unattended unlock"));
    assert!(tty.output().contains("agent-server"));
    tty.until("Has the owner approved");
    assert_eq!(human(&s.env, &["status", "--json"])["unlocked"], true);
    let (server_code, server_id) = pairing_code(tty.output());
    let approval = human(
        &owner,
        &[
            "sync",
            "pair",
            server_id,
            "--code",
            server_code,
            "--role",
            "agent-server",
            "--restrict",
            "Example App",
            "--non-interactive",
        ],
    );
    assert_eq!(approval["delivered"], true);
    tty.line("yes");
    let output = tty.finish(0);
    assert!(!output.contains(PW) && !output.contains(VALUE));
    assert!(output.contains("Automatic sync enabled."));
    assert!(output.contains("Health check passed"));
    assert_eq!(output.matches("New master password: ").count(), 1);
    assert_eq!(output.matches("Confirm new password: ").count(), 1);
    assert!(!output.contains("Master password: "));
    let projects = human(&s.env, &["projects"]);
    let listed = projects.as_array().unwrap();
    assert!(listed.iter().all(|p| p["name"] != "Example App"));
    assert!(listed.iter().any(|p| p["name"] == "Shared"));
    let agents = human(&s.env, &["agents", "list"]);
    assert_eq!(agents.as_array().unwrap().len(), 2);
    assert!(agents
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["projects"] == serde_json::json!([]) && a["allProjects"] == false));
}

#[test]
fn interrupted_tool_edit_rechecks_the_config_and_reuses_the_saved_identity() {
    let s = Server::new(Env::with_vault());
    s.mark("edit-config");
    let args = [
        "--no-sync",
        "--enable-linger",
        "--connect",
        "codex",
        "--update-config",
    ];
    let first = s.run(&args);
    assert_ne!(first.code, 0);
    assert!(
        first.stderr.contains("configuration is incomplete"),
        "{}",
        first.stderr
    );
    assert_eq!(
        fs::read_to_string(s.path(".codex/config.toml")).unwrap(),
        "# another editor\n"
    );
    let token = s.path("data/agents/codex.token");
    let original = fs::read(&token).unwrap();
    s.succeeds(&args);
    assert!(fs::read(&token).unwrap() == original);
    assert_eq!(
        fs::read_to_string(s.path(".codex/config.toml.vaultos.bak")).unwrap(),
        "# another editor\n"
    );
    assert_eq!(s.actions(), "enable\nstart\nlinger\n");
}

#[test]
fn noninteractive_setup_rejects_missing_choices_extra_input_and_different_units() {
    let s = Server::new(Env::new());
    for args in [
        vec!["--no-sync", "--password-stdin"],
        vec!["--no-sync", "--non-interactive"],
        vec!["--password-stdin", "--non-interactive"],
        vec!["--password-stdin", "--non-interactive", "--no-sync"],
    ] {
        let out = piped(s.command().args(args), &format!("{PW}\n{VALUE}\n"));
        assert_private(&out);
        assert_ne!(out.code, 0);
    }
    let unit = s.path(".config/systemd/user/vaultosd.service");
    let original = fs::read_to_string(&unit).unwrap();
    let other = original.replace(s.env.data.to_str().unwrap(), &s.env.path("other"));
    fs::write(&unit, &other).unwrap();
    let failure = s.run(FULL);
    assert!(failure.stderr.contains("different vault"));
    assert_eq!(fs::read_to_string(&unit).unwrap(), other);
    assert!(!s.env.data.exists());
    assert!(s.actions().is_empty());
}

#[test]
fn setup_never_replaces_files_created_while_encryption_was_running() {
    for (marker, file, other, text) in [
        (
            "competing-credential",
            CREDENTIAL,
            DROP_IN,
            "created during encryption",
        ),
        (
            "competing-drop-in",
            DROP_IN,
            CREDENTIAL,
            "# another manager",
        ),
    ] {
        let s = Server::new(Env::with_vault());
        s.mark(marker);
        let out = s.run(&["--no-sync", "--auto-unlock"]);
        assert_ne!(out.code, 0);
        assert!(out.stderr.contains("changed during encryption"));
        assert!(fs::read_to_string(s.path(file)).unwrap().trim() == text);
        assert!(!s.path(other).exists());
        assert_eq!(s.actions(), "encrypt\n");
    }
}

#[test]
fn an_existing_owner_or_missing_pairing_choices_fail_before_installing_a_credential() {
    let s = Server::new(Env::with_vault());
    let missing = s.run(&["--auto-unlock"]);
    assert_ne!(missing.code, 0);
    assert!(missing.stderr.contains("--repo"));
    assert!(!s.path(CREDENTIAL).exists());
    group(&s.env);
    let owner = s.run(&["--auto-unlock"]);
    assert_ne!(owner.code, 0);
    assert!(owner.stderr.contains("already a sync owner"));
    assert!(!s.path(CREDENTIAL).exists());
    assert!(s.actions().is_empty());
    assert_eq!(human(&s.env, &["sync", "identity"])["role"], "owner");
}

#[test]
fn interrupted_restarts_restore_the_original_service_before_exit() {
    let s = Server::new(Env::with_vault());
    s.succeeds(&["--no-sync"]);
    for (signal, code) in [("INT", 130), ("TERM", 143), ("HUP", 129)] {
        let marker = format!("during-stop-{signal}");
        s.mark(&marker);
        let out = s.run(&["--no-sync", "--auto-unlock", "--stop-backend"]);
        assert_eq!(out.code, code, "{signal} {}", out.stderr);
        assert!(out.stderr.contains("interrupted"));
        assert!(out.stderr.contains("running and unlocked"));
        assert!(s.actions().ends_with("stop\ndaemon-reload\nstart\n"));
        assert_eq!(human(&s.env, &["status", "--json"])["unlocked"], true);
        assert!(!s.path(CREDENTIAL).exists() && !s.path(DROP_IN).exists());
        fs::remove_file(s.path(&marker)).unwrap();
    }
    s.succeeds(&["--no-sync", "--auto-unlock", "--stop-backend"]);
    assert!(s.path(CREDENTIAL).exists());
}

#[test]
fn the_service_stays_unlocked_at_both_pairing_prompts_and_on_terminal_interrupts() {
    use nix::sys::signal::Signal;
    let s = Server::new(Env::with_vault());
    s.succeeds(&["--no-sync"]);
    let owner = Env::with_vault();
    let (remote, code) = group(&owner);
    let prompt = || {
        let mut cmd = s.command();
        cmd.args([
            "--repo",
            &remote,
            "--label",
            "Server",
            "--stop-backend",
            "--auto-sync",
            "--auto-unlock",
            "--enable-linger",
            "--connect",
            "codex",
            "--connect",
            "claude",
        ]);
        let mut tty = Pty::start(cmd);
        tty.until("Master password: ");
        tty.line(PW);
        tty.until("Enter the pairing code");
        assert_eq!(s.actions(), "enable\nstart\n");
        assert_eq!(human(&s.env, &["status", "--json"])["unlocked"], true);
        tty
    };
    let tty = prompt();
    tty.signal(Signal::SIGINT);
    assert!(!tty.finish(130).contains(PW));
    assert!(!s.path(CREDENTIAL).exists());
    let mut tty = prompt();
    tty.line(&code);
    tty.confirm_change();
    tty.until("Has the owner approved");
    assert!(s
        .actions()
        .ends_with("stop\nencrypt\ndaemon-reload\nstart\n"));
    assert_eq!(human(&s.env, &["status", "--json"])["unlocked"], true);
    tty.signal(Signal::SIGHUP);
    let text = tty.finish(129);
    assert!(!text.contains(PW) && !text.contains(VALUE));
    assert_eq!(human(&s.env, &["status", "--json"])["unlocked"], true);
    assert!(s.path(CREDENTIAL).is_file());
}

#[test]
fn wrong_sponsor_code_installs_no_credential_and_restores_an_unlocked_server() {
    let owner = Env::with_vault();
    let (remote, code) = group(&owner);
    let s = Server::new(Env::with_vault());
    s.succeeds(&["--no-sync"]);
    let mut args = [
        "--auto-unlock",
        "--stop-backend",
        "--repo",
        &remote,
        "--label",
        "Server",
        "--code",
        "wrong",
    ];
    let failed = s.run(&args);
    assert_ne!(failed.code, 0);
    assert!(failed.stderr.contains("codes do not match"));
    assert!(failed.stderr.contains("running and unlocked"));
    assert!(!s.path(CREDENTIAL).exists() && !s.path(DROP_IN).exists());
    assert_eq!(s.actions(), "enable\nstart\nstop\ndaemon-reload\nstart\n");
    assert_eq!(human(&s.env, &["status", "--json"])["unlocked"], true);
    assert_eq!(human(&s.env, &["projects"])[0]["name"], "Example App");
    args[7] = &code;
    pending_ids(&s.run(&args));
    assert!(s.path(CREDENTIAL).is_file() && s.path(DROP_IN).is_file());
    assert_eq!(s.actions().matches("encrypt").count(), 1);
}

#[test]
fn setup_reports_an_unsuccessful_recovery_and_can_resume() {
    let s = Server::new(Env::with_vault());
    s.succeeds(&["--no-sync"]);
    s.mark("fail-encrypt");
    s.mark("fail-start");
    let out = s.run(&["--no-sync", "--auto-unlock", "--stop-backend"]);
    assert_ne!(out.code, 0);
    assert!(out.stderr.contains("Cannot encrypt"));
    assert!(out.stderr.contains("vaultosd is stopped"));
    assert!(s
        .actions()
        .ends_with("stop\nencrypt\ndaemon-reload\nstart\n"));
    fs::remove_file(s.path("fail-start")).unwrap();
    s.succeeds(&["--no-sync"]);
    assert_eq!(human(&s.env, &["status", "--json"])["unlocked"], true);
}

#[test]
fn enabling_unattended_unlock_requires_an_explicit_terminal_challenge() {
    let s = Server::new(Env::with_vault());
    for approve in [false, true] {
        let mut cmd = command(&s.env);
        cmd.env("PATH", s.path("fake-bin"))
            .args(["server", "auto-unlock", "enable"]);
        let mut tty = Pty::start(cmd);
        tty.until("Master password: ");
        tty.line(PW);
        tty.until("Enable unattended unlock");
        if approve {
            tty.confirm_change();
        } else {
            tty.until(" to confirm: ");
            tty.line("yes");
        }
        let text = tty.finish(if approve { 0 } else { 1 });
        assert!(!text.contains(PW));
        assert_eq!(s.path(CREDENTIAL).exists(), approve);
        assert_eq!(s.path(DROP_IN).exists(), approve);
    }
    assert_eq!(s.actions(), "encrypt\n");
}

#[test]
fn device_admission_and_promotion_show_the_target_and_require_a_fresh_code() {
    let owner = Env::with_vault();
    let (remote, code) = group(&owner);
    let s = Server::new(Env::new());
    let output = s.run(&["--repo", &remote, "--label", "Server", "--code", &code]);
    let (server_code, id) = pending_ids(&output);
    let prompt = |args: &[&str]| {
        let mut cmd = command(&owner);
        cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .args(args);
        let mut tty = Pty::start(cmd);
        tty.until("Master password: ");
        tty.line(PW);
        tty
    };
    let mut tty = prompt(&[
        "sync",
        "pair",
        id,
        "--code",
        server_code,
        "--role",
        "agent-server",
        "--skip-restrictions",
    ]);
    tty.until("addDevice");
    tty.confirm_change();
    let text = tty.finish(0);
    assert!(text.contains(id) && text.contains("sharedProjects") && !text.contains(PW));
    let mut tty = prompt(&["sync", "role", id, "owner"]);
    tty.until("promoteDevice");
    tty.until(" to confirm: ");
    tty.line("yes");
    let canceled = tty.finish(1);
    assert!(canceled.contains(id) && canceled.contains("Confirmation did not match"));
    assert!(!canceled.contains(PW));
    let mut tty = prompt(&["sync", "scope", "set", "Example App", "--devices", "all"]);
    tty.until("shareProject");
    tty.until(" to confirm: ");
    tty.line("no");
    let canceled = tty.finish(1);
    assert!(canceled.contains("Example App") && canceled.contains("Confirmation did not match"));
}
