//! A server and a paired owner with their own vaults, daemon sockets,
//! checkouts and CLI processes. No dependency on an installed VaultOS.
use super::*;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::process::CommandExt;
use std::process::Child;
use std::sync::mpsc;
use vaultos_daemon::server::{run_embedded, Handle};
use vaultos_sync::Sync;

struct Device {
    handle: Handle,
    done: mpsc::Receiver<bool>,
    env: Env,
}

impl Drop for Device {
    fn drop(&mut self) {
        self.handle.shutdown();
        let _ = self.done.recv_timeout(Duration::from_secs(10));
    }
}

fn setup(home: &Env, remote: &Path, label: &str) -> (Store, Sync, Value) {
    let mut store = Store::new(&home.data).expect("store");
    store
        .create(&SecretString::new(PW), None, KdfParams::FLOOR)
        .expect("vault");
    let sync = Sync::new(&home.data, &home.root.join("checkout"));
    let info = sync
        .setup(&mut store, remote.to_str().expect("path"), label)
        .expect("git");
    store
        .update_settings(
            serde_json::Map::from_iter([("autoSync".into(), json!({"enabled":true}))]),
            "human",
        )
        .expect("enable");
    (store, sync, info["identity"].clone())
}

fn pair() -> (Device, Device) {
    pair_with_scope(false)
}

fn pair_with_scope(restricted: bool) -> (Device, Device) {
    let owner = Env::new();
    let server = Env::new();
    let remote = server.root.join("remote.git");
    assert!(Command::new("git")
        .args(["init", "--bare", "--quiet", "-b", "main"])
        .arg(&remote)
        .env("HOME", &server.root)
        .status()
        .expect("git")
        .success());
    let (mut a, sa, ia) = setup(&owner, &remote, "Desktop");
    sa.push_remote(&mut a, None).expect("start");
    let (mut b, sb, ib) = setup(&server, &remote, "Server");
    sb.approve(
        &mut b,
        ia["id"].as_str().expect("id"),
        ia["code"].as_str().expect("code"),
    )
    .expect("pin");
    sb.push_remote(&mut b, None).expect("ask");
    sa.fetch().expect("fetch");
    sa.approve(
        &mut a,
        ib["id"].as_str().expect("id"),
        ib["code"].as_str().expect("code"),
    )
    .expect("admit");
    sa.push_remote(&mut a, None).expect("publish");
    sb.pull_remote(&mut b, false).expect("verify");
    b.create_project("Demo", "human").expect("project");
    if restricted {
        b.set_item(
            "Demo",
            &vaultos_core::Fields {
                key: "FIXTURE".into(),
                value: Some(SecretString::new("synthetic-only")),
                ..Default::default()
            },
            "human",
        )
        .expect("non-empty project");
        sb.push_remote(&mut b, None).expect("send project");
        sa.pull_remote(&mut a, false).expect("receive project");
        sa.scope_set(&mut a, "Demo", &[ib["id"].as_str().expect("server").into()])
            .expect("restrict to server");
        sb.pull_remote(&mut b, false).expect("receive scope");
    }
    drop((a, b));
    let owner = Device::start(owner);
    let server = Device::start(server);
    owner.round();
    (owner, server)
}

impl Device {
    fn start(env: Env) -> Self {
        let cfg = Config {
            data_dir: env.data.clone(),
            idle_lock: None,
            wait_for_owner: false,
            sync_repo: Some(env.root.join("checkout")),
            confirm: None,
        };
        let (ready, server) = mpsc::channel();
        let (ended, done) = mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("runtime");
            let result = rt.block_on(run_embedded(cfg, |h| ready.send(h).expect("ready")));
            let _ = ended.send(result.is_ok());
        });
        let handle = server
            .recv_timeout(Duration::from_secs(10))
            .expect("daemon");
        let device = Self { handle, done, env };
        device
            .owner()
            .owner("POST", "/unlock", Some(&json!({"password":PW})))
            .expect("unlock");
        device.round();
        device
    }

    fn owner(&self) -> Client {
        Client::with_token(self.env.data.clone(), None)
    }

    fn round(&self) {
        let end = Instant::now() + Duration::from_secs(20);
        while self.handle.sync_status()["running"] == true {
            assert!(Instant::now() < end, "daemon busy");
            std::thread::sleep(Duration::from_millis(50));
        }
        self.owner().owner("POST", "/sync", None).expect("sync");
        assert_ne!(self.handle.sync_status()["halted"], true);
    }

    fn command(&self, agent: bool, args: &[&str]) -> Command {
        let mut cmd = Command::new(if agent {
            env!("CARGO_BIN_EXE_vaultos-agent")
        } else {
            env!("CARGO_BIN_EXE_vaultos")
        });
        cmd.args(args)
            .current_dir(&self.env.work)
            .env("HOME", &self.env.root)
            .env("VAULTOS_DATA_DIR", &self.env.data)
            .env("VAULTOS_AGENT", "reader")
            .env_remove("VAULTOS_AGENT_TOKEN")
            .env_remove("VAULTOS_AGENT_TOKEN_FILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    fn spawn(&self, agent: bool, args: &[&str], stdin: &str) -> Child {
        let mut child = self.command(agent, args).spawn().expect("CLI");
        child
            .stdin
            .take()
            .expect("pipe")
            .write_all(stdin.as_bytes())
            .expect("input");
        child
    }

    fn decide(&self, server: &Self, choice: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.handle.remote_ids().is_empty() {
            assert!(Instant::now() < deadline, "no remote review");
            server.round();
            self.round();
            std::thread::sleep(Duration::from_millis(40));
        }
        let reviews = self.env.admin(&["approvals", "list"]).json();
        assert!(!reviews.to_string().contains(VALUE));
        let id = reviews[0]["id"].as_str().expect("review");
        let result = if choice == "deny" {
            self.env.admin(&["approvals", "deny", id])
        } else {
            self.env
                .admin(&["approvals", "approve", id, "--for", choice])
        };
        assert!(!result.stderr.contains(VALUE));
        assert_eq!(result.json()["status"], "queued");
        self.round();
        server.round();
    }
}

fn collect(mut child: Child, code: i32) -> Value {
    let end = Instant::now() + Duration::from_secs(20);
    while child.try_wait().expect("CLI status").is_none() {
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("CLI did not finish");
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    let out = child.wait_with_output().expect("output");
    assert_eq!(out.status.code(), Some(code));
    let text = String::from_utf8(out.stdout).expect("JSON");
    assert!(
        !text.contains(VALUE)
            && !text.contains(PW)
            && !text.contains("\"ticket\"")
            && !text.contains("\"token\"")
    );
    assert!(out.stderr.is_empty());
    serde_json::from_str(&text).expect("JSON")
}

#[test]
fn no_eligible_project_owner_refuses_remote_approval_immediately() {
    let (owner, server) = pair_with_scope(true);
    let refused = collect(
        server.spawn(
            false,
            &["--remote", "add", "Demo", "PRIVATE", "--wait", "60"],
            VALUE,
        ),
        6,
    );
    assert_eq!(refused["status"], "unavailable");
    assert!(refused["message"]
        .as_str()
        .is_some_and(|s| s.contains("password")));
    server.round();
    owner.round();
    assert!(owner.handle.remote_ids().is_empty());
    let keys = server.env.admin(&["keys", "Demo"]).json();
    assert_eq!(keys.as_array().expect("original fixture").len(), 1);
    assert_eq!(keys[0]["key"], "FIXTURE");
    confirm_at_terminal(
        &server,
        &["project", "rename", "Demo", "FromTerminal"],
        false,
    );
    server.round();
    owner.round();
    assert!(owner.handle.remote_ids().is_empty());
}

#[test]
fn remote_cli_approval_denial_pending_and_private_enrollment() {
    let (owner, server) = pair();
    let pending = collect(
        server.spawn(
            false,
            &["--remote", "add", "Demo", "KEY", "--wait", "0"],
            VALUE,
        ),
        9,
    );
    assert_eq!(pending["status"], "pending");
    assert!(pending["expiresAt"].is_number());
    owner.decide(&server, "once");
    assert_eq!(server.env.admin(&["keys", "Demo"]).json()[0]["key"], "KEY");

    let edit = server.spawn(
        false,
        &["edit", "Demo", "KEY", "--request-approval", "--wait", "30"],
        VALUE,
    );
    owner.decide(&server, "deny");
    assert_eq!(collect(edit, 7)["status"], "denied");

    let enroll = server.spawn(
        true,
        &[
            "--remote",
            "request-enroll",
            "reader",
            "--wait",
            "30",
            "--scopes",
            "read,add",
        ],
        "",
    );
    owner.decide(&server, "until-revoked");
    let saved = collect(enroll, 0);
    assert_eq!(saved["status"], "approved");
    assert_eq!(
        mode(Path::new(saved["tokenFile"].as_str().expect("file"))),
        0o600
    );
    let access = server.spawn(
        true,
        &[
            "request-access",
            "--project",
            "Demo",
            "--scope",
            "read",
            "--scope",
            "add",
            "--reason",
            "test",
            "--remote",
            "--wait",
            "30",
        ],
        "",
    );
    owner.decide(&server, "1h");
    assert_eq!(collect(access, 0)["approvalChoice"], "hour");
    let keys = collect(server.spawn(true, &["keys", "Demo"], ""), 0);
    assert_eq!(keys[0]["key"], "KEY");
    let addition = server.spawn(
        true,
        &["--remote", "--wait", "30", "add", "Demo", "AGENT_KEY"],
        VALUE,
    );
    owner.decide(&server, "once");
    let result = collect(addition, 0);
    assert_eq!(result["injectApproved"], true);
    assert_eq!(result["status"], "approved");
    let timed_out = server.spawn(
        true,
        &["request-enroll", "abandoned", "--remote", "--wait", "0"],
        "",
    );
    assert_eq!(collect(timed_out, 8)["status"], "canceled");
    assert!(!server.env.data.join("agents/abandoned.token").exists());
}

#[test]
fn remote_cli_enter_cancels_before_password_and_never_replays() {
    let (owner, server) = pair();
    confirm_at_terminal(&server, &["project", "create", "FromTerminal"], true);
    server.round();
    owner.round();
    assert!(owner.handle.remote_ids().is_empty());
}

fn confirm_at_terminal(server: &Device, args: &[&str], expect_wait: bool) {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty returns two fresh descriptors; only the parent keeps
    // the nonblocking master. Stdio duplicates the slave onto the child's fd 0.
    let (mut tty, terminal) = unsafe {
        use std::ptr::null_mut;
        assert_eq!(
            libc::openpty(&mut master, &mut slave, null_mut(), null_mut(), null_mut()),
            0
        );
        for fd in [master, slave] {
            assert_eq!(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        }
        assert_eq!(libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK), 0);
        (File::from_raw_fd(master), File::from_raw_fd(slave))
    };
    let mut command = server.command(false, args);
    command
        .stderr(terminal.try_clone().expect("terminal stderr"))
        .stdin(terminal);
    // SAFETY: after fork the child only makes async-signal-safe system calls.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().expect("terminal");
    drop(command);
    let (mut enter, mut typed) = (false, false);
    let mut transcript = String::new();
    let end = Instant::now() + Duration::from_secs(20);
    // Drain until exit. Darwin can block the session leader's exit while
    // unread output remains on the master.
    loop {
        let mut buf = [0u8; 1024];
        if let Ok(n) = tty.read(&mut buf) {
            transcript.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        if !enter && transcript.contains("Press Enter") {
            writeln!(tty).expect("Enter");
            enter = true;
        }
        if !typed && transcript.contains("Master password: ") {
            writeln!(tty, "{PW}").expect("password");
            typed = true;
        }
        if child.try_wait().expect("child").is_some() {
            break;
        }
        if Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("terminal wait timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(typed && !transcript.contains(PW));
    assert_eq!(enter, expect_wait);
    assert_eq!(transcript.contains("approval on your Mac"), expect_wait);
    if !expect_wait {
        assert!(transcript.contains("No paired owner has access"));
    }
    assert_eq!(collect(child, 0)["name"], "FromTerminal");
}

#[test]
fn remote_flag_is_explicit_bounded_and_fails_without_an_owner() {
    let env = Env::with_vault();
    let out = env.human(&["--remote", "project", "create", "Unpaired"], "");
    assert_eq!(out.code, 6);
    assert_eq!(
        serde_json::from_str::<Value>(&out.stdout).expect("JSON")["status"],
        "unavailable"
    );
    for args in [
        vec!["--remote", "--wait", "601", "projects"],
        vec!["--wait", "10", "project", "create", "Test"],
        vec!["--remote", "--password-stdin", "project", "create", "Test"],
        vec!["--remote", "approvals", "list"],
    ] {
        assert_eq!(env.human(&args, "").code, 2);
    }
}

#[test]
fn remote_cli_interrupt_termination_and_hangup_cancel_the_visible_request() {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    use std::os::unix::process::ExitStatusExt;

    let (owner, server) = pair();
    for signal in [Signal::SIGINT, Signal::SIGTERM, Signal::SIGHUP] {
        let mut child = server.spawn(
            false,
            &["--remote", "add", "Demo", "RETRY", "--wait", "60"],
            VALUE,
        );
        let deadline = Instant::now() + Duration::from_secs(25);
        while owner.handle.remote_ids().is_empty() {
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("interrupted approval never reached the owner");
            }
            server.round();
            owner.round();
            std::thread::sleep(Duration::from_millis(40));
        }
        let reviews = owner.env.admin(&["approvals", "list"]).json();
        assert_eq!(reviews.as_array().expect("reviews").len(), 1);
        let caller = reviews[0]["description"]["details"]
            .as_array()
            .expect("details")
            .iter()
            .find(|r| r[0] == "caller")
            .expect("caller")[1][0]
            .as_str()
            .expect("name");
        #[cfg(target_os = "linux")]
        assert!(
            caller == "Executable unavailable (process name \"vaultos\")"
                || caller.ends_with("/vaultos\"")
        );
        assert_ne!(caller, "vaultos");
        kill(Pid::from_raw(child.id().try_into().expect("pid")), signal).expect("signal");
        let end = Instant::now() + Duration::from_secs(10);
        while child.try_wait().expect("child").is_none() {
            if Instant::now() >= end {
                let _ = child.kill();
                let _ = child.wait();
                panic!("waiting client did not exit after {signal:?}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(child.wait().expect("exit").signal(), Some(signal as i32));
        server.round();
        owner.round();
        assert!(owner.handle.remote_ids().is_empty());
        assert_eq!(server.env.admin(&["keys", "Demo"]).json(), json!([]));
    }
}
