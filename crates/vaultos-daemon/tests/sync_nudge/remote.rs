//! Real daemons with separate data, socket and Git directories.
use super::*;
use vaultos_core::agents::Wildcards;

struct Pair {
    owner: Running,
    server: Running,
    agent: Client,
    other: Client,
    server_home: PathBuf,
    _root: tempfile::TempDir,
}

fn post(owner: &Client, path: &str, body: &Value) -> Value {
    owner
        .owner("POST", path, Some(body))
        .expect("owner request")
}

fn admin(owner: &Client, command: Value) -> Value {
    post(
        owner,
        "/human/admin",
        &json!({"password":PASSWORD, "command":command}),
    )
}

fn settle(device: &Running) {
    device.wait_for(15, |_| true);
    let _ = device.owner.owner("POST", "/sync", None).expect("round");
    device.wait_for(15, |s| s["state"] == "OK");
}

impl Pair {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("root");
        let [(owner_home, mut a, _), (server_home, mut b, _)] = paired(root.path());
        a.update_settings(
            serde_json::Map::from_iter([("autoSync".into(), json!({"enabled":true}))]),
            "human",
        )
        .expect("enable");
        for name in ["Project", "Other"] {
            b.create_project(name, "human").expect("project");
            b.set_item(
                name,
                &vaultos_core::Fields {
                    key: "FIXTURE".into(),
                    value: Some(SecretString::new("synthetic-only")),
                    ..Default::default()
                },
                "human",
            )
            .expect("item");
        }
        let mut enroll = |name: &str| {
            let issued = b
                .enrol_agent(
                    name,
                    Some(&["read".to_owned(), "add".to_owned()]),
                    &["Other".to_owned()],
                    &[],
                    Wildcards::default(),
                )
                .expect("agent");
            Client::with_token(b.data_dir().into(), Some(issued.token))
        };
        let agent = enroll("Reader");
        let other = enroll("Other agent");
        drop(a);
        drop(b);
        let owner = Running::start(&owner_home, "off");
        settle(&owner);
        let server = Running::start(&server_home, "off");
        settle(&server);
        settle(&owner);
        Self {
            owner,
            server,
            agent,
            other,
            server_home,
            _root: root,
        }
    }

    fn request(&self, command: Value) -> Value {
        post(
            &self.server.owner,
            "/remote/request",
            &json!({"command":{"command":command}}),
        )
    }

    fn reviews(&self) -> Vec<Value> {
        admin(&self.owner.owner, json!("remoteApprovals"))
            .as_array()
            .expect("list")
            .clone()
    }

    fn transfer(&self) -> Vec<Value> {
        settle(&self.server);
        settle(&self.owner);
        self.reviews()
    }

    fn decide(&self, review: &Value, choice: &str) {
        let result = admin(
            &self.owner.owner,
            json!({"decideRemote":{"id":review["id"],"choice":choice}}),
        );
        assert_eq!(result["status"], "queued");
        settle(&self.owner);
        settle(&self.server);
    }

    fn collect(&self, ask: &Value) -> Value {
        post(
            &self.server.owner,
            "/remote/status",
            &json!({"id":ask["id"],"ticket":ask["ticket"]}),
        )
    }

    fn access(&self, scope: &str) -> Value {
        self.agent
            .request(
                "POST",
                "/access/request",
                Some(&json!({
                    "project":"Project", "scopes":[scope], "reason":"Run a synthetic test"
                })),
            )
            .expect("ask for access")
    }

    fn stop(&mut self) {
        self.server
            .owner
            .owner("POST", "/shutdown", None)
            .expect("shutdown");
        let deadline = Instant::now() + Duration::from_secs(15);
        while self.server.child.try_wait().expect("exit").is_none() {
            assert!(Instant::now() < deadline, "daemon did not stop");
            std::thread::sleep(Duration::from_millis(30));
        }
        // Avoid an old Running::drop sending shutdown to the replacement.
        self.server.owner = Client::with_token(self.server_home.join("absent"), None);
    }

    fn restart(&mut self) {
        self.stop();
        self.start();
    }

    fn approved(&self, command: Value, choice: &str) -> Value {
        let ask = self.request(command);
        let reviews = self.transfer();
        assert_eq!(reviews.len(), 1);
        self.decide(&reviews[0], choice);
        let mut receipt = self.collect(&ask);
        assert_eq!(receipt["status"], "approved");
        receipt["result"].take()
    }

    fn start(&mut self) {
        self.server = Running::start(&self.server_home, "off");
        settle(&self.server);
    }
}

#[test]
fn remote_admin_applies_once_and_rejects_stale_or_canceled_changes() {
    let pair = Pair::new();
    let create = |key: &str| {
        json!({"set":{"project":"Project","key":key,"edit":false,
        "value":"synthetic-private-value","note":"synthetic-private-note"}})
    };
    let first = pair.request(create("NEW_KEY"));
    let second = pair.request(create("DENIED"));
    let reviews = pair.transfer();
    assert_eq!(reviews.len(), 2);
    let display = serde_json::to_string(&reviews).expect("display");
    assert!(!display.contains("synthetic-private"));
    assert!(display.contains("NEW_KEY"));
    assert!(display.contains("server"));
    assert!(!display.contains("digest"));
    assert!(pair
        .server
        .owner
        .owner(
            "POST",
            "/human/admin",
            Some(&json!({
                "password":PASSWORD,"command":"remoteApprovals"
            }))
        )
        .is_err());
    let choose = |key: &str| {
        reviews
            .iter()
            .find(|r| r.to_string().contains(key))
            .expect("review")
    };
    pair.decide(choose("NEW_KEY"), "once");
    assert_eq!(pair.collect(&first)["status"], "approved");
    assert_eq!(pair.collect(&first)["status"], "expired");
    pair.decide(choose("DENIED"), "deny");
    assert_eq!(pair.collect(&second)["status"], "denied");
    let keys = admin(&pair.server.owner, json!({"keys":{"project":"Project"}}));
    assert!(keys.to_string().contains("NEW_KEY"));
    assert!(!keys.to_string().contains("DENIED"));
    let stale = pair.request(create("NEW_KEY"));
    let change = pair.transfer();
    admin(&pair.server.owner, create("NEW_KEY"));
    pair.decide(&change[0], "once");
    assert_eq!(pair.collect(&stale)["status"], "changed");
    let canceled = pair.request(create("CANCELED"));
    let change = pair.transfer();
    let result = post(
        &pair.server.owner,
        "/remote/status",
        &json!({
            "id":canceled["id"], "ticket":canceled["ticket"], "cancel":true
        }),
    );
    assert_eq!(result["status"], "canceled");
    pair.decide(&change[0], "once");
    assert_eq!(pair.collect(&canceled)["status"], "expired");
    assert!(pair.transfer().is_empty());
    let keys = admin(&pair.server.owner, json!({"keys":{"project":"Project"}}));
    assert!(!keys.to_string().contains("CANCELED"));
}

#[test]
fn remote_project_choices_are_scoped_and_persist_only_as_authorized() {
    let mut pair = Pair::new();
    let ask = pair.access("read");
    assert!(ask.get("ticket").is_none());
    let query = json!({"id":ask["id"]});
    let other = pair
        .other
        .request("POST", "/remote/status", Some(&query))
        .expect("private status");
    assert_eq!(other["status"], "expired");
    let reviews = pair.transfer();
    assert_eq!(reviews.len(), 1);
    assert_eq!(reviews[0]["access"], true);
    pair.decide(&reviews[0], "once");
    let response = pair
        .agent
        .request("POST", "/remote/status", Some(&query))
        .expect("own status");
    assert_eq!(response["status"], "approved");
    assert!(pair.agent.request("GET", "/whoami", None).is_ok());
    let keys = "/projects/Project/secrets";
    std::thread::scope(|scope| {
        let race = || pair.agent.request("GET", keys, None).is_ok();
        let first = scope.spawn(race);
        let second = race();
        assert_ne!(first.join().expect("concurrent request"), second);
    });
    assert!(pair.agent.request("GET", keys, None).is_err());
    pair.access("read");
    let reviews = pair.transfer();
    pair.decide(&reviews[0], "hour");
    let before = pair.agent.request("GET", "/whoami", None).expect("whoami");
    let expires = &before["projectAccess"][0]["expiresAt"];
    assert!(expires.is_string());
    pair.restart();
    let after = pair.agent.request("GET", "/whoami", None).expect("whoami");
    assert_eq!(expires, &after["projectAccess"][0]["expiresAt"]);
    assert!(pair.agent.request("GET", keys, None).is_ok());
    pair.access("reveal");
    let reviews = pair.transfer();
    pair.decide(&reviews[0], "until-revoked");
    let reveal = |name: &str| {
        pair.agent
            .request(
                "POST",
                "/reveal",
                Some(&json!({"project":name,"key":"FIXTURE"})),
            )
            .is_ok()
    };
    assert!(reveal("Project"));
    assert!(!reveal("Other"), "never broaden a scope to other projects");
    admin(
        &pair.server.owner,
        json!({"grant":{"name":"Reader", "projects":{"add":[],"remove":["Project"]}}}),
    );
    assert!(!reveal("Project"));
    assert!(pair.agent.request("GET", keys, None).is_err());
}

#[test]
fn remote_agent_added_keys_are_reviewed_without_exposing_other_agents_requests() {
    let pair = Pair::new();
    let out = pair
        .agent
        .request(
            "POST",
            "/projects/Other/secrets",
            Some(&json!({"key":"NEW_KEY","value":"synthetic-private-value"})),
        )
        .expect("add");
    assert_eq!(out["injectApproved"], false);
    let query = json!({"id":out["approval"]["id"]});
    let status = |c: &Client| {
        c.request("POST", "/remote/status", Some(&query))
            .expect("status")["status"]
            .take()
    };
    assert_eq!(status(&pair.agent), "pending");
    assert_eq!(status(&pair.other), "expired");
    assert_eq!(
        pair.agent
            .request("GET", "/pending", None)
            .expect("pending")[0]["key"],
        "NEW_KEY"
    );
    assert_eq!(
        pair.other
            .request("GET", "/pending", None)
            .expect("private list"),
        json!([])
    );
    let reviews = pair.transfer();
    assert_eq!(reviews.len(), 1);
    let review = &reviews[0];
    assert_eq!(review["description"]["command"], "approve-keys");
    let displayed = review.to_string();
    assert!(displayed.contains("Reader") && displayed.contains("NEW_KEY"));
    assert!(!displayed.contains("synthetic-private"));
    for client in [&pair.agent, &pair.other] {
        for path in ["/remote/available", "/remote/request", "/human/admin"] {
            let e = client.request("POST", path, Some(&json!({
                "password":PASSWORD, "command":{"decideRemote":{"id":review["id"],"choice":"once"}}
            }))).expect_err("agent refused");
            assert_eq!(e.status, Some(403));
        }
    }
    pair.decide(review, "once");
    assert_eq!(status(&pair.agent), "approved");
    assert_eq!(status(&pair.agent), "expired");
    assert_eq!(
        pair.agent
            .request("GET", "/pending", None)
            .expect("approved"),
        json!([])
    );
    assert!(pair.transfer().is_empty());
}

#[test]
fn remote_enrollment_is_delivered_privately_and_spent_once_even_after_restart() {
    let mut pair = Pair::new();
    let enroll =
        json!({"enroll":{"name":"NewAgent","scopes":["read"],"projects":{"only":["Project"]}}});
    let result = pair.approved(enroll.clone(), "once");
    let (token, summary) = Client::take_enrollment(result).expect("credential");
    assert!(!summary.to_string().contains(token.expose()));
    let enrolled = Client::with_token(pair.server_home.join("data"), Some(token));
    pair.restart();
    assert_eq!(
        enrolled.request("GET", "/whoami", None).expect("identity")["oneUse"],
        true
    );
    assert!(enrolled
        .request("GET", "/projects/Project/secrets", None)
        .is_ok());
    assert!(enrolled
        .request("GET", "/projects/Project/secrets", None)
        .is_err());
    pair.restart();
    assert!(enrolled.request("GET", "/projects", None).is_err());

    let reissue = pair.approved(enroll, "hour");
    let (token, summary) = Client::take_enrollment(reissue).expect("issued");
    assert_eq!(summary["oneUse"], false);
    assert!(summary["credentialExpiresAt"].is_string());
    let hour = Client::with_token(pair.server_home.join("data"), Some(token));
    let expires =
        hour.request("GET", "/whoami", None).expect("timed")["credentialExpiresAt"].clone();
    assert!(expires.is_string());
    pair.restart();
    assert_eq!(
        hour.request("GET", "/whoami", None).expect("timed")["credentialExpiresAt"],
        expires
    );
    assert!(hour
        .request("GET", "/projects/Project/secrets", None)
        .is_ok());
    hour.request(
        "POST",
        "/access/request",
        Some(&json!({
            "project":"Other","scopes":["read"],"reason":"Check another project"
        })),
    )
    .expect("a live hourly enrollment can ask for a separate project");
    let reviews = pair.transfer();
    assert!(reviews[0]["description"]["details"]
        .to_string()
        .contains("credentialExpiresAt"));
    pair.decide(&reviews[0], "once");
    assert!(hour.request("GET", "/projects/Other/secrets", None).is_ok());
    assert!(hour
        .request("GET", "/projects/Other/secrets", None)
        .is_err());
    assert_eq!(
        hour.request("GET", "/whoami", None).expect("identity")["credentialExpiresAt"],
        expires
    );
    pair.approved(json!({"revoke":{"name":"NewAgent"}}), "once");
    assert!(hour.request("GET", "/whoami", None).is_err());
}

#[test]
fn remote_approval_of_a_project_request_and_an_enrollment_preserves_the_review() {
    let pair = Pair::new();
    let result = pair.approved(
        json!({"connect":{"name":"Connected","projects":["Project"],"dryRun":false}}),
        "until-revoked",
    );
    let (token, summary) = Client::take_enrollment(result).expect("new connection");
    assert_eq!(summary["awaitingEnrollment"], false);
    assert!(summary["pending"].as_array().is_some_and(Vec::is_empty));
    let client = Client::with_token(pair.server_home.join("data"), Some(token.clone()));
    assert!(client
        .request("GET", "/projects/Project/secrets", None)
        .is_ok());
    let result = pair.approved(json!({"connect":{"name":"Connected","projects":["Other"],"token":token.expose(),"dryRun":false}}),"once");
    assert!(result.get("token").is_none());
    assert!(client
        .request("GET", "/projects/Other/secrets", None)
        .is_ok());
    assert!(client
        .request("GET", "/projects/Other/secrets", None)
        .is_err());
    assert!(client
        .request("GET", "/projects/Project/secrets", None)
        .is_ok());
}

#[test]
fn remote_lost_operation_with_an_outstanding_approval_expires_after_restart() {
    let mut pair = Pair::new();
    let ask = pair.request(json!({"createProject":{"name":"NeverCreated"}}));
    let reviews = pair.transfer();
    pair.stop();
    let r = admin(
        &pair.owner.owner,
        json!({"decideRemote":{"id":reviews[0]["id"],"choice":"once"}}),
    );
    assert_eq!(r["status"], "queued");
    settle(&pair.owner);
    pair.start();
    assert_eq!(pair.collect(&ask)["status"], "expired");
    assert!(!admin(&pair.server.owner, json!("projects"))
        .to_string()
        .contains("NeverCreated"));
    assert!(pair.transfer().is_empty());
}

#[test]
fn remote_count_size_rate_and_role_limits_apply_before_display() {
    let pair = Pair::new();
    let request = |name: &str| json!({"command":{"command":{"createProject":{"name":name}}}});
    assert_eq!(
        pair.owner
            .owner
            .owner("POST", "/remote/request", Some(&request("No")))
            .expect_err("owner cannot submit")
            .status,
        Some(503)
    );
    let submit = |name: &str| {
        pair.server
            .owner
            .owner("POST", "/remote/request", Some(&request(name)))
    };
    assert_eq!(
        submit(&"A".repeat(2 * 1024 * 1024 + 1))
            .expect_err("size")
            .status,
        Some(413)
    );
    for command in [
        json!("remoteApprovals"),
        json!("projects"),
        json!({"decideRemote":{"id":"x","choice":"once"}}),
    ] {
        let r = pair.server.owner.owner(
            "POST",
            "/remote/request",
            Some(&json!({"command":{"command":command}})),
        );
        assert!(r.is_err());
    }
    let asks: Vec<_> = (0..8)
        .map(|i| submit(&format!("Fixture{i}")).expect("within count"))
        .collect();
    assert_eq!(submit("Full").expect_err("count").status, Some(429));
    assert_eq!(pair.transfer().len(), 8);
    for ask in asks {
        let result = post(
            &pair.server.owner,
            "/remote/status",
            &json!({"id":ask["id"],"ticket":ask["ticket"],"cancel":true}),
        );
        assert_eq!(result["status"], "canceled");
    }
    let _ = submit("Last").expect("within minute budget");
    assert_eq!(submit("Flood").expect_err("rate").status, Some(429));
    // Independent receiving-side budget is eight new reviews per server per minute.
    assert!(pair.transfer().is_empty());
}

#[test]
fn remote_admin_import_grant_and_project_mutations_use_exact_commands() {
    let pair = Pair::new();
    pair.approved(json!({"createProject":{"name":"Imported"}}), "once");
    let command = json!({"importEnv":{"project":"Imported","contents":"FIRST=synthetic-private-value\nSECOND=other-synthetic-value\n"}});
    let ask = pair.request(command);
    let reviews = pair.transfer();
    assert_eq!(reviews.len(), 1);
    let shown = reviews[0].to_string();
    assert!(
        shown.contains("FIRST") && shown.contains("SECOND") && !shown.contains("private-value")
    );
    pair.decide(&reviews[0], "once");
    assert_eq!(pair.collect(&ask)["status"], "approved");
    pair.approved(json!({"set":{"project":"Imported","key":"FIRST","value":"updated-synthetic-value","edit":true}}),"once");
    pair.approved(
        json!({"remove":{"project":"Imported","key":"FIRST"}}),
        "once",
    );
    pair.approved(
        json!({"renameProject":{"project":"Imported","name":"Renamed"}}),
        "once",
    );
    pair.approved(
        json!({"grant":{"name":"Reader","projects":{"add":["Renamed"],"remove":[]}}}),
        "once",
    );
    let keys = pair
        .agent
        .request("GET", "/projects/Renamed/secrets", None)
        .expect("permitted");
    assert_eq!(keys.as_array().expect("keys").len(), 1);
    assert_eq!(keys[0]["key"], "SECOND");
    pair.approved(
        json!({"deleteProject":{"project":"Renamed","confirmed":true}}),
        "once",
    );
    assert!(pair
        .agent
        .request("GET", "/projects/Renamed/secrets", None)
        .is_err());
}

#[test]
fn remote_hour_deadlines_fail_closed_on_both_sides_of_a_restart() {
    use vaultos_core::agents::DurationGrant;
    use vaultos_sync::approvals::now;
    let mut pair = Pair::new();
    pair.stop();
    let data = pair.server_home.join("data");
    let mut store = Store::new(&data).expect("store");
    store
        .unlock(&SecretString::new(PASSWORD), None)
        .expect("unlock");
    let agent = store.find_agent("Reader").expect("lookup").expect("reader");
    let (project, _) = store
        .find_project("Project")
        .expect("lookup")
        .expect("project");
    let issued = store
        .enrol_agent(
            "Timed",
            Some(&["read".into()]),
            &["Project".into()],
            &[],
            Wildcards::default(),
        )
        .expect("enroll");
    for start in [now() - 3600, now() + 600, u64::MAX] {
        assert!(store
            .grant_scoped(
                &agent.id,
                &project,
                &["read".into()],
                DurationGrant::Hour { issued: start }
            )
            .is_err());
        assert!(store.limit_enrollment(&issued.id, start, false).is_err());
    }

    // Seed the final few seconds of the signed hour, without a test clock
    // override in the production authorization path.
    let start = now() - 3595;
    store
        .grant_scoped(
            &agent.id,
            &project,
            &["read".into()],
            DurationGrant::Hour { issued: start },
        )
        .expect("hour");
    store
        .limit_enrollment(&issued.id, start, false)
        .expect("limited");
    let limited = store
        .authenticate_agent(issued.token.expose())
        .expect("auth")
        .expect("live");
    assert!(
        limited.token_hash.is_empty(),
        "legacy clients must fail closed"
    );
    let timed = Client::with_token(data, Some(issued.token));
    drop(store);
    pair.start();
    let keys = "/projects/Project/secrets";
    let deadline = Instant::now() + Duration::from_secs(10);
    while now() < start + 3600 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(50));
    }
    for _ in 0..2 {
        assert!(timed.request("GET", "/whoami", None).is_err());
        assert!(pair.agent.request("GET", keys, None).is_err());
        assert!(pair
            .agent
            .request("GET", "/projects/Other/secrets", None)
            .is_ok());
        pair.restart();
    }
}

fn nudged_receiver(is_owner: bool) {
    let root = tempfile::tempdir().expect("root");
    let [(primary, mut a, _), (server, b, _)] = paired(root.path());
    a.update_settings(
        serde_json::Map::from_iter([("autoSync".into(), json!({"enabled":true}))]),
        "human",
    )
    .expect("enable");
    drop((a, b));
    // Loopback accepts only the explicitly selected test port. Start the
    // receiver first so that it owns that port for this half of the trip.
    let address = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("port")
        .local_addr()
        .expect("address")
        .to_string();
    let (first, second) = if is_owner {
        (&primary, &server)
    } else {
        (&server, &primary)
    };
    let receiver = Running::start(first, &address);
    receiver.wait_for(15, |s| s["state"] == "OK");
    let sender = Running::start(second, &address);
    sender.wait_for(15, |s| s["state"] == "OK");
    let (owner, server) = if is_owner {
        (&receiver, &sender)
    } else {
        (&sender, &receiver)
    };
    let started = Instant::now();
    let request = post(
        &server.owner,
        "/remote/request",
        &json!({"command":{"command":{"createProject":{"name":"Immediate"}}}}),
    );
    if !is_owner {
        settle(server);
        settle(owner);
        let list = admin(&owner.owner, json!("remoteApprovals"));
        assert!(list[0]["id"].is_string());
        admin(
            &owner.owner,
            json!({"decideRemote":{"id":list[0]["id"],"choice":"once"}}),
        );
    }
    // No manual round or background interval on the receiving side.
    loop {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "nudge did not deliver the approval"
        );
        if is_owner {
            let list = admin(&owner.owner, json!("remoteApprovals"));
            if list[0]["id"].is_string() {
                assert_eq!(list[0]["description"]["command"], "create-project");
                break;
            }
        } else {
            let reply = post(
                &server.owner,
                "/remote/status",
                &json!({"id":request["id"],"ticket":request["ticket"]}),
            );
            if reply["status"] == "approved" {
                break;
            }
            assert_eq!(reply["status"], "pending");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn remote_request_reaches_a_nudged_owner_before_the_poll() {
    nudged_receiver(true);
}

#[test]
fn remote_decision_reaches_a_nudged_server_before_the_poll() {
    nudged_receiver(false);
}

#[test]
fn remote_disabled_unpaired_and_locked_refuse_immediately() {
    let root = tempfile::tempdir().expect("root");
    let data = root.path().join("data");
    let mut store = Store::new(&data).expect("store");
    store
        .create(&SecretString::new(PASSWORD), None, KdfParams::FLOOR)
        .expect("create");
    for enabled in [false, true] {
        store
            .update_settings(
                serde_json::Map::from_iter([("autoSync".into(), json!({"enabled":enabled}))]),
                "human",
            )
            .expect("enable or disable");
        drop(store);
        let local = Running::start(root.path(), "off");
        let unavailable = local
            .owner
            .owner("POST", "/remote/available", None)
            .expect_err("unavailable");
        assert_eq!(unavailable.status, Some(503));
        let project = if enabled { "Unpaired" } else { "Disabled" };
        let command = json!({"createProject":{"name":project}});
        let error = local
            .owner
            .owner(
                "POST",
                "/remote/request",
                Some(&json!({"command":{"command":command}})),
            )
            .expect_err("unavailable");
        assert_eq!(error.status, Some(503));
        admin(&local.owner, command);
        assert!(admin(&local.owner, json!("projects"))
            .to_string()
            .contains(project));
        local.owner.owner("POST", "/lock", None).expect("lock");
        assert!(local
            .owner
            .owner("POST", "/remote/available", None)
            .is_err());
        drop(local);
        store = Store::new(&data).expect("store");
        store
            .unlock(&SecretString::new(PASSWORD), None)
            .expect("unlock");
    }
}

#[test]
fn remote_removing_a_project_cancels_unspent_credits_on_both_admin_paths() {
    let pair = Pair::new();
    for remote in [false, true] {
        pair.access("read");
        let reviews = pair.transfer();
        pair.decide(&reviews[0], "once");
        let edit = json!({"grant":{"name":"Reader","projects":{"add":[],"remove":["Project"]}}});
        if remote {
            let ask = pair.request(edit);
            let reviews = pair.transfer();
            assert!(reviews[0]["description"]["details"]
                .to_string()
                .contains("removeProjects"));
            pair.decide(&reviews[0], "once");
            assert_eq!(pair.collect(&ask)["status"], "approved");
        } else {
            admin(&pair.server.owner, edit);
        }
        assert!(pair
            .agent
            .request("GET", "/projects/Project/secrets", None)
            .is_err());
        assert!(pair
            .agent
            .request("GET", "/projects/Other/secrets", None)
            .is_ok());
    }
}

#[test]
fn remote_approve_all_is_one_explicit_command_for_the_exact_displayed_set() {
    let mut pair = Pair::new();
    pair.stop();
    let data = pair.server_home.join("data");
    let mut store = Store::new(&data).expect("store");
    store
        .unlock(&SecretString::new(PASSWORD), None)
        .expect("unlock");
    let agents = ["Worker one", "Worker two"].map(|name| {
        let result = vaultos_core::admin::Admin::Connect {
            name: name.into(),
            projects: vec!["Project".into()],
            token: SecretString::new(""),
            dry_run: false,
        }
        .execute_for_owner(&mut store, true)
        .expect("connection");
        let (token, _) = Client::take_enrollment(result).expect("worker");
        Client::with_token(data.clone(), Some(token))
    });
    drop(store);
    pair.start();
    let ask = post(
        &pair.server.owner,
        "/remote/request",
        &json!({"approve":{"ids":[],"all":true}}),
    );
    let reviews = pair.transfer();
    assert_eq!(reviews.len(), 1);
    let review = &reviews[0];
    assert_eq!(review["access"], false);
    assert_eq!(review["description"]["command"], "approve-requests");
    let description = review["description"].to_string();
    assert!(
        description.contains("Worker one")
            && description.contains("Worker two")
            && description.contains("until revoked")
    );
    for client in &agents {
        assert!(client.request("GET", "/whoami", None).is_err());
    }
    // A later request isn't part of the signed selection.
    let pending = admin(
        &pair.server.owner,
        json!({"connect":{"name":"Later","projects":["Project"],"dryRun":false}}),
    );
    let (token, _) = Client::take_enrollment(pending).expect("later");
    pair.decide(review, "once");
    let receipt = pair.collect(&ask);
    assert_eq!(receipt["result"]["count"], 2);
    assert!(!receipt.to_string().contains("Worker"));
    for client in &agents {
        for _ in 0..2 {
            assert!(client
                .request("GET", "/projects/Project/secrets", None)
                .is_ok());
        }
    }
    let later = Client::with_token(data, Some(token));
    assert!(later
        .request("GET", "/projects/Project/secrets", None)
        .is_err());
}

#[test]
fn remote_once_permits_one_job_and_project_revocation_still_stops_it() {
    let pair = Pair::new();
    let work = pair.server_home.join("work");
    std::fs::create_dir(&work).expect("work directory");
    let work = work.canonicalize().expect("directory");
    admin(
        &pair.server.owner,
        json!({"grant":{
            "name":"Reader", "roots":{"only":[work]}, "commands":["/bin/sh -c"]
        }}),
    );
    pair.access("run");
    let reviews = pair.transfer();
    let details = reviews[0]["description"]["details"].to_string();
    assert!(details.contains("allowedCommands") && details.contains("folders"));
    pair.decide(&reviews[0], "once");
    let command = json!({"project":"Project","cwd":work,"command":["/bin/sh","-c","sleep 60"],"path":"/usr/bin:/bin"});
    let job = pair
        .agent
        .request("POST", "/jobs/start", Some(&command))
        .expect("first launch");
    let status = || {
        pair.agent.request(
            "POST",
            "/jobs",
            Some(&json!({"action":"status","job_id":job["jobId"]})),
        )
    };
    assert!(status().is_ok());
    assert!(pair
        .agent
        .request("POST", "/jobs/start", Some(&command))
        .is_err());
    admin(
        &pair.server.owner,
        json!({"grant":{"name":"Reader","projects":{"add":[],"remove":["Project"]}}}),
    );
    assert_eq!(
        status().expect_err("no access after revocation").status,
        Some(404)
    );
}

#[test]
fn retry_replaces_the_same_callers_target_and_retires_even_an_in_flight_answer() {
    let pair = Pair::new();
    let create = |project: &str, value: &str| {
        json!({"set":{
            "project":project, "key":"RETRY", "value":value, "edit":false
        }})
    };
    let original = pair.request(create("Project", "synthetic-first"));
    let previous = pair.transfer().remove(0);
    assert!(previous["createdAt"].as_u64().is_some_and(|v| v > 0));
    let caller = previous["description"]["details"]
        .as_array()
        .expect("details")
        .iter()
        .find(|r| r[0] == "caller")
        .expect("program")[1][0]
        .as_str()
        .expect("caller");
    assert!(caller.contains("sync_nudge") || caller.starts_with("Executable unavailable"));
    let retry = pair.request(create("project", "synthetic-correction"));
    let another = pair.request(create("Other", "synthetic-third"));
    assert_eq!(pair.collect(&original)["status"], "changed");
    pair.decide(&previous, "once");
    assert_eq!(pair.collect(&retry)["status"], "pending");
    assert_eq!(pair.collect(&another)["status"], "pending");
    let keys = admin(&pair.server.owner, json!({"keys":{"project":"Project"}}));
    assert!(!keys.to_string().contains("RETRY"));
    let waiting = pair.transfer();
    assert_eq!(waiting.len(), 2);
    assert!(!waiting.iter().any(|r| r["id"] == previous["id"]));
    let corrected = waiting
        .iter()
        .find(|r| r.to_string().contains("Project"))
        .expect("corrected");
    pair.decide(corrected, "once");
    assert_eq!(pair.collect(&retry)["status"], "approved");
    assert!(
        admin(&pair.server.owner, json!({"keys":{"project":"Project"}}))
            .to_string()
            .contains("RETRY")
    );
}

fn added_key(agent: &Client, project: &str, key: &str) -> Value {
    let out = agent
        .request(
            "POST",
            &format!("/projects/{project}/secrets"),
            Some(&json!({"key":key,"value":"synthetic-key-for-approval"})),
        )
        .expect("save key");
    assert_eq!(out["injectApproved"], false);
    assert_eq!(out["approval"]["status"], "pending");
    out["approval"]["id"].clone()
}

fn addition_status(agent: &Client, id: &Value, cancel: bool) -> Value {
    agent
        .request(
            "POST",
            "/remote/status",
            Some(&json!({"id":id, "cancel":cancel})),
        )
        .expect("private status")
}

#[test]
fn key_burst_merges_without_crowding_out_the_owner_or_another_agent() {
    let pair = Pair::new();
    let mut ids = vec![added_key(&pair.agent, "Other", "KEY_0")];
    let before = pair.transfer().remove(0);
    for i in 1..=9 {
        ids.push(added_key(&pair.agent, "Other", &format!("KEY_{i}")));
    }
    let other = added_key(&pair.other, "Other", "INDEPENDENT");
    let own = pair.request(json!({"createProject":{"name":"OwnerCommand"}}));
    let reviews = pair.transfer();
    assert_eq!(reviews.len(), 3);
    let batch = reviews
        .iter()
        .find(|r| r.to_string().contains("KEY_0"))
        .expect("batch");
    assert_ne!(batch["id"], before["id"]);
    let shown = batch.to_string();
    for (i, id) in ids.iter().enumerate() {
        assert!(shown.contains(&format!("KEY_{i}")));
        assert_eq!(addition_status(&pair.agent, id, false)["status"], "pending");
        assert_eq!(addition_status(&pair.other, id, true)["status"], "expired");
    }
    assert!(!shown.contains("INDEPENDENT"));
    assert!(!shown.contains("synthetic-key"));
    assert_eq!(
        addition_status(&pair.agent, &ids[1], true)["status"],
        "canceled"
    );
    pair.decide(batch, "once");
    let revised = pair.transfer();
    let batch = revised
        .iter()
        .find(|r| r.to_string().contains("KEY_0"))
        .expect("requeued");
    assert!(!batch.to_string().contains("KEY_1"));
    assert_eq!(
        addition_status(&pair.agent, &ids[0], false)["status"],
        "pending"
    );
    pair.decide(batch, "once");
    for (i, id) in ids.iter().enumerate() {
        let receipt = addition_status(&pair.agent, id, false);
        if i == 1 {
            assert_eq!(receipt["status"], "expired");
        } else {
            assert_eq!(receipt["status"], "approved");
            assert_eq!(receipt["result"]["approvalChoice"], "once");
            assert_eq!(receipt["result"]["approved"], json!([format!("KEY_{i}")]));
            assert_eq!(receipt["id"], *id);
        }
    }
    assert_eq!(
        addition_status(&pair.other, &other, false)["status"],
        "pending"
    );
    let owner = revised
        .iter()
        .find(|r| r.to_string().contains("OwnerCommand"))
        .expect("owner command");
    pair.decide(owner, "once");
    assert_eq!(pair.collect(&own)["status"], "approved");
}

#[test]
fn agent_capacity_defers_another_project_and_requeues_it_after_a_decision() {
    let pair = Pair::new();
    admin(
        &pair.server.owner,
        json!({"createProject":{"name":"Third"}}),
    );
    admin(
        &pair.server.owner,
        json!({"grant":{"name":"Reader","projects":{"add":["Project","Third"],"remove":[]}}}),
    );
    let mut ids = Vec::new();
    for (i, project) in ["Other", "Project", "Third"].iter().enumerate() {
        ids.push(added_key(&pair.agent, project, &format!("WAIT_{i}")));
    }
    let waiting = pair.transfer();
    assert_eq!(waiting.len(), 2);
    assert!(!serde_json::to_string(&waiting)
        .expect("list")
        .contains("WAIT_2"));
    assert_eq!(
        addition_status(&pair.agent, &ids[2], false)["status"],
        "pending"
    );
    pair.decide(&waiting[0], "once");
    let now = pair.transfer();
    let third = now
        .iter()
        .find(|r| r.to_string().contains("WAIT_2"))
        .expect("deferred review");
    pair.decide(third, "once");
    assert_eq!(
        addition_status(&pair.agent, &ids[2], false)["status"],
        "approved"
    );
}

#[test]
fn denied_remote_agent_shares_the_local_cooldown_and_cannot_alert_via_keys() {
    let pair = Pair::new();
    let request = pair.access("read");
    pair.decide(&pair.transfer()[0], "deny");
    assert_eq!(
        addition_status(&pair.agent, &request["id"], false)["status"],
        "denied"
    );
    let body = json!({"project":"Project", "scopes":["read"], "reason":"A second synthetic test"});
    let error = pair
        .agent
        .request("POST", "/access/request", Some(&body))
        .expect_err("declined cooldown");
    assert_eq!(error.status, Some(429));
    assert!(error.message.contains("declined"));
    let key = added_key(&pair.agent, "Other", "SILENT");
    pair.other
        .request("POST", "/access/request", Some(&body))
        .expect("different agent");
    let waiting = pair.transfer();
    assert_eq!(waiting.len(), 1);
    assert!(waiting[0].to_string().contains("Other agent"));
    assert_eq!(
        addition_status(&pair.agent, &key, false)["status"],
        "pending"
    );
}

#[test]
fn six_agent_reviews_leave_two_owner_slots_at_both_ends() {
    let pair = Pair::new();
    for name in ["Reader", "Other agent"] {
        admin(
            &pair.server.owner,
            json!({"grant":{"name":name,"projects":{"add":["Project"],"remove":[]}}}),
        );
    }
    let enroll = admin(
        &pair.server.owner,
        json!({"enroll":{
            "name":"Third agent", "scopes":["read","add"],"projects":{"only":["Other","Project"]}
        }}),
    );
    let (token, _) = Client::take_enrollment(enroll).expect("issue third agent");
    let third = Client::with_token(pair.server_home.join("data"), Some(token));
    for (i, agent) in [&pair.agent, &pair.other, &third].into_iter().enumerate() {
        for project in ["Other", "Project"] {
            added_key(agent, project, &format!("BATCH_{i}"));
        }
    }
    assert_eq!(pair.transfer().len(), 6);
    let waiting = pair
        .agent
        .request(
            "POST",
            "/access/request",
            Some(&json!({"project":"Project","scopes":["reveal"],"reason":"More requests"})),
        )
        .expect_err("agent cap");
    assert_eq!(waiting.status, Some(429));
    let create = |name: &str| pair.request(json!({"createProject":{"name":name}}));
    create("OwnerOne");
    create("OwnerTwo");
    let list = pair.transfer();
    assert_eq!(list.len(), 8);
    let listed = serde_json::to_string(&list).expect("value-free list");
    assert!(listed.contains("OwnerOne") && listed.contains("OwnerTwo"));
}
