//! Exercise every ordered pair of batch operations against the same unlocked
//! owner. Review uses the real store operations on a disposable draft. The
//! live CLI tests separately cover file paths, job execution and credentials.
use super::onboarding::{connect, fixture};
use super::{PW, VALUE};
use serde_json::json;
use std::fs;
use vaultos_core::admin::{Admin, JobQuery, ReviewAction, ReviewStep};
use vaultos_core::agents::Enrollment;
use vaultos_core::{Fields, SecretString, Store};

fn conflict(first: &str, next: &str) -> bool {
    match first {
        "rename" | "delete" => {
            matches!(
                next,
                "project"
                    | "rename"
                    | "delete"
                    | "keys"
                    | "show"
                    | "edit"
                    | "remove"
                    | "import"
                    | "pending approve"
                    | "pending decline"
            ) || (first == "delete" && next == "approve")
        }
        "create" => next == "create",
        "remove" => matches!(next, "show" | "edit" | "remove" | "import"),
        "add" | "edit" | "import" => next == "import",
        "enroll" | "revoke" => matches!(next, "approve" | "deny" | "connect" | "connect preview"),
        "connect" | "approve" => matches!(next, "approve" | "deny"),
        "deny" => matches!(next, "approve" | "deny" | "connect" | "connect preview"),
        "pending approve" => matches!(next, "pending approve" | "pending decline"),
        "pending decline" => matches!(
            next,
            "pending approve" | "pending decline" | "connect" | "connect preview"
        ),
        _ => false,
    }
}

#[test]
fn all_ordered_pairs_are_stable_or_rejected_before_writing_anything() {
    use ReviewAction::Command;
    let env = fixture();
    let project = "Example App".to_owned();
    let key = "HUMAN_KEY".to_owned();
    let name = "codex".to_owned();
    env.admin(&["project", "create", "Second"]).json();
    connect(&env, &["codex", "--project", &project]).json();
    let token = vaultos_client::read_token_file(&env.data.join("agents/codex.token")).unwrap();
    let mut store = Store::new(&env.data).unwrap();
    store.unlock(&SecretString::new(PW), None).unwrap();
    let actor = store.find_agent(&name).unwrap().unwrap().reference();
    store
        .set_item(
            &project,
            &Fields {
                key: "PENDING".into(),
                value: Some(SecretString::new(VALUE)),
                ..Default::default()
            },
            &actor,
        )
        .unwrap();
    let pending_id = store.pending_reviews().unwrap().remove(0).id;
    let reviews = store.access_requests().unwrap();
    let set = |edit| {
        Command(Admin::Set {
            environment: None,
            project: project.clone(),
            key: key.clone(),
            edit,
            value: SecretString::new("preview"),
            note: None,
            provider: None,
        })
    };
    let connection = |dry_run| {
        Command(Admin::Connect {
            name: name.clone(),
            projects: vec!["Second".into()],
            token: token.clone(),
            dry_run,
        })
    };
    let cases = [
        ("projects", Command(Admin::Projects)),
        (
            "project",
            Command(Admin::Project {
                project: project.clone(),
            }),
        ),
        (
            "create",
            Command(Admin::CreateProject { name: "New".into() }),
        ),
        (
            "rename",
            Command(Admin::RenameProject {
                project: project.clone(),
                name: "Renamed".into(),
            }),
        ),
        (
            "delete",
            Command(Admin::DeleteProject {
                project: project.clone(),
                confirmed: true,
            }),
        ),
        (
            "keys",
            Command(Admin::Keys {
                lookup: Default::default(),
                project: project.clone(),
            }),
        ),
        (
            "show",
            Command(Admin::Show {
                lookup: Default::default(),
                project: project.clone(),
                key: key.clone(),
            }),
        ),
        ("add", set(false)),
        ("edit", set(true)),
        (
            "remove",
            Command(Admin::Remove {
                environment: None,
                confirmed: true,
                project: project.clone(),
                key: key.clone(),
            }),
        ),
        (
            "import",
            ReviewAction::Import {
                environment: None,
                project: project.clone(),
                keys: vec![key],
            },
        ),
        ("import preview", ReviewAction::NoChange),
        ("agents", Command(Admin::Agents)),
        (
            "enroll",
            Command(Admin::Enroll(Enrollment {
                name: name.clone(),
                scopes: None,
                projects: None,
                roots: None,
            })),
        ),
        (
            "grant",
            Command(Admin::Grant {
                environments: vec![],
                name: name.clone(),
                scopes: Some(vec!["read".into()]),
                projects: None,
                roots: None,
                commands: None,
            }),
        ),
        ("revoke", Command(Admin::Revoke { name: name.clone() })),
        ("connect", connection(false)),
        ("connect preview", connection(true)),
        ("requests", Command(Admin::AccessRequests)),
        (
            "approve",
            Command(Admin::DecideAccess {
                reviews: reviews.clone(),
                approve: true,
            }),
        ),
        (
            "deny",
            Command(Admin::DecideAccess {
                reviews,
                approve: false,
            }),
        ),
        ("pending", Command(Admin::Pending)),
        (
            "pending approve",
            Command(Admin::DecidePending {
                ids: vec![pending_id.clone()],
                approve: true,
            }),
        ),
        (
            "pending decline",
            Command(Admin::DecidePending {
                ids: vec![pending_id],
                approve: false,
            }),
        ),
        ("approver status", Command(Admin::ApproverStatus)),
        ("approver set", Command(Admin::SetApprover)),
        ("approver clear", Command(Admin::ClearApprover)),
        ("job list", Command(Admin::Job(JobQuery::List))),
        (
            "job status",
            Command(Admin::Job(JobQuery::Status {
                job_id: "example".into(),
            })),
        ),
        (
            "job logs",
            Command(Admin::Job(JobQuery::Output {
                job_id: "example".into(),
                offset: 0,
            })),
        ),
        (
            "job stop",
            Command(Admin::Job(JobQuery::Stop {
                job_id: "example".into(),
            })),
        ),
    ];
    let saved = fs::read(env.data.join("vault.enc")).unwrap();
    let revision = store.change_count();
    let audit = store.verify_audit().unwrap().0.entries;
    for (first, a) in &cases {
        for (next, b) in &cases {
            let step = |line, label: &str, action: &ReviewAction| ReviewStep {
                line,
                display: json!({"command": [label]}),
                action: action.clone(),
            };
            let review = Admin::ReviewPlan {
                steps: vec![step(1, first, a), step(2, next, b)],
            };
            assert!(!review.changes_store());
            let result = review.clone().execute(&mut store).unwrap();
            assert_eq!(
                result.get("error").is_some(),
                conflict(first, next),
                "{first} then {next}: {}",
                result["error"]
            );
            if conflict(first, next) {
                assert_eq!(result["line"], 2, "{first} then {next}");
            } else {
                assert_eq!(result["plan"].as_array().unwrap().len(), 2);
                assert_eq!(
                    result["digest"],
                    review.execute(&mut store).unwrap()["digest"],
                    "{first} then {next}"
                );
            }
            let text = result.to_string();
            assert!(!text.contains(token.expose()) && !text.contains(PW) && !text.contains(VALUE));
        }
    }
    assert_eq!(store.change_count(), revision);
    assert_eq!(store.verify_audit().unwrap().0.entries, audit);
    assert!(fs::read(env.data.join("vault.enc")).unwrap() == saved);
}
