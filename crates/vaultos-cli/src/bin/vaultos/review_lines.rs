//! Render the same public metadata the owner binds into the plan. Keep one
//! escaping boundary per string so a name cannot inject a field or prompt.
use super::{visible, Value};

fn items(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn text(v: &Value) -> String {
    if v.is_null() {
        return "none".into();
    }
    if let Some(id) = v.get("id") {
        return format!("{} ({})", text(&v["name"]), text(id));
    }
    if let Some(line) = v["createdOnLine"].as_u64() {
        return format!("new on line {line}");
    }
    if let Some(fields) = v.as_object() {
        return fields
            .iter()
            .map(|(k, v)| format!("{} = {}", visible::text(k), text(v)))
            .collect::<Vec<_>>()
            .join(", ");
    }
    if let Some(values) = v.as_array() {
        if values.is_empty() {
            return "none".into();
        }
        return values.iter().map(text).collect::<Vec<_>>().join(", ");
    }
    visible::json(&v.to_string()).into_owned()
}

fn grants(out: &mut Vec<String>, before: &Value, after: &Value, identity: &Value) {
    let status = if after["revoked"] == true {
        "revoked"
    } else if after["enrollment"] == true {
        "new enrollment"
    } else {
        identity.as_str().unwrap_or("until revoked")
    };
    let who = after.get("agent").unwrap_or(&after["name"]);
    out.push(format!("Agent {} · {status}", text(who)));
    if after["revoked"] == true {
        return;
    }
    let fields = |v: &Value| {
        let folders = if v["anyRoot"] == true {
            "any folder".into()
        } else {
            text(&v["roots"])
        };
        let projects = if v["allProjects"] == true {
            format!(
                "all projects, including future projects ({})",
                text(&v["projects"])
            )
        } else {
            text(&v["projects"])
        };
        let environments = items(&v["environmentGrants"])
            .iter()
            .map(|g| {
                let mut names = vec![];
                if g["normal"] == true {
                    names.push("normal".to_string());
                }
                if let Some(named) = g["environments"].as_object() {
                    names.extend(named.keys().map(|name| text(&Value::String(name.clone()))));
                }
                format!("{} · {}", text(&g["project"]), names.join(", "))
            })
            .collect::<Vec<_>>();
        [
            projects,
            text(&v["scopes"]),
            folders,
            text(&v["runCommands"]),
            if environments.is_empty() {
                "normal only".into()
            } else {
                environments.join(", ")
            },
        ]
    };
    let current = fields(before);
    let requested = fields(after);
    for ((label, old), new) in [
        "Projects",
        "Permissions",
        "Folders",
        "Commands",
        "Environments",
    ]
    .into_iter()
    .zip(current)
    .zip(requested)
    {
        if !before.is_null() && old != new {
            out.push(format!("  {label} · {old} → {new}"));
        } else if !matches!(label, "Commands" | "Environments")
            || (new != "none" && new != "normal only")
        {
            out.push(format!("  {label} · {new}"));
        }
    }
    if after["agent"].is_string() {
        out.push(
            "  Add requested access until revoked. Existing permissions and folders stay the same."
                .into(),
        );
    } else if status != "until revoked" {
        out.push("  Access lasts until revoked.".into());
    }
}

fn edit(out: &mut Vec<String>, change: &Value) {
    let enrollment = change.get("enrollOrReissue");
    let request = enrollment.unwrap_or(&change["grant"]);
    if request.is_null() {
        return;
    }
    let action = if enrollment.is_some() {
        "Enroll or reissue"
    } else {
        "Change permissions for"
    };
    out.push(format!(
        "{action} {} · until revoked",
        text(&request["name"])
    ));
    for (key, label, all) in [
        (
            "projects",
            "Projects",
            "all projects, including future projects",
        ),
        ("scopes", "Permissions", ""),
        ("roots", "Folders", "any folder"),
        ("commands", "Commands", ""),
    ] {
        let value = &request[key];
        if value.is_null() {
            continue;
        }
        if value == "all" {
            out.push(format!("  {label} · {all}"));
        } else if value.get("add").is_some() {
            for (field, verb) in [("add", "Add"), ("remove", "Remove")] {
                if !items(&value[field]).is_empty() {
                    out.push(format!("  {verb} projects · {}", text(&value[field])));
                }
            }
        } else {
            out.push(format!(
                "  {label} · replace with {}",
                text(value.get("only").unwrap_or(value))
            ));
        }
    }
    for env in items(&request["environments"]) {
        out.push(format!(
            "  Environments for {} · replace with {}",
            text(&env["project"]),
            text(&env["names"])
        ));
    }
    out.push(change["defaults"].as_str().map_or_else(
        || "  Other permissions stay the same.".into(),
        |s| visible::text(s).into_owned(),
    ));
}

pub(crate) fn lines(entry: &Value) -> String {
    if let Some(plan) = entry["plan"].as_array() {
        return plan.iter().map(lines).collect::<Vec<_>>().join("\n");
    }
    let mut out = Vec::new();
    if let Some(enable) = entry.get("enableUnattendedUnlock") {
        if !entry["pairing"].is_null() {
            let p = &entry["pairing"];
            out.push(format!(
                "Join as {} · {} · repository {}",
                text(&p["joinAs"]),
                text(&p["label"]),
                text(&p["repository"])
            ));
            out.push(format!(
                "  Sponsor · {} · auto-sync after approval {}",
                text(&p["sponsor"]),
                text(&p["autoSyncAfterApproval"])
            ));
        }
        if enable != false {
            out.push("Enable unattended unlock · the service account and host administrators can recover this password.".into());
            if enable.is_string() {
                out.push(format!("  Credential · {}", text(enable)));
            }
            if entry["replaceOrphanCredential"] == true {
                out.push("  Replace the existing orphaned credential.".into());
            }
        }
        out.extend(items(&entry["connect"]).iter().map(lines));
        return out.join("\n");
    }
    let change = entry.get("accessChange").unwrap_or(entry);
    if let Some(words) = entry["command"].as_array() {
        let command = words.iter().map(text).collect::<Vec<_>>().join(" ");
        out.push(format!("Line {} · {command}", text(&entry["line"])));
    }
    if entry.get("newGrants").is_some() {
        grants(
            &mut out,
            &entry["currentGrants"],
            &entry["newGrants"],
            &entry["identity"],
        );
    } else {
        edit(&mut out, change);
    }
    if let Some(action) = change["action"].as_str() {
        out.push(visible::text(action).into_owned());
    }
    for grant in items(&entry["changes"]) {
        grants(
            &mut out,
            &grant["currentGrants"],
            &grant["newGrants"],
            &Value::Null,
        );
    }
    for request in items(
        entry
            .get("effectiveRequests")
            .unwrap_or(&change["requests"]),
    ) {
        if entry["changes"].is_null() {
            grants(&mut out, &Value::Null, request, &Value::Null);
        }
        out.push(format!(
            "  Request {} · {}",
            text(&request["id"]),
            text(&request["agent"])
        ));
    }
    for row in items(entry.get("keys").unwrap_or(&change["keys"])) {
        let actor = row["agent"]
            .as_str()
            .or(row["ownerName"].as_str())
            .unwrap_or("unknown");
        let effect = if row["replacesExisting"] == true {
            "replaces an existing value"
        } else {
            "new key"
        };
        out.push(format!(
            "  {} / {} · {} · {effect} · this version only",
            text(&row["project"]),
            text(&row["key"]),
            text(&Value::String(actor.into()))
        ));
        for (field, title) in [
            ("device", "Device"),
            ("environments", "Environments"),
            ("updatedAt", "Updated"),
            ("id", "Review ID"),
        ] {
            if !row[field].is_null() {
                out.push(format!("    {title} · {}", text(&row[field])));
            }
        }
    }
    if let Some(note) = change["issueApproverToken"].as_str() {
        out.push(visible::text(note).into_owned());
    }
    if !change["connect"].is_null() {
        out.push(format!(
            "Connect {} as {} · request projects {}",
            text(&change["connect"]),
            text(&change["agent"]),
            text(&change["requestProjects"])
        ));
    }
    if !change["tokenFile"].is_null() {
        out.push(format!("  Token file · {}", text(&change["tokenFile"])));
    }
    for edit in items(&change["config"]) {
        out.push(format!(
            "  {} {} · {}",
            text(&edit["action"]),
            text(&edit["file"]),
            text(&edit["set"])
        ));
        if !edit["backup"].is_null() {
            out.push(format!("  Backup · {}", text(&edit["backup"])));
        }
    }
    if !entry["target"].is_null() {
        out.push(format!("  Project · {}", text(&entry["target"])));
    }
    if !entry["key"].is_null() {
        out.push(format!(
            "  Key · {} ({}), revision {}",
            text(&entry["key"]["key"]),
            text(&entry["key"]["id"]),
            text(&entry["key"]["revision"])
        ));
    }
    if let Some(import) = entry.get("import").or_else(|| entry.get("preview")) {
        if !import["newKeys"].is_null() {
            out.push(format!("  New keys · {}", text(&import["newKeys"])));
            out.push(format!(
                "  Overwrite · {}",
                text(&import["overwrittenKeys"])
            ));
        } else {
            out.push(format!("  Preview · {}", text(import)));
        }
    }
    if out.is_empty() {
        // Unrelated prompts, such as unattended system service setup.
        return visible::json(&entry.to_string()).into_owned();
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preflight_describes_the_edit_without_interpreting_control_characters() {
        let change = json!({"grant": {"name":"helper\u{202e}\n", "projects":{"add":["Demo"],"remove":["Old"]}, "scopes":["read","inject"], "roots":"all"}});
        let shown = lines(&change);
        assert!(shown.contains(r"helper\u202e\n"));
        assert!(!shown.contains('{') && !shown.contains('\u{202e}'));
        for label in [
            "Add projects",
            "Demo",
            "Remove projects",
            "Old",
            "Permissions",
            "inject",
            "any folder",
            "until revoked",
        ] {
            assert!(shown.contains(label), "Missing {label}");
        }
    }
}
