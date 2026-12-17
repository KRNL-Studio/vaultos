//! Preflight a value-free plan and every review before the first mutation.
use super::*;
use admin::Task;
use std::collections::{btree_map::Entry, BTreeMap};

const MAX_COMMANDS: usize = 100;
const MAX_BATCH: u64 = 256 * 1024;
const MAX_IMPORTS: usize = 8 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Batch {
    plan: Vec<Value>,
    digest: Option<String>,
    access: bool,
    results: Vec<Value>,
    phase: &'static str,
    line: Option<usize>,
}

impl Batch {
    /// Exactly one stdout document even on errors. A partial execution always
    /// identifies the last attempted command, never claims a rollback.
    pub(super) fn run(mut self, ctx: &Ctx, path: &Path, options: &Options) -> Result<()> {
        let outcome = self.execute(ctx, path, options);
        let mut report = json!({
            "ok": outcome.is_ok(), "dryRun": options.dry_run,
            "plan": self.plan, "results": self.results,
            "planDigest": self.digest, "requiresExpectPlan": self.access,
        });
        if let Err(e) = &outcome {
            report["phase"] = json!(self.phase);
            report["line"] = json!(self.line);
            report["error"] = json!(e.message);
        }
        emit(&report)?;
        outcome.map_err(|e| Fail::quiet(e.code))
    }

    fn execute(&mut self, ctx: &Ctx, path: &Path, options: &Options) -> Result<()> {
        self.phase = "validation";
        if !options.dry_run && (!ctx.password_stdin || std::io::stdin().is_terminal()) {
            return Err(Fail::usage(
                "Pipe the password to admin --batch PATH --password-stdin",
            ));
        }
        let mut plans = Vec::new();
        let mut inputs = 0;
        let mut imported = 0;
        let bytes = Zeroizing::new(fs_safe::read_regular(path, MAX_BATCH)?);
        let file =
            std::str::from_utf8(&bytes).map_err(|_| Fail::usage("Expected a UTF-8 batch file"))?;
        for (n, line) in file.lines().enumerate() {
            self.line = Some(n + 1);
            let words = split(line)?;
            if words.is_empty() {
                continue;
            }
            if plans.len() >= MAX_COMMANDS {
                return Err(Fail::usage("Use at most 100 commands per batch"));
            }
            let plan = parse(ctx, &words, Mode::Batch)?;
            match &plan {
                Plan::Set(..) => inputs += 1,
                Plan::Import { contents, .. } => {
                    imported += contents.len();
                    if imported > MAX_IMPORTS {
                        return Err(Fail::usage("Import at most 8 MiB per batch"));
                    }
                }
                _ => {}
            }
            let mut entry = json!({"line": n + 1, "command": words});
            if let Some(change) = plan.access_change() {
                self.access = true;
                entry["accessChange"] = change;
            }
            self.plan.push(entry);
            plans.push((n + 1, plan));
        }
        self.line = None;
        if plans.is_empty() {
            return Err(Fail::usage("The batch has no commands"));
        }
        self.validate_imports(&plans, None)?;
        self.line = None;
        // Hash only the exact, printable plan. Never hash input values or
        // import bytes into this public digest. Imports have keyed reviews.
        let bytes = serde_json::to_vec(&self.plan)
            .map_err(|_| Fail::new("Cannot encode the batch plan"))?;
        self.digest = Some(vaultos_core::crypto::sha256_hex(&bytes));
        self.display(options.json)?;
        if options.expect_plan.is_some() && options.expect_plan != self.digest {
            return Err(Fail::usage(
                "The plan differs from --expect-plan. Review a fresh --dry-run.",
            ));
        }
        if options.dry_run {
            return Ok(());
        }
        if self.access && options.expect_plan.is_none() {
            return Err(Fail::usage("This batch changes access. Review --dry-run and pass its planDigest with --expect-plan DIGEST."));
        }

        self.phase = "input";
        let (password, values) = batch_input(inputs)?;
        self.phase = "authorization";
        let mut auth = ctx.authorize(ctx.admin_owner()?, Some(password))?;
        let projects = auth.begin_session()?;
        // Resolve IDs and implicit project creation in the authorized view.
        self.phase = "validation";
        self.validate_imports(&plans, Some((&projects, &mut auth)))?;

        self.phase = "review";
        let mut tasks = Vec::new();
        let mut values = values.into_iter();
        for (line, plan) in plans {
            self.line = Some(line);
            let value = if matches!(plan, Plan::Set(..)) {
                values.next()
            } else {
                None
            };
            tasks.push((line, plan.review(ctx, &mut auth, Mode::Batch, value)?));
        }
        self.phase = "execution";
        for (line, task) in tasks {
            self.line = Some(line);
            match task.run(ctx, &mut auth) {
                Ok(out) => self
                    .results
                    .push(json!({"line":line, "ok":true, "result":out})),
                Err(e) => {
                    self.results
                        .push(json!({"line":line, "ok":false, "error":e.message}));
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

fn batch_input(count: usize) -> Result<(SecretString, Vec<SecretString>)> {
    let input = read_stdin(8194 + count * (MAX_VALUE + 2), "Batch input too long")?;
    let mut lines = input.lines();
    let password = lines
        .next()
        .filter(|s| !s.is_empty() && s.len() <= 8192)
        .ok_or_else(|| Fail::usage("Expected one password line on stdin"))?;
    let values: Vec<_> = lines.take(count + 1).map(SecretString::from).collect();
    if values.len() != count || values.iter().any(|v| v.is_empty() || v.len() > MAX_VALUE) {
        return Err(Fail::usage(format!("Expected the password and exactly {count} nonempty --value-stdin line(s) of at most 65536 bytes")));
    }
    Ok((SecretString::new(password), values))
}

impl Batch {
    fn display(&self, json: bool) -> Result<()> {
        let mut err = std::io::stderr().lock();
        let failed = |_| Fail::new("Cannot display the batch plan");
        if json {
            let plan = json!({
                "plan": self.plan, "planDigest": self.digest, "requiresExpectPlan": self.access
            });
            writeln!(err, "{}", visible::json(&plan.to_string())).map_err(failed)?;
        } else {
            writeln!(err, "Admin plan ({} commands)", self.plan.len()).map_err(failed)?;
            for entry in &self.plan {
                writeln!(
                    err,
                    "  {}  {}",
                    entry["line"],
                    visible::json(&entry["command"].to_string())
                )
                .map_err(failed)?;
                if let Some(change) = entry.get("accessChange") {
                    writeln!(err, "     {}", visible::json(&change.to_string())).map_err(failed)?;
                }
            }
            writeln!(
                err,
                "Plan digest {}",
                self.digest.as_deref().unwrap_or_default()
            )
            .map_err(failed)?;
            if self.access {
                writeln!(
                    err,
                    "Review the access changes and supply --expect-plan DIGEST."
                )
                .map_err(failed)?;
            }
        }
        err.flush().map_err(failed)
    }

    /// An import digest covers project identity, name and revisions of the
    /// imported keys. Reject a plan that would invalidate its own review.
    /// Before authentication we can compare names. Afterwards also resolve
    /// project and item IDs and catch implicit creation by an add or import.
    fn validate_imports(
        &mut self,
        plans: &[(usize, Plan)],
        owner: Option<(&Value, &mut Authorized)>,
    ) -> Result<()> {
        let (known, mut auth) = match owner {
            Some((projects, auth)) => (projects.as_array(), Some(auth)),
            None => (None, None),
        };
        let mut names = BTreeMap::new();
        let resolve = |name: &str| {
            let raw = name.trim();
            let name = raw.to_lowercase();
            // The store gives an exact ID precedence over a project name.
            let project = known.and_then(|all| {
                all.iter().find(|p| p["id"] == raw).or_else(|| {
                    all.iter()
                        .find(|p| p["name"].as_str().is_some_and(|n| n.to_lowercase() == name))
                })
            });
            let existing = project.is_some();
            (
                project
                    .and_then(|p| p["id"].as_str())
                    .map_or(name, str::to_owned),
                existing,
            )
        };
        for (index, (line, plan)) in plans.iter().enumerate() {
            let Plan::Import {
                project,
                keys,
                dry_run: false,
                ..
            } = plan
            else {
                continue;
            };
            let (target, existing) = resolve(project);
            let same = |name: &str| resolve(name).0 == target;
            let missing = known.is_some() && !existing;
            // An item operation also accepts an opaque item ID. Look up only
            // projects that might have an alias, once per project per batch.
            let mut changed = |key: &str| -> Result<bool> {
                if keys.contains(key) {
                    return Ok(true);
                }
                let Some(auth) = auth.as_deref_mut().filter(|_| existing) else {
                    return Ok(false);
                };
                let items = match names.entry(target.clone()) {
                    Entry::Occupied(e) => e.into_mut(),
                    Entry::Vacant(e) => e.insert(item_names(auth, &target)?),
                };
                Ok(items.get(key).is_some_and(|name| keys.contains(name)))
            };
            for (earlier, prior) in &plans[..index] {
                let conflict = match prior {
                    Plan::Ready(Task::Send(command)) => match command {
                        Admin::CreateProject { name } => same(name),
                        Admin::RenameProject { project, name } => same(project) || same(name),
                        Admin::DeleteProject { project, .. } => same(project),
                        Admin::Remove { project, key }
                        | Admin::Approve { project, key }
                        | Admin::Deny { project, key } => same(project) && changed(key)?,
                        _ => false,
                    },
                    Plan::Set(item, edit) => {
                        same(&item.project) && (missing && !edit || changed(&item.key)?)
                    }
                    Plan::Import {
                        project,
                        keys: earlier_keys,
                        dry_run: false,
                        ..
                    } => same(project) && (missing || !keys.is_disjoint(earlier_keys)),
                    _ => false,
                };
                if conflict {
                    self.line = Some(*line);
                    return Err(Fail::usage(format!(
                        "Line {earlier} would invalidate the import review on line {line}. Import first or review it in a separate batch."
                    )));
                }
            }
        }
        Ok(())
    }
}

fn item_names(auth: &mut Authorized, project: &str) -> Result<BTreeMap<String, String>> {
    #[derive(serde::Deserialize)]
    struct Item {
        id: String,
        key: String,
    }
    let items: Vec<Item> = serde_json::from_value(auth.preview(Admin::Keys {
        project: project.to_owned(),
    })?)
    .map_err(|_| Fail::new("Invalid key list from the owner"))?;
    Ok(items.into_iter().map(|item| (item.id, item.key)).collect())
}
