//! Preflight a value-free plan and every review before the first mutation.
use super::*;
use admin::Task;
use std::collections::BTreeMap;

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
            "planDigest": self.digest, "resolved": self.digest.is_some(),
            "requiresExpectPlan": self.access && ctx.password_stdin,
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
        let terminal = std::io::stdin().is_terminal();
        if ctx.password_stdin && terminal {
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
                entry["accessChange"] = change;
            }
            self.plan.push(entry);
            plans.push((n + 1, plan));
        }
        self.line = None;
        if plans.is_empty() {
            return Err(Fail::usage("The batch has no commands"));
        }
        self.validate_files()?;
        // Retain the offline syntax check, but never issue an approval
        // digest until the owner has resolved the plan against an open vault.
        if !ctx.password_stdin && !terminal {
            if options.dry_run && options.expect_plan.is_none() {
                return self.display(options.json, ctx.password_stdin);
            }
            return Err(Fail::usage(
                "Use a terminal or pipe the password with --password-stdin",
            ));
        }
        self.phase = "input";
        let tty = (!ctx.password_stdin)
            .then(terminal::Tty::hold)
            .transpose()?;
        if let Some(tty) = &tty {
            tty.enable_interrupts()?;
        }
        let (password, values) = if ctx.password_stdin {
            let (password, values) = batch_input(if options.dry_run { 0 } else { inputs })?;
            (Some(password), values)
        } else {
            (None, Vec::new())
        };
        self.phase = "authorization";
        let mut auth = ctx.authorize(ctx.admin_owner()?, password)?;
        auth.begin_review()?;

        self.phase = "review";
        let mut tasks = Vec::new();
        let mut steps = Vec::new();
        let mut values = values.into_iter();
        for ((line, plan), display) in plans.into_iter().zip(&self.plan) {
            self.line = Some(line);
            let value = if matches!(plan, Plan::Set(..)) {
                Some(if options.dry_run || !ctx.password_stdin {
                    SecretString::new("preview")
                } else {
                    values
                        .next()
                        .ok_or_else(|| Fail::usage("Missing --value-stdin line"))?
                })
            } else {
                None
            };
            let task = plan.review(ctx, &mut auth, Mode::Batch, value)?;
            steps.push(task.review_step(line, display.clone())?);
            tasks.push((line, task));
        }
        self.line = None;
        let mut review = auth.preview(Admin::ReviewPlan { steps })?;
        if let Some(error) = review["error"].as_str() {
            if review["phase"] == "validation" {
                self.phase = "validation";
            }
            self.line = review["line"].as_u64().map(|n| n as usize);
            return Err(Fail::new(error));
        }
        auth.pin_review(&review)?;
        self.plan = serde_json::from_value(review["plan"].take())
            .map_err(|_| Fail::new("Invalid plan from the owner"))?;
        if self.plan.len() != tasks.len()
            || self.plan.iter().zip(&tasks).any(|(entry, (line, _))| {
                entry["line"] != *line || !entry["widensAccess"].is_boolean()
            })
        {
            return Err(Fail::new("Incomplete plan from the owner"));
        }
        self.digest = Some(
            review["digest"]
                .as_str()
                .ok_or_else(|| Fail::new("Missing plan digest"))?
                .to_owned(),
        );
        self.access = self.plan.iter().any(|step| step["widensAccess"] == true);
        self.phase = "validation";
        if options.expect_plan.is_some() && options.expect_plan != self.digest {
            return Err(Fail::usage(
                "The plan differs from --expect-plan. Review a fresh --dry-run.",
            ));
        }
        if options.dry_run || ctx.password_stdin {
            self.display(options.json, ctx.password_stdin)?;
            if options.dry_run {
                return Ok(());
            }
            if self.access && options.expect_plan.is_none() {
                return Err(Fail::usage("This batch widens access. Review --dry-run --password-stdin and pass its planDigest with --expect-plan DIGEST."));
            }
        } else if self.access {
            confirmation::Confirm::Admin(&auth, None).change(&json!({"plan": self.plan}))?;
        } else if tasks.iter().any(|(_, task)| {
            matches!(
                task,
                Task::Import(..) | Task::Send(Admin::DecideAccess { .. })
            )
        }) {
            let text = serde_json::to_string_pretty(&self.plan)
                .map_err(|_| Fail::new("Cannot display the plan"))?;
            let answer = session::choice(&format!(
                "{}\nApply this plan? [y/N] ",
                visible::json(&text)
            ))?;
            if !matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes") {
                return Err(Fail::new("Canceled. Nothing changed."));
            }
        } else {
            self.display(options.json, ctx.password_stdin)?;
        }
        if !ctx.password_stdin {
            // Collect every value only after displaying its target, and
            // before executing any step. A canceled input changes nothing.
            self.phase = "input";
            for (line, task) in &mut tasks {
                if let Task::Send(Admin::Set {
                    project,
                    key,
                    value,
                    ..
                }) = task
                {
                    self.line = Some(*line);
                    *value = terminal::batch_value(*line, project, key)?;
                    if value.is_empty() {
                        return Err(Fail::usage("No value was received"));
                    }
                    vaultos_core::validate::text(value.expose(), "value", MAX_VALUE, true)?;
                }
            }
        }
        self.phase = "execution";
        for ((line, task), entry) in tasks.into_iter().zip(&self.plan) {
            self.line = Some(line);
            let run = || task.run_reviewed(ctx, &mut auth, entry);
            let outcome = if tty.is_some() {
                terminal::command(run)
            } else {
                run()
            };
            match outcome {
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
    fn display(&self, json: bool, password_stdin: bool) -> Result<()> {
        let mut err = std::io::stderr().lock();
        let failed = |_| Fail::new("Cannot display the batch plan");
        if json {
            let plan = json!({
                "plan": self.plan, "planDigest": self.digest, "resolved": self.digest.is_some(), "requiresExpectPlan": self.access && password_stdin
            });
            writeln!(err, "{}", visible::json(&plan.to_string())).map_err(failed)?;
        } else {
            writeln!(err, "Admin plan ({} commands)", self.plan.len()).map_err(failed)?;
            for entry in &self.plan {
                writeln!(err, "  {}", visible::json(&entry.to_string())).map_err(failed)?;
            }
            if let Some(digest) = &self.digest {
                writeln!(err, "Plan digest {digest}").map_err(failed)?;
            } else {
                writeln!(err, "Syntax only. Unlock with --dry-run --password-stdin to review the resolved plan.").map_err(failed)?;
            }
        }
        err.flush().map_err(failed)
    }

    // Token and config writes occur outside the owner. Two prepared
    // edits to the same target would make the second snapshot stale.
    fn validate_files(&mut self) -> Result<()> {
        let mut targets = BTreeMap::new();
        for entry in &self.plan {
            let change = &entry["accessChange"];
            let files = change["tokenFile"].as_str().into_iter().chain(
                change["config"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e["file"].as_str()),
            );
            for path in files {
                if let Some(earlier) = targets.insert(path, &entry["line"]) {
                    self.line = entry["line"].as_u64().map(|n| n as usize);
                    return Err(Fail::usage(format!("This file is already targeted by line {earlier}. Use separate reviewed batches.")));
                }
            }
        }
        Ok(())
    }
}
