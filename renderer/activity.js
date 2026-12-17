"use strict";

// The Rust owner verifies and projects each event. The page never receives
// audit lines, command text, diagnostics or a device's signing material.
function renderActivity() {
    const revision = renderVersion;
    $app.appendChild(topbar({
        crumb: {
            label: "Projects",
            onClick() {
                view = { name: "projects" };
                render();
            }
        }
    }));
    const page = el('<div class="scroll stack activity"></div>');
    const title = el('<div class="activity-head"><h1 class="pageh">Activity</h1><button class="iconbtn" type="button">Refresh</button></div>');
    const refresh = title.querySelector("button");
    const checks = el('<section class="card activity-checks" aria-label="Log verification"><details><summary>Checking activity…</summary><ul role="list"></ul></details><label class="toggle"><input disabled type="checkbox" class="switch" role="switch" aria-describedby="activity-sharing-note">Share this device’s activity</label><p id="activity-sharing-note" class="note">Only paired owner devices receive new entries. While paused, entries stay on this device.</p></section>');
    const summary = checks.querySelector("summary");
    const sharing = checks.querySelector("input");
    const form = el('<form class="activity-filter" aria-label="Filter activity" autocomplete="off"></form>');
    const moreFilters = el('<details><summary>More filters</summary><div class="activity-fields"></div></details>');
    const filters = moreFilters.querySelector("div");
    const device = el('<select name="device"><option value="">All devices</option></select>');
    const outcome = el('<select name="outcome"><option value="">Any outcome</option><option value="success">Success</option><option value="denied">Denied</option><option value="failed">Failed</option><option value="pending">Pending</option><option value="recorded">Recorded</option></select>');
    const top = el('<div class="activity-fields"></div>');
    top.append(labeled("Device", device), labeled("Outcome", outcome));
    form.append(top, moreFilters);
    for (const [key, label] of [ [ "since", "From" ], [ "until", "Through" ] ]) {
        const input = el('<input type="datetime-local" step="1">');
        input.name = key;
        filters.appendChild(labeled(label, input));
    }
    for (const [key, label, example] of [ [ "agent", "Agent", "codex" ], [ "project", "Project", "Example App" ], [ "key", "Key", "STRIPE_KEY" ], [ "action", "Action", "reveal" ] ]) {
        const input = el('<input type="text" spellcheck="false" autocapitalize="off">');
        input.name = key;
        input.placeholder = example;
        filters.appendChild(labeled(label, input));
    }
    const actions = el('<div class="navrow"><button class="btn primary sm" type="submit">Apply filters</button><button class="btn ghost sm" type="button">Clear filters</button></div>');
    const [apply, clear] = actions.querySelectorAll("button");
    const error = el('<div class="err" role="alert"></div>');
    form.append(actions, error);
    const timeline = el('<section aria-label="Activity entries"><ol role="list" class="card activity-list"></ol><p class="note activity-empty" hidden>No matching activity.</p><button class="btn ghost activity-older" type="button" hidden>Load older entries</button></section>');
    const list = timeline.querySelector("ol");
    const empty = timeline.querySelector("p");
    const older = timeline.querySelector("button");
    page.append(title, checks, form, timeline);
    $app.appendChild(page);

    const current = () => revision === renderVersion && page.isConnected;
    let next = null, applied = {}, loading = false;
    const recorded = at => new Date(at).toLocaleString(undefined, {
        year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit"
    });

    function showDevices(result) {
        const names = new Map();
        const selected = device.value;
        device.replaceChildren(new Option("All devices", ""));
        const statuses = checks.querySelector("ul");
        statuses.replaceChildren();
        const needsAttention = result.devices.some(d => d.problems.length);
        const gaps = result.devices.some(d => d.gaps.length || (!d.removed && d.sharing === false));
        const skew = result.devices.some(d => d.skew);
        const count = result.devices.length;
        const label = count === 1 ? "1 device" : count + " devices";
        summary.textContent = (needsAttention ? "Verification problem" : gaps ? "History incomplete" : result.verified ? "Log verified" : "Waiting for activity") + " · " + label + (skew ? " · Check clocks" : "");
        checks.dataset.state = needsAttention ? "problem" : skew || !result.complete ? "waiting" : "verified";
        if (needsAttention || gaps || skew) checks.querySelector("details").open = true;
        const sources = [...result.devices].sort((a, b) => Boolean(b.problems.length) - Boolean(a.problems.length));
        for (const d of sources) {
            const name = d.label + (d.removed ? " (removed)" : d.local && d.id !== "local" ? " (this device)" : "");
            const suffix = result.devices.some(other => other.id !== d.id && other.label === d.label) ? " · " + d.id : "";
            names.set(d.id, name + suffix);
            device.appendChild(new Option(name + suffix, d.id));
            const li = document.createElement("li");
            const heading = document.createElement("strong");
            heading.textContent = name + suffix;
            li.appendChild(heading);
            for (const issue of d.problems) {
                const problem = el('<p class="note activity-problem"></p>');
                const when = issue.at ? " at " + recorded(issue.at)
                    : issue.after ? " after " + recorded(issue.after) : "";
                problem.textContent = "From entry " + issue.from + when + " · " + issue.message;
                li.appendChild(problem);
                if (issue.restart) {
                    const accept = el('<button type="button" class="btn ghost">Acknowledge restart</button>');
                    accept.setAttribute("aria-label", "Acknowledge restart on " + name + " at entry " + issue.from);
                    accept.onclick = async () => {
                        if (loading) return;
                        busy(true);
                        try {
                            await human("acknowledgeRestart", d.id, issue.from);
                            if (!current()) return;
                            busy(false);
                            await load();
                            refresh.focus();
                        } catch (e) {
                            if (!current()) return;
                            busy(false);
                            error.textContent = cleanError(e);
                        }
                    };
                    li.appendChild(accept);
                }
            }
            for (const gap of d.gaps) {
                const note = el('<p class="note"></p>');
                note.textContent = "Entries " + gap.from + "–" + gap.to + " · " + gap.message;
                li.appendChild(note);
            }
            const status = el('<p class="note"></p>');
            if (d.awaiting && d.sharing !== null) status.textContent = "Waiting for the rest of this device’s activity.";
            else if (d.sharing === null) status.textContent = "No entries received yet.";
            else if (!d.problems.length) {
                status.textContent = d.gaps.length ? "Available entries verified."
                    : d.through ? "Verified through entry " + d.through + " · " + recorded(d.lastAt) : "No entries yet.";
            }
            if (d.excluded) status.textContent += " " + d.excluded + " entries were recorded when this device wasn’t an owner.";
            if (d.sharing === false && !d.removed) status.textContent += " Sharing paused.";
            if (d.skew) status.textContent += " Check this device’s clock. Entries keep their device order.";
            if (status.textContent) li.appendChild(status);
            statuses.appendChild(li);
        }
        device.value = selected;
        sharing.checked = result.sharing;
        return names;
    }

    function eventRow(entry, names) {
        const row = el('<li><div class="activity-head"><strong></strong><span class="activity-outcome"></span></div><p class="note"><span></span> · <time></time></p><p class="note activity-code"></p></li>');
        row.querySelector("strong").textContent = entry.description;
        row.dataset.outcome = entry.outcome;
        row.querySelector(".activity-outcome").textContent = entry.outcome[0].toUpperCase() + entry.outcome.slice(1);
        row.querySelector("p span").textContent = names.get(entry.deviceId);
        const time = row.querySelector("time");
        time.dateTime = entry.at;
        time.title = entry.at;
        time.textContent = recorded(entry.at);
        const local = entry.localSeq ? " (local log #" + entry.localSeq + ")" : "";
        row.querySelector(".activity-code").textContent = "#" + entry.seq + local + " · " + entry.action + (entry.skew ? " · Check device clock" : "");
        if (entry.keys.length > 1) {
            const names = el('<details><summary>Key names</summary><p class="note"></p></details>');
            names.querySelector("p").textContent = entry.keys.join(", ");
            row.appendChild(names);
        }
        return row;
    }

    function busy(on) {
        loading = on;
        timeline.setAttribute("aria-busy", String(on));
        for (const b of [ refresh, apply, clear, older, sharing ]) b.disabled = on;
    }

    async function load(append = false) {
        if (loading || !current()) return;
        busy(true);
        error.textContent = "";
        try {
            const request = { ...applied, limit: 40 };
            if (append) request.before = next;
            const result = await window.vault.activity(request);
            if (!current()) return;
            const names = showDevices(result);
            if (!append) list.replaceChildren();
            const rows = result.entries.map(entry => eventRow(entry, names));
            list.append(...rows);
            next = result.next;
            older.hidden = !next;
            list.hidden = !list.childElementCount;
            empty.hidden = !list.hidden;
            if (append && rows.length) {
                rows[0].tabIndex = -1;
                rows[0].focus();
            }
            announce(summary.textContent + ". " + (list.hidden ? empty.textContent : list.childElementCount + " entries shown."));
        } catch (e) {
            if (!current()) return;
            checks.dataset.state = "problem";
            summary.textContent = "Could not verify activity";
            error.textContent = cleanError(e);
        } finally {
            if (current()) busy(false);
        }
    }

    form.onsubmit = e => {
        e.preventDefault();
        if (loading) return;
        const query = {};
        for (const [key, value] of new FormData(form)) {
            if (!value.trim()) continue;
            if (key === "since" || key === "until") {
                const date = new Date(value);
                if (!Number.isFinite(date.getTime())) {
                    error.textContent = "Choose a valid date and time.";
                    return;
                }
                query[key] = date.toISOString();
            } else {
                query[key] = value.trim();
            }
        }
        if (query.since && query.until && query.since > query.until) {
            error.textContent = "The start must come before the end.";
            return;
        }
        applied = query;
        load();
    };
    clear.onclick = () => {
        form.reset();
        applied = {};
        load();
    };
    refresh.onclick = () => load();
    older.onclick = () => load(true);
    sharing.onchange = async () => {
        const on = sharing.checked;
        busy(true);
        try {
            await human("setActivitySharing", on);
            if (!current()) return;
            busy(false);
            await load();
        } catch (e) {
            if (!current()) return;
            sharing.checked = !on;
            busy(false);
            error.textContent = cleanError(e);
        }
    };
    load();
}
