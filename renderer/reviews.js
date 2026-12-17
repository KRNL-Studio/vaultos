"use strict";

// Project grants and key approvals are different decisions. Submit the exact
// displayed requests so a later arrival can never join a batch under review.
function renderAccessReviews(target, requests) {
    target.replaceChildren();
    if (!requests.length) return;
    const body = panel(target, "Agent access requests", { tag: String(requests.length) });
    body.appendChild(el('<p class="note">Choose which agents to approve. Project access lasts until you revoke it. Scopes and folder permissions stay the same.</p>'));
    const rows = requests.map(request => {
        const row = el('<label class="access-review"><input class="chk" type="checkbox"><span><strong></strong><span class="note"></span></span></label>');
        const checkbox = row.querySelector("input");
        const projects = request.projects.map(p => p.name === null ? "(deleted project)" : JSON.stringify(p.name));
        row.querySelector("strong").textContent = request.agent + (request.enrollment ? " · new enrollment" : "");
        const scopes = request.scopes.join(", ") || "none";
        const folders = request.anyRoot ? "any folder" : request.roots.map(p => JSON.stringify(p)).join(", ") || "none";
        const details = [
            projects.length ? "Projects · " + projects.join(", ") : "No project access requested",
            "Scopes · " + scopes,
            "Folders · " + folders
        ];
        if (request.runCommands.length) details.push("Commands · " + request.runCommands.map(c => JSON.stringify(c)).join(", "));
        row.querySelector(".note").textContent = details.join("\n");
        body.appendChild(row);
        return { checkbox, request };
    });
    const buttons = el('<div class="navrow"><button class="iconbtn">Select all</button><button class="btn ghost sm">Deny</button><button class="btn primary sm">Approve</button></div>');
    const [all, deny, approve] = buttons.querySelectorAll("button");
    const error = el('<div class="err" role="alert"></div>');
    body.appendChild(buttons);
    body.appendChild(error);
    const selection = () => rows.filter(r => r.checkbox.checked).map(r => r.request);
    function update() {
        const selected = selection();
        const deleted = selected.some(r => r.projects.some(p => p.name === null));
        approve.disabled = !selected.length || deleted;
        deny.disabled = !selected.length;
        all.textContent = selected.length === rows.length ? "Clear selection" : "Select all";
        approve.textContent = selected.length ? "Approve " + selected.length : "Approve";
        error.textContent = deleted ? "A project was deleted. Dismiss its request with Deny." : "";
    }
    for (const { checkbox } of rows) checkbox.onchange = update;
    all.onclick = () => {
        const checked = selection().length !== rows.length;
        for (const row of rows) row.checkbox.checked = checked;
        update();
    };
    async function decide(grant) {
        const selected = selection();
        all.disabled = deny.disabled = approve.disabled = true;
        for (const row of rows) row.checkbox.disabled = true;
        try {
            await confirmReview("decideAccess", selected, grant);
            if (target.isConnected) {
                announce(`${grant ? "Approved" : "Denied"} ${selected.length} access request(s).`);
                render();
            }
        } catch (e) {
            for (const row of rows) row.checkbox.disabled = false;
            all.disabled = false;
            update();
            error.textContent = cleanError(e);
        }
    }
    approve.onclick = () => decide(true);
    deny.onclick = () => decide(false);
    update();
}

// Approval requests can arrive through the CLI while this screen is open.
async function refreshAccessReviews(target) {
    const version = (target.reviewVersion || 0) + 1;
    target.reviewVersion = version;
    const requests = await window.vault.accessRequests();
    if (target.reviewVersion !== version) return;
    const current = JSON.stringify(requests);
    if (target.reviewSnapshot === current) return;
    target.reviewSnapshot = current;
    renderAccessReviews(target, requests);
}

function reviewEnv(preview) {
    return new Promise(resolve => {
        const modal = el('<div class="modal" role="dialog" aria-modal="true"><div class="box wide card env-review"><div class="card-head"><h2 class="card-title">Import .env</h2></div><div class="card-body"><p class="note"></p><div class="key-groups" tabindex="0"></div><div class="row2"><button class="btn ghost">Cancel</button><button class="btn primary">Import</button></div></div></div></div>');
        modal.querySelector(".note").textContent = "Review the keys for " + JSON.stringify(preview.project) + (preview.environment ? " in " + preview.environment : "") + ".";
        const groups = modal.querySelector(".key-groups");
        for (const [label, keys] of [ [ "New keys", preview.newKeys ], [ "Will overwrite", preview.overwrittenKeys ] ]) {
            const heading = el('<h3 class="label"></h3>');
            heading.textContent = `${label} (${keys.length})`;
            groups.appendChild(heading);
            const names = el('<p class="mono"></p>');
            names.textContent = keys.join("\n") || "None";
            groups.appendChild(names);
        }
        const [cancel, ok] = modal.querySelectorAll("button");
        if (preview.overwrittenKeys.length) ok.textContent = "Import and overwrite";
        function done(confirmed) {
            close();
            resolve(confirmed);
        }
        const close = openModal(modal, () => done(false));
        cancel.onclick = () => done(false);
        ok.onclick = () => done(true);
        cancel.focus();
    });
}

async function importEnvInto(project, status, lookup) {
    status.className = "note import-status";
    status.textContent = "";
    let pending;
    try {
        pending = await window.vault.previewEnv(project, lookup);
        if (!pending || !status.isConnected || !await reviewEnv(pending.preview)) return false;
        await human("importEnv", pending.id);
        const { newKeys, overwrittenKeys } = pending.preview;
        pending = null;
        status.textContent = `Imported ${newKeys.length} new keys. Overwrote ${overwrittenKeys.length}.`;
        announce(status.textContent);
        return true;
    } catch (e) {
        status.className = "err import-status";
        status.textContent = cleanError(e);
        return false;
    } finally {
        if (pending) await window.vault.cancelEnv(pending.id).catch(() => {});
    }
}
