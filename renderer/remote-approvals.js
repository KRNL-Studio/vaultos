"use strict";

// Labels and action text are local. Everything supplied by a remote device
// is a separate text node, even when a key or project looks like markup.
const remoteCommands = new Map([
    [ "enroll", "Enroll agent" ], [ "reissue", "Replace agent token" ],
    [ "project-access", "Grant project access" ], [ "request-access", "Grant agent access" ],
    [ "add", "Add a key" ], [ "edit", "Edit a key" ], [ "remove", "Move a key to Trash" ],
    [ "import", "Import .env" ], [ "create-project", "Create project" ],
    [ "rename-project", "Rename project" ], [ "delete-project", "Delete project and its keys" ],
    [ "grant", "Change agent permissions" ], [ "revoke", "Revoke agent" ],
    [ "approve-keys", "Approve keys for injection" ],
    [ "approve-requests", "Grant all listed access until revoked" ]
]);

const remoteFields = new Map([
    [ "agent", "Agent" ], [ "agentId", "Agent ID" ], [ "removeProjects", "Remove access to" ],
    [ "credentialExpiresAt", "Credential expires" ],
    [ "projects", "Projects" ], [ "createProject", "Create project" ],
    [ "renameTo", "Rename to" ], [ "newKeys", "New keys" ], [ "replaceKeys", "Overwrite" ],
    [ "keys", "Keys" ], [ "scopes", "Scopes" ], [ "folders", "Folders" ],
    [ "allowedCommands", "Allowed commands" ], [ "allProjects", "All projects" ],
    [ "anyFolder", "Any folder" ], [ "metadata", "Change" ], [ "reason", "Reason given" ],
    [ "caller", "Local process" ], [ "requestedMinutes", "Requested minutes" ]
]);

// The signed protocol rejects controls, invisible direction overrides and
// overlong strings. Also reject them in the page rather than truncate a name.
function remoteText(value) {
    if (typeof value !== "string" || !value.trim() || [...value].length > 256 ||
        /[\p{Cc}\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/u.test(value)) {
        throw new Error("This request contains invalid text.");
    }
    return JSON.stringify(value);
}

function remoteTitle(request) {
    const title = remoteCommands.get(request.description.command);
    if (!title) throw new Error("Unknown remote command.");
    return title;
}

function remoteRow(list, label, values) {
    const line = el('<div class="remote-field"><dt></dt><dd></dd></div>');
    line.querySelector("dt").textContent = label;
    const content = line.querySelector("dd");
    if (!values.length) content.textContent = "None";
    for (const value of values) {
        const name = el('<bdi dir="auto"></bdi>');
        name.textContent = remoteText(value);
        content.appendChild(name);
    }
    list.appendChild(line);
}

let activeRemoteReview;

function reviewRemote(request, more = 0) {
    const modal = el('<div class="modal remote-modal" role="dialog" aria-modal="true"><div class="box wide card"><div class="card-head"><h2 class="card-title"></h2></div><div class="card-body"><div class="remote-origin"><span class="label">Paired server</span><strong><bdi></bdi></strong><span class="mono"></span></div><dl class="remote-details" tabindex="0"></dl><p class="note"></p><div class="remote-actions btnrow"></div><div class="err" role="alert"></div><div class="remote-footer"><button class="btn ghost sm">Review later</button><button class="btn danger sm">Deny</button></div></div></div></div>');
    modal.querySelector(".card-title").textContent = remoteTitle(request);
    modal.querySelector("bdi").textContent = remoteText(request.device);
    modal.querySelector(".mono").textContent = remoteText(request.server);
    const details = modal.querySelector(".remote-details");
    for (const [field, values] of request.description.details) {
        const label = remoteFields.get(field);
        if (!label) throw new Error("Unknown remote field.");
        remoteRow(details, label, values);
    }
    const expiry = new Date(request.expiresAt * 1000).toLocaleTimeString();
    const scope = request.access ? "Once allows a single use. " : "Approve only this command. ";
    modal.querySelector(".note").textContent = scope + "Expires at " + expiry + "." +
        (more ? " More requests are waiting in Projects." : "");
    const actions = modal.querySelector(".remote-actions");
    const error = modal.querySelector(".err");
    const [later, deny] = modal.querySelectorAll("button");
    const choices = [deny];
    const dismiss = openModal(modal, () => close());
    let deciding = false, closed = false, withdrawn = false;
    function close() {
        if (closed) return;
        closed = true;
        activeRemoteReview = undefined;
        dismiss();
    }
    function withdraw() {
        withdrawn = true;
        if (!deciding) {
            close();
            announce("This request is no longer waiting.");
        }
    }
    activeRemoteReview = { id: request.id, withdraw };
    async function decide(choice) {
        if (deciding || closed) return;
        if (withdrawn || Date.now() >= request.expiresAt * 1000) return withdraw();
        deciding = true;
        for (const button of choices) button.disabled = true;
        error.textContent = "";
        try {
            await human("decideRemote", request.id, choice);
            close();
            announce("Decision queued for delivery.");
            await refreshRemoteApprovals(false);
        } catch (e) {
            deciding = false;
            if (withdrawn) return withdraw();
            error.textContent = cleanError(e);
            for (const button of choices) button.disabled = false;
        }
    }
    later.onclick = close;
    deny.onclick = () => decide("deny");
    for (const [label, choice] of request.access
        ? [ [ "Once", "once" ], [ "1 hour", "hour" ], [ "Until revoked", "until-revoked" ] ]
        : [ [ request.description.command === "approve-requests" ? "Grant until revoked" : "Approve once", "once" ] ]) {
        const button = el(choice === "once" ? '<button class="btn primary"></button>' : '<button class="btn"></button>');
        button.textContent = label;
        button.onclick = () => decide(choice);
        actions.appendChild(button);
        choices.push(button);
    }
    later.focus();
}

function renderRemoteApprovals(target, requests) {
    target.replaceChildren();
    if (!requests.length) return;
    const body = panel(target, "Remote approvals", { tag: String(requests.length) });
    for (const request of requests) {
        const row = el('<div class="remote-request"><div><strong></strong><bdi class="note"></bdi></div><button class="btn ghost sm">Review</button></div>');
        row.querySelector("strong").textContent = remoteTitle(request);
        row.querySelector("bdi").textContent = remoteText(request.device);
        row.querySelector("button").onclick = () => reviewRemote(request, requests.length - 1);
        body.appendChild(row);
    }
}

let remoteRevision = 0;

async function refreshRemoteApprovals(popup, target = document.querySelector(".remote-approvals")) {
    if (!isUnlockedView()) return;
    const version = ++remoteRevision;
    try {
        const requests = await window.vault.remoteApprovals();
        if (!isUnlockedView() || version !== remoteRevision) return;
        if (activeRemoteReview && !requests.some(r => r.id === activeRemoteReview.id)) {
            activeRemoteReview.withdraw();
        }
        if (target) renderRemoteApprovals(target, requests);
        if (popup && requests.length && !document.querySelector(".modal") &&
            !document.activeElement?.matches("input, textarea, [contenteditable]")) {
            reviewRemote(requests[0], requests.length - 1);
        }
    } catch (e) {
        if (isUnlockedView() && version === remoteRevision && target) target.textContent = cleanError(e);
    }
}

function scopedAccess(card, agent, actions) {
    if (!agent.revoked && agent.credentialExpiresAt) {
        const limit = el('<div class="note"></div>');
        limit.textContent = (agent.oneUse ? "Single use. " : "") + "Token expires " + new Date(agent.credentialExpiresAt).toLocaleString();
        card.insertBefore(limit, actions);
    }
    for (const grant of agent.projectAccess || []) {
        const row = el('<div class="remote-request"><span class="note"></span><button class="btn ghost sm">Revoke project access</button></div>');
        const until = grant.expiresAt ? "until " + new Date(grant.expiresAt).toLocaleString() : "until revoked";
        row.querySelector("span").textContent = JSON.stringify(grant.project) + " · " + grant.scopes.join(", ") + " · " + until;
        row.querySelector("button").onclick = async () => {
            await human("revokeProjectAccess", agent.id, grant.projectId);
            render();
        };
        card.insertBefore(row, actions);
    }
}
