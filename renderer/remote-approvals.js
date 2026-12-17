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
    [ "environments", "Environments" ], [ "caller", "Local process" ], [ "requestedMinutes", "Requested minutes" ]
]);

// The signed protocol rejects controls, invisible direction overrides and
// overlong strings. Also reject them in the page rather than truncate a name.
function remoteText(value) {
    if (typeof value !== "string" || !value.trim() || [...value].length > 256 ||
        /[\p{Cc}\p{Default_Ignorable_Code_Point}\u2800]|[^\S ]/u.test(value)) {
        throw new Error("This request contains invalid text.");
    }
    return JSON.stringify(value);
}

function remoteTitle(request) {
    const title = remoteCommands.get(request.description.command);
    if (!title) throw new Error("Unknown remote command.");
    return title;
}

function remoteValues(request, field) {
    return request.description.details.flatMap(([key, values]) => key === field ? values : []);
}

function remoteTime(request) {
    return new Date(request.createdAt * 1000).toLocaleString(undefined, {
        day: "numeric", month: "short", hour: "numeric", minute: "2-digit", second: "2-digit"
    });
}

function remoteRow(list, label, values, risks = []) {
    const line = el('<div class="remote-field"><dt></dt><dd></dd></div>');
    line.querySelector("dt").textContent = label;
    const content = line.querySelector("dd");
    if (!values.length) content.textContent = "None";
    for (const value of values) {
        const name = el(risks.includes(value) ? '<bdi class="remote-risk" dir="auto"></bdi>' : '<bdi dir="auto"></bdi>');
        name.textContent = remoteText(value);
        content.appendChild(name);
    }
    list.appendChild(line);
    return content;
}

// A signed description can contain many project/agent pairs. Bound the
// fixed part independently of the input. Keep every full name and every
// per-agent scope mapping in the mandatory scroll when abbreviated here.
function remoteOverview(summary, details, request, limit) {
    const covered = new Set();
    const multi = remoteValues(request, "agent").length > 1;
    function identity(label, names, field) {
        const chars = [...(names[0] || "")];
        const shortened = chars.length > limit;
        const shown = shortened ? [chars.slice(0, limit - 8).join("") + "…" + chars.slice(-7).join("")] : names.slice(0, 1);
        const row = remoteRow(summary, label, shown);
        if (names.length > 1 || shortened) {
            const more = el('<span class="remote-more"></span>');
            more.textContent = names.length > 1 ? "+" + (names.length - 1) + " more below" : "Full name below";
            row.appendChild(more);
        } else if (!multi && field) {
            covered.add(field);
        }
    }
    remoteText(request.device);
    identity("Device", [request.device], "device");
    const agents = remoteValues(request, "agent");
    const callers = remoteValues(request, "caller");
    if (agents.length) identity("Agent", agents, "agent");
    else if (callers.length) identity("Caller", callers, "caller");
    const has = field => request.description.details.some(([key]) => key === field);
    if (has("allProjects")) {
        remoteRow(summary, "Projects", ["All projects"], ["All projects"]);
    } else if (has("createProject")) {
        identity("New project", remoteValues(request, "createProject"), "createProject");
    } else if (has("projects")) {
        identity("Projects", remoteValues(request, "projects"), "projects");
    }
    if (has("scopes")) {
        const scopes = new Set(remoteValues(request, "scopes"));
        const known = ["reveal", "run", "inject", "read", "add", "edit:own", "edit:delegated", "delete:own"];
        if ([...scopes].some(scope => !known.includes(scope))) throw new Error("Unknown remote scope.");
        remoteRow(summary, "Scopes", known.filter(scope => scopes.has(scope)), ["run", "reveal"]);
        if (!multi && request.description.details.filter(([key]) => key === "scopes").length === 1) covered.add("scopes");
    }
    if (!covered.has("device")) remoteRow(details, "Full device name", [request.device]);
    remoteRow(details, "Device ID", [request.server]);
    if (callers.length && !covered.has("caller")) remoteRow(details, "Local process", callers);
    for (const [field, values] of request.description.details) {
        const label = remoteFields.get(field);
        if (!label) throw new Error("Unknown remote field.");
        if (field !== "caller" && !covered.has(field)) remoteRow(details, label, values);
    }
}

let activeRemoteReview;

function reviewRemote(request, more = 0) {
    const modal = el('<div class="modal remote-modal" role="dialog" aria-modal="true"><div class="box wide card"><div class="card-head"><h2 class="card-title"></h2><time class="note"></time></div><div class="card-body"><dl class="remote-overview"></dl><dl class="remote-details" tabindex="0" aria-label="Full request details"></dl><div class="remote-progress" role="status"></div><p class="note remote-expiry"></p><div class="remote-actions btnrow"></div><div class="err" role="alert"></div><div class="remote-footer"><button class="btn ghost sm">Review later</button><button class="btn danger sm">Deny</button></div></div></div></div>');
    modal.querySelector(".card-title").textContent = remoteTitle(request);
    modal.querySelector("time").textContent = "Sent " + remoteTime(request);
    const summary = modal.querySelector(".remote-overview");
    const details = modal.querySelector(".remote-details");
    remoteOverview(summary, details, request, 256);
    const expiry = new Date(request.expiresAt * 1000).toLocaleTimeString();
    const scope = request.access ? "Once allows a single use. " : "Approve only this command. ";
    modal.querySelector(".remote-expiry").textContent = scope + "Expires at " + expiry + "." +
        (more ? " More requests are waiting in Projects." : "");
    const actions = modal.querySelector(".remote-actions");
    const progress = modal.querySelector(".remote-progress");
    const error = modal.querySelector(".err");
    const [later, deny] = modal.querySelectorAll("button");
    const approvals = [];
    const dismiss = openModal(modal, () => close());
    let deciding = false, closed = false, withdrawn = false;
    const observer = window.ResizeObserver && new window.ResizeObserver(layout);
    let nameLimit = 256;
    function layout() {
        // Prefer complete, pinned names. A narrow window or several
        // unusually long names must still leave a usable details area.
        for (const limit of [96, 48, 18]) {
            if (details.clientHeight >= 96 || details.scrollHeight <= details.clientHeight) break;
            if (limit >= nameLimit) continue;
            nameLimit = limit;
            summary.replaceChildren();
            details.replaceChildren();
            remoteOverview(summary, details, request, nameLimit);
            details.scrollTop = 0;
        }
        updateChoices();
    }
    function atEnd() {
        return details.clientHeight > 0 && details.scrollTop + details.clientHeight >= details.scrollHeight - 1;
    }
    function updateChoices() {
        const blocked = !atEnd();
        progress.textContent = blocked ? "Scroll to the end of the details to approve." : "";
        deny.disabled = deciding;
        for (const button of approvals) button.disabled = blocked || deciding || withdrawn;
    }
    function close() {
        if (closed) return;
        closed = true;
        observer?.disconnect();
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
    activeRemoteReview = {
        id: request.id, withdraw, modal,
        defer() {
            // Never swap the operation under an active proof of presence.
            if (!deciding) close();
        }
    };
    async function decide(choice) {
        if (deciding || closed) return;
        if (withdrawn || Date.now() >= request.expiresAt * 1000) return withdraw();
        if (choice !== "deny" && !atEnd()) return updateChoices();
        deciding = true;
        updateChoices();
        error.textContent = "";
        try {
            await confirmReview("decideRemote", request.id, choice);
            close();
            announce("Decision queued for delivery.");
            await refreshRemoteApprovals(false);
        } catch (e) {
            deciding = false;
            if (withdrawn) return withdraw();
            error.textContent = cleanError(e);
            updateChoices();
        }
    }
    later.onclick = close;
    deny.onclick = () => decide("deny");
    for (const [label, choice] of request.access
        ? [ [ "Once", "once" ], [ "1 hour", "hour" ], [ "Until revoked", "until-revoked" ] ]
        : [ [ request.description.command === "approve-requests" ? "Grant until revoked" : "Approve once", "once" ] ]) {
        const button = el(choice === "once" ? '<button class="btn primary"></button>' : '<button class="btn"></button>');
        button.textContent = label;
        button.disabled = true;
        button.onclick = () => decide(choice);
        actions.appendChild(button);
        approvals.push(button);
    }
    details.onscroll = updateChoices;
    observer?.observe(details);
    layout();
    later.focus();
}

function renderRemoteApprovals(target, requests) {
    target.replaceChildren();
    if (!requests.length) return;
    const body = panel(target, "Remote approvals", { tag: String(requests.length) });
    for (const request of requests) {
        const row = el('<div class="remote-request"><div><strong></strong><time class="note"></time><bdi class="note remote-device"></bdi><bdi class="note remote-who"></bdi></div><button class="btn ghost sm">Review</button></div>');
        row.querySelector("strong").textContent = remoteTitle(request);
        row.querySelector("time").textContent = remoteTime(request);
        row.querySelector(".remote-device").textContent = remoteText(request.device);
        const agent = remoteValues(request, "agent")[0];
        const caller = remoteValues(request, "caller")[0];
        if (agent || caller) row.querySelector(".remote-who").textContent = (agent ? "Agent " : "Local process ") + remoteText(agent || caller);
        row.querySelector("button").onclick = () => reviewRemote(request, requests.length - 1);
        body.appendChild(row);
    }
}

let remoteRevision = 0, pendingRemotePopup;

async function refreshRemoteApprovals(popup, target = document.querySelector(".remote-approvals")) {
    if (!isUnlockedView()) return;
    // A concurrent list refresh can finish first. Carry the alert's exact
    // ID to that refresh, never substitute another entry if it disappeared.
    if (typeof popup === "string") pendingRemotePopup = popup;
    const version = ++remoteRevision;
    try {
        const requests = await window.vault.remoteApprovals();
        if (version !== remoteRevision) return;
        const requested = requests.find(r => r.id === pendingRemotePopup);
        pendingRemotePopup = undefined;
        if (!isUnlockedView()) return;
        if (activeRemoteReview && !requests.some(r => r.id === activeRemoteReview.id)) {
            activeRemoteReview.withdraw();
        }
        if (target) renderRemoteApprovals(target, requests);
        if (requested && !document.activeElement?.matches("input, textarea, [contenteditable]")) {
            if (activeRemoteReview && activeRemoteReview.id !== requested.id &&
                document.querySelector(".modal") === activeRemoteReview.modal) {
                activeRemoteReview.defer();
            }
            if (!document.querySelector(".modal")) reviewRemote(requested, requests.length - 1);
        }
    } catch (e) {
        if (version !== remoteRevision) return;
        pendingRemotePopup = undefined;
        if (isUnlockedView() && target) target.textContent = cleanError(e);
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
