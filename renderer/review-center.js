"use strict";

// Each section owns its actions. Selecting every key must never grant project
// access, including when another request arrives during confirmation.
const reviewSections = [
    { load: () => window.vault.pending(), render: renderKeyReviews },
    { load: () => window.vault.accessRequests(), render: renderAccessReviews }
];

function openReviews() {
    view = { name: "reviews" };
    render();
}

function reviewLink() {
    const link = el('<button class="btn ghost sm review-link">Needs your review <span class="review-badge" aria-live="polite"></span></button>');
    link.onclick = openReviews;
    refreshReviewBadge(link);
    return link;
}

async function refreshReviewBadge(link = document.querySelector(".review-link")) {
    const notice = document.querySelector(".review-changed");
    if (!link && !notice) return;
    const target = link || notice;
    const version = (target.refreshVersion || 0) + 1;
    target.refreshVersion = version;
    try {
        const count = await window.vault.reviewCount();
        if (version !== target.refreshVersion) return;
        if (link) link.querySelector(".review-badge").textContent = String(count);
        // Never replace a checked row with a newer one under the owner's hand.
        if (notice && notice.reviewed !== undefined) notice.hidden = count === notice.reviewed;
    } catch {
        if (link) link.querySelector(".review-badge").textContent = "";
    }
}

// Send the reviewed IDs with the proof. The backend never treats a recent
// unlock or a successful previous batch as confirmation of this decision.
async function confirmReview(name, ...args) {
    try {
        return await window.vault[name](...args);
    } catch (e) {
        const message = cleanError(e);
        if (!message.startsWith("NEED_PASSWORD: ")) throw e;
        const answer = await askPassword(message.slice("NEED_PASSWORD: ".length), password => window.vault[name](...args, password));
        if (!answer) throw new Error("Canceled. Nothing changed.");
        if (answer.error) throw answer.error;
        return answer.result;
    }
}

function reviewedTime(date) {
    const time = new Date(date);
    return Number.isFinite(time.valueOf()) ? time.toLocaleString() : date;
}

// Neither the view state nor the list response stores revealed values. Clear
// the text on navigation, on Hide, or automatically after a short interval.
function reviewReveal(parent, label, request) {
    const button = el('<button class="iconbtn review-reveal" aria-expanded="false">Reveal</button>');
    const value = el('<div class="val review-value" hidden></div>');
    const error = el('<div class="err" role="alert"></div>');
    value.id = "review-value-" + ++fieldIds;
    button.setAttribute("aria-controls", value.id);
    let timer;
    const hide = () => {
        clearTimeout(timer);
        value.textContent = "";
        value.hidden = true;
        button.textContent = "Reveal";
        button.setAttribute("aria-label", "Reveal " + label);
        button.setAttribute("aria-expanded", "false");
    };
    hide();
    button.onclick = async () => {
        if (!value.hidden) return hide();
        const hadFocus = document.activeElement === button;
        button.disabled = true;
        error.textContent = "";
        try {
            const result = await request();
            if (!parent.isConnected) return;
            const lines = [];
            if (result.value) lines.push("Value · " + result.value);
            if (result.password) lines.push("Password · " + result.password);
            for (const field of result.fields || []) lines.push((field.label || (field.id?.startsWith("Environment ") ? field.id : "Concealed field")) + " · " + field.value);
            value.textContent = lines.join("\n") || "No value stored.";
            value.hidden = false;
            button.textContent = "Hide";
            button.setAttribute("aria-label", "Hide " + label);
            button.setAttribute("aria-expanded", "true");
            timer = setTimeout(hide, 30000);
        } catch (e) {
            error.textContent = cleanError(e);
        } finally {
            button.disabled = false;
            if (hadFocus && button.isConnected && document.activeElement === document.body) button.focus({ preventScroll: true });
        }
    };
    parent.append(button, value, error);
}

function hideReviewValues() {
    for (const b of document.querySelectorAll('.review-reveal[aria-expanded="true"]')) b.click();
}

async function renderReviewCenter() {
    $app.appendChild(topbar({ crumb: backTo("Projects", { name: "projects" }) }));
    const scroll = el('<div class="scroll review-center"><div class="section"><h1 class="label">Needs your review <span class="review-badge"></span></h1><button class="iconbtn">Refresh</button></div><p class="note review-changed" role="status" hidden>The list changed. Refresh to see the latest requests.</p><p class="note" role="status"></p></div>');
    $app.appendChild(scroll);
    const status = scroll.lastElementChild;
    status.textContent = view.message || "Checking for requests…";
    scroll.querySelector("button").onclick = openReviews;
    try {
        const data = await Promise.all(reviewSections.map(s => s.load()));
        if (!scroll.isConnected) return;
        const count = data.reduce((n, rows) => n + rows.length, 0);
        scroll.querySelector(".review-badge").textContent = String(count);
        scroll.querySelector(".review-changed").reviewed = count;
        status.textContent = view.message || "";
        if (!count) scroll.appendChild(el('<p class="note">You’re all caught up.</p>'));
        reviewSections.forEach((section, i) => {
            const target = el('<div class="access-reviews"></div>');
            scroll.appendChild(target);
            section.render(target, data[i]);
            // The same action names occur in more than one section. Include
            // the heading when a screen reader jumps straight to a button.
            const title = target.querySelector(".card-title");
            if (title) {
                title.id ||= "review-group-" + ++fieldIds;
                title.closest("section").setAttribute("aria-labelledby", title.id);
                for (const button of target.querySelectorAll(".navrow button")) button.setAttribute("aria-describedby", title.id);
            }
        });
    } catch (e) {
        status.className = "err";
        status.textContent = cleanError(e);
    }
}

function renderKeyReviews(target, keys) {
    if (!keys.length) return;
    const body = panel(target, "Keys for .env", { tag: String(keys.length) });
    body.appendChild(el('<p class="note">Approved keys can be used in .env files and by commands with project access. Declining restores an earlier approved version when available. Otherwise the key goes to Trash.</p>'));
    let project;
    const rows = keys.map(key => {
        if (project !== key.projectId) {
            project = key.projectId;
            const title = el('<h3 class="review-project"></h3>');
            title.textContent = key.project;
            body.appendChild(title);
        }
        const row = el('<div class="review-key"><label class="access-review"><input class="chk" type="checkbox"><span><strong class="mono"></strong><span class="note"></span></span></label></div>');
        const agent = key.agent || agentLabel(key.modifiedBy) || key.ownerName || "Agent";
        const action = key.replacesExisting ? "Replaces an existing value" : "New key";
        const context = el('<span class="sr-only"></span>');
        context.textContent = key.project + " / ";
        row.querySelector("strong").textContent = key.key;
        row.querySelector("strong").prepend(context);
        row.querySelector(".note").textContent = [action, agent, reviewedTime(key.updatedAt), key.device, key.environments?.length && "Overrides · " + key.environments.join(", ")].filter(Boolean).join(" · ");
        reviewReveal(row, key.project + " / " + key.key, () => human("revealPending", key.id));
        body.appendChild(row);
        return { key, checkbox: row.querySelector("input") };
    });
    const actions = el('<div class="navrow"><button class="iconbtn">Select all</button><button class="btn ghost sm">Decline</button><button class="btn primary sm">Approve</button></div>');
    const [all, decline, approve] = actions.querySelectorAll("button");
    const error = el('<div class="err" role="alert"></div>');
    body.append(actions, error);
    const selection = () => rows.filter(r => r.checkbox.checked).map(r => r.key);
    function update() {
        const count = selection().length;
        all.textContent = count === rows.length ? "Clear selection" : "Select all";
        decline.disabled = approve.disabled = !count;
        decline.textContent = count ? "Decline " + count : "Decline";
        approve.textContent = count ? "Approve " + count : "Approve";
    }
    for (const { checkbox } of rows) checkbox.onchange = update;
    all.onclick = () => {
        const checked = selection().length !== rows.length;
        for (const { checkbox } of rows) checkbox.checked = checked;
        update();
    };
    async function decide(allow) {
        const chosen = selection();
        error.textContent = "";
        hideReviewValues();
        all.disabled = decline.disabled = approve.disabled = true;
        for (const { checkbox } of rows) checkbox.disabled = true;
        try {
            const result = await confirmReview("decidePending", chosen.map(k => k.id), allow);
            if (!target.isConnected) return;
            const count = result.decided.length;
            const parts = [`${allow ? "Approved" : "Declined"} ${count} ${count === 1 ? "key" : "keys"}.`];
            if (!allow && count) parts.push(`Restored ${result.restored.length} and moved ${count - result.restored.length} to Trash.`);
            const stale = new Set(result.stale);
            for (const k of chosen) {
                if (stale.has(k.id)) parts.push(`Skipped ${k.project} / ${k.key}. It changed or is no longer waiting.`);
            }
            view = { name: "reviews", message: parts.join(" ") };
            render();
            announce(parts[0] + (stale.size ? ` Skipped ${stale.size} changed keys.` : ""));
        } catch (e) {
            for (const { checkbox } of rows) checkbox.disabled = false;
            all.disabled = false;
            update();
            error.textContent = cleanError(e);
            (allow ? approve : decline).focus();
        }
    }
    approve.onclick = () => decide(true);
    decline.onclick = () => decide(false);
    update();
}
