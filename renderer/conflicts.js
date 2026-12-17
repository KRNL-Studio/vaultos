"use strict";

function conflictLink() {
    const link = el('<button class="btn ghost">Review conflicts</button>');
    link.onclick = () => {
        view = { name: "conflicts" };
        render();
    };
    return link;
}

function conflictVersion(parent, item, side) {
    const version = item[side];
    const label = side === "local" ? "This device" : "Other device";
    const box = el('<div class="conflict-version"><h3></h3><strong class="mono"></strong><p class="note"></p></div>');
    box.querySelector("h3").textContent = label + " · " + version.device;
    box.querySelector("strong").textContent = version.project + " / " + version.key;
    const action = { edited: "Edited", trashed: "Moved to Trash", deleted: "Deleted permanently" }[version.state];
    box.querySelector(".note").textContent = action + " · " + reviewedTime(version.updatedAt);
    if (version.state !== "deleted") {
        reviewReveal(box, label.toLowerCase() + "’s " + version.key, () => human("revealConflict", item.id, side));
    }
    parent.appendChild(box);
}

function conflictCard(parent, item, choices, update) {
    const name = item.local.project + " / " + item.local.key;
    const body = panel(parent, name);
    const sides = el('<div class="conflict-sides"></div>');
    conflictVersion(sides, item, "local");
    conflictVersion(sides, item, "remote");
    body.appendChild(sides);
    const differences = el('<p class="note"></p>');
    const fields = [...item.differences, ...item.changedCustomFields];
    for (const env of item.environments || []) {
        fields.push(env.name + " (this device " + env.local + ", other device " + env.remote + ")");
    }
    differences.textContent = fields.length ? "Changed fields · " + fields.join(", ") : "Other fields match.";
    const secrets = el('<p class="note"></p>');
    secrets.textContent = `Value ${item.value} · Password ${item.password} · Concealed fields ${item.concealedFields}`;
    body.append(differences, secrets);
    const group = el('<fieldset class="conflict-choices"><legend class="label">Which version should stay?</legend></fieldset>');
    const context = el('<span class="sr-only"></span>');
    context.textContent = " " + name;
    group.querySelector("legend").appendChild(context);
    const version = side => ({ edited: "version", trashed: "move to Trash", deleted: "permanent deletion" })[side.state];
    const options = [
        ["local", "Keep this device’s " + version(item.local)],
        ["remote", "Keep the other device’s " + version(item.remote)],
        ["both", "Keep both"]
    ];
    const inputs = new Map();
    for (const [choice, label] of options) {
        const row = el('<label class="chkrow"><input class="chk" type="radio"><span></span></label>');
        const input = row.querySelector("input");
        input.name = "conflict-" + item.id;
        input.value = choice;
        input.checked = choices.get(item.id) === choice;
        input.onchange = () => {
            choices.set(item.id, choice);
            update();
        };
        row.querySelector("span").textContent = label;
        inputs.set(choice, input);
        group.appendChild(row);
    }
    const copy = el('<p class="note"></p>');
    const edited = [item.local, item.remote].filter(v => v.state === "edited");
    copy.textContent = edited.length === 1
        ? `Keep both preserves the deletion and saves the edit as ${item.bothName}.`
        : `Keep both saves the other version as ${item.bothName}.`;
    if (!edited.length) copy.textContent = `Keep both saves a copy in Trash as ${item.bothName}.`;
    if (item.separateItems) copy.textContent = "These are separate items with the same name. " + copy.textContent
        + ` Keeping one moves the other to Trash as ${item.bothName}.`;
    if (item.copyOmitsAttachments) copy.textContent += " The copy will not include attachments.";
    copy.id = "copy-name-" + ++fieldIds;
    for (const [choice, input] of inputs) {
        if (choice === "both" || item.separateItems) input.setAttribute("aria-describedby", copy.id);
    }
    body.append(group, copy);
    return () => {
        choices.set(item.id, item.newer);
        inputs.get(item.newer).checked = true;
    };
}

async function renderConflicts() {
    $app.appendChild(topbar({ crumb: backTo("Encrypted sync", { name: "sync" }) }));
    const scroll = el('<div class="scroll conflicts"><h1 class="pageh">Review conflicts</h1><p class="note">Choose a version for each item. Nothing changes until you confirm the whole list.</p><div class="review-status" role="status" tabindex="-1"></div><div class="conflict-list"></div></div>');
    $app.appendChild(scroll);
    const status = scroll.querySelector(".review-status");
    const list = scroll.querySelector(".conflict-list");
    const choices = new Map();
    const report = (message, error = false) => {
        status.className = (error ? "err" : "note") + " review-status";
        status.textContent = message;
        status.focus();
    };
    function draw(review, refreshed = false) {
        if (!scroll.isConnected) return;
        hideReviewValues();
        list.replaceChildren();
        const rows = review.conflicts;
        const current = new Set(rows.map(r => r.id));
        for (const id of choices.keys()) if (!current.has(id)) choices.delete(id);
        if (!rows.length) {
            report("No conflicts to review. You can sync normally.");
            return;
        }
        if (refreshed) {
            const left = rows.length - choices.size;
            const remaining = left ? `Review ${left} changed ${left === 1 ? "item" : "items"}.` : "Your choices still match. Confirm again to save.";
            report("The vault or the other device changed. Nothing was saved. " + remaining);
        } else {
            status.textContent = "";
        }
        const tools = el('<div class="actionrow"><button class="btn ghost sm">Use the newer version for all</button><button class="iconbtn">Refresh</button></div>');
        const [newer, refresh] = tools.querySelectorAll("button");
        const actions = el('<div class="navrow conflict-save"><span class="note" role="status"></span><button class="btn primary">Save choices and sync</button></div>');
        const count = actions.querySelector("span");
        const save = actions.querySelector("button");
        const update = () => {
            count.textContent = `${choices.size} of ${rows.length} chosen`;
            save.disabled = choices.size !== rows.length;
        };
        list.appendChild(tools);
        // Put changed items first while keeping every unchanged choice visible.
        const ordered = [...rows].sort((a, b) => Number(choices.has(a.id)) - Number(choices.has(b.id)));
        const selectNewer = ordered.map(row => conflictCard(list, row, choices, update));
        newer.onclick = () => {
            for (const select of selectNewer) select();
            update();
            announce("Selected the newer version of every item. Review your choices before saving.");
        };
        refresh.onclick = async () => {
            list.inert = true;
            try {
                const next = await window.vault.syncConflicts();
                if (review.digest === next.digest) {
                    report("These versions are up to date. Your selections are unchanged.");
                } else {
                    draw(next, true);
                }
            } catch (e) {
                report(cleanError(e), true);
            } finally {
                list.inert = false;
            }
        };
        save.onclick = async () => {
            const decisions = rows.map(({ id }) => ({ id, choice: choices.get(id) }));
            hideReviewValues();
            list.inert = true;
            save.disabled = true;
            try {
                const result = await confirmReview("syncResolve", review.digest, decisions);
                if (!scroll.isConnected) return;
                if (result.status === "changed") return draw(result.review, true);
                list.replaceChildren();
                const message = result.delivered ? "Choices saved and sent to the sync repository." : "Choices saved on this device. Delivery is unconfirmed. Check sync before pushing again.";
                report([message, result.warning].filter(Boolean).join(" "), !result.delivered || !!result.warning);
            } catch (e) {
                report(cleanError(e), true);
                update();
            } finally {
                list.inert = false;
            }
        };
        list.appendChild(actions);
        update();
    }
    status.textContent = "Checking both versions…";
    try {
        draw(await window.vault.syncConflicts());
    } catch (e) {
        report(cleanError(e), true);
    }
}
