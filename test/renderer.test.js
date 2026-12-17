"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { runInNewContext } = require("node:vm");
const source = readFileSync(join(__dirname, "../renderer/reviews.js"), "utf8");

// Run the renderer's real click handlers without a webview, Tauri, or a vault.
// Only the controls the review panels use need a stand-in.
function element(html = "") {
    const selectors = new Map();
    const buttons = Array.from(html.matchAll(/<button\b/g), () => ({ focus() {} }));
    return {
        html, children: [], isConnected: true, textContent: "",
        scrollHeight: 100, clientHeight: 100, scrollTop: 0,
        appendChild(child) { this.children.push(child); },
        replaceChildren() { this.children = []; },
        querySelector(key) {
            if (!selectors.has(key)) selectors.set(key, element());
            return selectors.get(key);
        },
        querySelectorAll(key) {
            assert.equal(key, "button");
            return buttons;
        },
        focus() {}
    };
}

function page(vault = {}) {
    const actions = [];
    const context = {
        window: { vault },
        el: element,
        panel: target => target,
        cleanError: e => e.message,
        announce() {},
        render() {},
        human: async (...args) => { actions.push(args); },
        confirmReview: async (...args) => { actions.push(args); },
        openModal(modal, cancel) {
            context.modal = modal;
            context.escape = cancel;
            return () => { context.closed = true; };
        }
    };
    runInNewContext(source, context);
    return { context, actions };
}

function request(name, project) {
    return {
        id: name, agent: name, scopes: [ "read", "inject" ],
        roots: [], runCommands: [], anyRoot: false, enrollment: false,
        projects: [ { id: "example", name: project } ]
    };
}

test("agent review names each grant and submits only the selected snapshots in one call", async () => {
    const { context, actions } = page();
    const target = element();
    const reviews = [
        request("first", "One"), request("second", "Two"), request("third", "Three <private>")
    ];
    reviews[0].scopes.push("reveal");
    reviews[0].runCommands.push("npm test");
    reviews[0].anyRoot = true;
    context.renderAccessReviews(target, reviews);
    const [, first, second, third, buttons] = target.children;
    const [all, deny, approve] = buttons.querySelectorAll("button");
    assert.ok(approve.disabled && deny.disabled);
    assert.match(first.querySelector("strong").textContent, /first/);
    assert.match(first.querySelector(".note").textContent, /One.*reveal.*any folder.*npm test/s);
    assert.match(third.querySelector(".note").textContent, /Three <private>/);
    assert.ok(!third.html.includes("<private>"));
    all.onclick();
    second.querySelector("input").checked = false;
    second.querySelector("input").onchange();
    assert.equal(approve.disabled, false);
    await approve.onclick();
    assert.equal(actions.length, 1);
    const [name, selected, approval] = actions[0];
    assert.equal(name, "decideAccess");
    assert.equal(approval, true);
    assert.deepEqual(Array.from(selected), [reviews[0], reviews[2]]);
});

test("deleted project requests can only be denied, and stale refreshes do not replace a newer review", async () => {
    let release;
    const pending = new Promise(resolve => { release = resolve; });
    const vault = { accessRequests: () => pending };
    const { context, actions } = page(vault);
    const target = element();
    const refresh = context.refreshAccessReviews(target);
    const removed = request("agent", null);
    vault.accessRequests = async () => [removed];
    await context.refreshAccessReviews(target);
    release([request("another", "Other")]);
    await refresh;
    const [all, deny, approve] = target.children[2].querySelectorAll("button");
    all.onclick();
    assert.equal(approve.disabled, true);
    assert.equal(deny.disabled, false);
    await deny.onclick();
    assert.equal(actions.length, 1);
    assert.equal(actions[0][2], false);
    assert.deepEqual(Array.from(actions[0][1]), [removed]);
});

test("env preview groups new and overwritten keys, cancels on Escape, and submits only a review ID", async () => {
    for (const confirm of [false, true]) {
        const canceled = [];
        const preview = { project: "Example", newKeys: ["NEW"], overwrittenKeys: ["OLD"] };
        const { context, actions } = page({
            previewEnv: async () => ({ id: "ticket", preview }),
            cancelEnv: async id => { canceled.push(id); }
        });
        const result = context.importEnvInto("Example", element());
        await new Promise(resolve => setImmediate(resolve));
        const groups = context.modal.querySelector(".key-groups").children;
        assert.deepEqual(groups.map(n => n.textContent), ["New keys (1)", "NEW", "Will overwrite (1)", "OLD"]);
        assert.equal(actions.length, 0);
        if (confirm) context.modal.querySelectorAll("button")[1].onclick();
        else context.escape();
        assert.equal(await result, confirm);
        assert.ok(context.closed);
        assert.deepEqual(canceled, confirm ? [] : ["ticket"]);
        assert.deepEqual(actions.map(args => Array.from(args)), confirm ? [["importEnv", "ticket"]] : []);
    }
});

test("closing the file picker or navigating away never commits an import", async () => {
    const canceled = [];
    const { context, actions } = page({
        previewEnv: async project => project === "cancel" ? null : { id: "obsolete" },
        cancelEnv: async id => { canceled.push(id); }
    });
    assert.equal(await context.importEnvInto("cancel", element()), false);
    assert.equal(await context.importEnvInto("navigate", {isConnected: false}), false);
    assert.deepEqual(canceled, ["obsolete"]);
    assert.equal(actions.length, 0);
    assert.equal(context.modal, undefined);
});

const remoteSource = readFileSync(join(__dirname, "../renderer/remote-approvals.js"), "utf8");

function remotePage() {
    const { context, actions } = page({ remoteApprovals: async () => [] });
    context.isUnlockedView = () => true;
    context.document = { querySelector: () => null };
    runInNewContext(remoteSource, context);
    return { context, actions };
}

function remoteRequest(access = true) {
    return {
        id: "a".repeat(64), server: "b".repeat(16), device: "Build <host>",
        access, createdAt: Math.floor(Date.now() / 1000), expiresAt: Math.floor(Date.now() / 1000) + 600,
        description: {
            command: access ? "request-access" : "edit",
            details: [
                [ "agent", [ "<img src=x>" ] ],
                [ "projects", [ "Demo" ] ],
                access ? [ "scopes", [ "read", "inject" ] ] : [ "replaceKeys", [ "DEMO_KEY" ] ]
            ]
        }
    };
}

test("remote text rejects the same default-ignorable and blank characters as the signed protocol", () => {
    const { context } = remotePage();
    const ranges = JSON.parse(readFileSync(join(__dirname, "remote-untrusted-codepoints.json"), "utf8"));
    for (const [start, end] of ranges) {
        for (let point = parseInt(start, 16); point <= parseInt(end, 16); point++) {
            assert.throws(() => context.remoteText("A" + String.fromCodePoint(point) + "B"), /invalid text/, "U+" + point.toString(16));
        }
    }
    assert.equal(context.remoteText("Build server 東京"), '"Build server 東京"');
    assert.throws(() => context.remoteText("    "), /invalid text/);
});

test("the remote review renders untrusted text literally and signs only the chosen request", async () => {
    for (const [index, choice] of [ "once", "hour", "until-revoked", "deny" ].entries()) {
        const { context, actions } = remotePage();
        const request = remoteRequest();
        context.reviewRemote(request);
        const { modal } = context;
        const rows = modal.querySelector(".remote-overview").children;
        assert.equal(rows[0].querySelector("dd").children[0].textContent, '"Build <host>"');
        assert.equal(rows[1].querySelector("dd").children[0].textContent, '"<img src=x>"');
        assert.ok(!modal.html.includes("<host>") && !rows[1].html.includes("<img"));
        assert.equal(rows[3].querySelector("dd").children.length, 2);
        const choices = modal.querySelector(".remote-actions").children;
        assert.deepEqual(choices.map(button => button.textContent), [ "Once", "1 hour", "Until revoked" ]);
        const selected = [...choices, modal.querySelectorAll("button")[1]][index];
        await Promise.all([selected.onclick(), selected.onclick()]);
        assert.deepEqual(actions, [[ "decideRemote", request.id, choice ]]);
        assert.ok(context.closed);
    }
});

test("a remote admin change is single-command only and closing the dialog signs nothing", async () => {
    const { context, actions } = remotePage();
    const target = element();
    context.renderRemoteApprovals(target, [remoteRequest(false)]);
    target.children[0].querySelector("button").onclick();
    const modal = context.modal;
    const choices = modal.querySelector(".remote-actions").children;
    assert.deepEqual(choices.map(button => button.textContent), [ "Approve once" ]);
    const row = modal.querySelector(".remote-details").children[1];
    assert.equal(row.querySelector("dt").textContent, "Overwrite");
    assert.equal(row.querySelector("dd").children[0].textContent, '"DEMO_KEY"');
    context.escape();
    assert.ok(context.closed);
    assert.deepEqual(actions, []);
});

test("remote popups skip active editors, bad text and stale lists after a lock", async () => {
    const { context, actions } = remotePage();
    const target = element();
    context.document.activeElement = { matches: () => true };
    context.window.vault.remoteApprovals = async () => [remoteRequest()];
    await context.refreshRemoteApprovals(remoteRequest().id, target);
    assert.equal(target.children.length, 1);
    assert.equal(context.modal, undefined);
    for (const bad of [ "fake\nchoice", "ab\u202ecd", "x".repeat(257) ]) {
        const request = remoteRequest();
        request.description.details[0][1][0] = bad;
        assert.throws(() => context.reviewRemote(request), /invalid text/);
    }
    context.document.activeElement = null;
    const inFlight = context.refreshRemoteApprovals(remoteRequest().id, target);
    context.isUnlockedView = () => false;
    await inFlight;
    assert.equal(context.modal, undefined);
    assert.deepEqual(actions, []);
});

test("a remote alert opens only its new ID, even across a concurrent list refresh", async () => {
    const { context, actions } = remotePage();
    const target = element();
    const older = remoteRequest(false);
    const newer = remoteRequest(false);
    newer.id = "c".repeat(64);
    newer.createdAt += 3;
    newer.description.details = [["caller", ["new caller"]], ["newKeys", ["RETRY"]]];
    context.window.vault.remoteApprovals = async () => [older, newer];
    await context.refreshRemoteApprovals("withdrawn", target);
    assert.equal(context.modal, undefined);
    await Promise.all([context.refreshRemoteApprovals(newer.id, target), context.refreshRemoteApprovals(false, target)]);
    assert.equal(target.children[1].querySelector(".remote-who").textContent, 'Local process "new caller"');
    assert.equal(target.children[1].querySelector("time").textContent, context.remoteTime(newer));
    assert.equal(context.modal.querySelector("time").textContent, "Sent " + context.remoteTime(newer));
    const caller = context.modal.querySelector(".remote-overview").children[1];
    assert.equal(caller.querySelector("dd").children[0].textContent, '"new caller"');
    await context.modal.querySelector(".remote-actions").children[0].onclick();
    assert.deepEqual(actions, [["decideRemote", newer.id, "once"]]);
});

test("a new popup defers an older review but never swaps an active password or Touch ID decision", async () => {
    for (const confirming of [false, true]) {
        const { context, actions } = remotePage();
        const older = remoteRequest();
        const newer = remoteRequest(false);
        newer.id = "d".repeat(64);
        context.window.vault.remoteApprovals = async () => [older, newer];
        let shown;
        context.openModal = modal => {
            shown = modal;
            return () => { shown = undefined; };
        };
        context.document.querySelector = selector => selector === ".modal" ? shown : null;
        await context.refreshRemoteApprovals(older.id);
        const original = shown;
        const previous = original.querySelector(".remote-actions").children[0];
        let finish;
        context.confirmReview = (...args) => {
            actions.push(args);
            return new Promise(resolve => { finish = resolve; });
        };
        const pending = confirming ? previous.onclick() : undefined;
        await context.refreshRemoteApprovals(newer.id);
        if (confirming) {
            assert.equal(shown, original);
            finish();
            await pending;
            assert.deepEqual(actions, [["decideRemote", older.id, "once"]]);
        } else {
            assert.notEqual(shown, original);
            assert.equal(shown.querySelector(".card-title").textContent, "Edit a key");
            await previous.onclick();
            assert.deepEqual(actions, []);
        }
    }
});

test("remote approvals stay blocked until the end while risky scopes and all projects stay in the summary", async () => {
    const { context, actions } = remotePage();
    const open = context.openModal;
    context.openModal = (modal, cancel) => {
        modal.querySelector(".remote-details").scrollHeight = 2000;
        return open(modal, cancel);
    };
    const request = remoteRequest();
    request.description.details.push(["allProjects", ["Includes future projects"]]);
    request.description.details.push(["allowedCommands", Array.from({ length: 50 }, (_, i) => "build " + i)]);
    request.description.details.push(["scopes", ["reveal", "run"]]);
    context.reviewRemote(request);
    const summary = context.modal.querySelector(".remote-overview").children;
    const risks = summary.flatMap(row => row.querySelector("dd").children.filter(item => item.html.includes("remote-risk")));
    assert.deepEqual(risks.map(item => item.textContent), ['"All projects"', '"reveal"', '"run"']);
    const details = context.modal.querySelector(".remote-details");
    const choices = context.modal.querySelector(".remote-actions").children;
    assert.equal(context.modal.querySelectorAll("button")[1].disabled, false);
    assert.ok(choices.every(button => button.disabled));
    details.scrollTop = 1000;
    details.onscroll();
    await choices[1].onclick();
    assert.deepEqual(actions, []);
    assert.ok(choices.every(button => button.disabled));
    details.scrollTop = 1900;
    details.onscroll();
    assert.ok(choices.every(button => !button.disabled));
    await choices[1].onclick();
    assert.deepEqual(actions, [["decideRemote", request.id, "hour"]]);
});

test("withdrawn and expired reviews close without submitting an old selection", async () => {
    for (const expired of [ false, true ]) {
        const { context, actions } = remotePage();
        const request = remoteRequest();
        if (expired) request.expiresAt = Math.floor(Date.now() / 1000) - 1;
        context.reviewRemote(request);
        const button = context.modal.querySelector(".remote-actions").children[0];
        if (!expired) {
            await context.refreshRemoteApprovals(false);
            assert.ok(context.closed);
        }
        await button.onclick();
        assert.ok(context.closed);
        assert.deepEqual(actions, []);
    }
});
