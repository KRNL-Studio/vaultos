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
