"use strict";

// Loaded only by the debug ui-test build, in a fresh paired test vault.
(() => {
    if (location.pathname.endsWith("/quick.html")) return;
    const password = "synthetic-desktop-test";
    const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
    async function until(probe, label) {
        const end = Date.now() + 30000;
        while (Date.now() < end) {
            const result = await probe();
            if (result) return result;
            await sleep(50);
        }
        throw new Error("Timed out waiting for " + label);
    }
    function check(condition, label) {
        if (!condition) throw new Error(label);
    }
    const query = selector => document.querySelector(selector);
    const buttons = selector => Array.from(document.querySelectorAll(selector));
    const finish = (ok, report) => window.__TAURI__.core.invoke("ui_test", { action: "finish", arg: { ok, report } });
    async function decide(button, choice, review, testWrongPassword) {
        // A developer's interactive Mac may have enrolled fingerprints.
        // Exercise the real password gate directly there to avoid an unattended OS sheet.
        if ((await window.vault.state()).touchId.available) {
            await window.vault.decideRemote(review.id, choice, password);
            query(".remote-footer .ghost").click();
            return;
        }
        button.click();
        const input = await until(() => query("#confirm-password"), "fresh proof of presence");
        const modal = input.closest(".modal");
        const confirm = modal.querySelector(".primary");
        if (testWrongPassword) {
            input.value = "incorrect-demo-password";
            confirm.click();
            await until(() => modal.querySelector(".err").textContent.includes("Wrong password"), "password rejection");
            check((await window.vault.remoteApprovals()).length === 2, "a failed gate changed the approval queue");
            await sleep(1200);
        }
        input.value = password;
        confirm.click();
        await until(() => !query(".remote-modal") && !query("#confirm-password"), "decision");
    }
    async function run() {
        await until(() => window.vault && query("input[type=password]"), "unlock page");
        const refused = await window.vault.remoteApprovals().then(() => false, () => true);
        check(refused, "locked window disclosed reviews");
        check((await window.vault.unlock(password)).ok, "could not unlock test vault");
        const popup = await until(() => query(".remote-modal"), "automatic popup");
        const reviews = await window.vault.remoteApprovals();
        check(reviews.length === 2 && !reviews[0].access && reviews[1].access, "wrong waiting list");
        check(["Synthetic caller", "end-agent", "end-project", "build-30", "/synthetic/16/", "Review through the last line"].every(t => popup.textContent.includes(t)), "incomplete review");
        check(!popup.querySelector("project"), "rendered markup");
        // GTK can reserve part of the default window for its menu bar.
        // Measure the real renderer at exactly 480 × 740, then repeat
        // the visibility check in the platform's native content area.
        popup.style.width = "480px";
        popup.style.height = "740px";
        await sleep(100);
        const bounds = popup.getBoundingClientRect();
        check(bounds.width === 480 && bounds.height === 740, "unexpected review viewport " + bounds.width + " × " + bounds.height);
        const summary = query(".remote-overview"), details = query(".remote-details");
        const visible = node => {
            const r = node.getBoundingClientRect();
            const viewport = popup.getBoundingClientRect();
            return r.height > 0 && r.width > 0 && r.left >= 0 && r.right <= viewport.width && r.top >= 0 && r.bottom <= viewport.height;
        };
        const pinned = () => {
            check(["Build server", "Test reader", "Demo <project>", "read"].every(t => summary.textContent.includes(t)), "missing fixed summary");
            check(visible(summary) && summary.getBoundingClientRect().bottom <= details.getBoundingClientRect().top, "summary scrolled out of view");
            const risky = buttons(".remote-overview .remote-risk");
            check(risky.length === 2 && risky.every(visible) && risky.some(n => n.textContent.includes("run")) && risky.some(n => n.textContent.includes("reveal")), "risky scopes hidden");
        };
        pinned();
        const choices = buttons(".remote-actions button");
        check(choices.map(b => b.textContent).join("/") === "Once/1 hour/Until revoked", "wrong choices");
        check(choices.every(visible) && choices.every(b => b.disabled), "approval available before the review");
        check(!query(".remote-footer .danger").disabled && visible(query(".remote-footer .danger")), "denial must be available");
        check(details.scrollHeight > 3 * details.clientHeight && details.clientHeight > 0, "long review did not scroll");
        details.scrollTop = details.scrollHeight / 2;
        await sleep(100);
        pinned();
        check(choices.every(b => b.disabled), "approval available midway through review");
        details.scrollTop = details.scrollHeight;
        await until(() => choices.every(b => !b.disabled), "approval after scrolling");
        pinned();
        popup.style.width = "";
        popup.style.height = "";
        await sleep(100);
        pinned();
        details.scrollTop = details.scrollHeight;
        await until(() => choices.every(b => visible(b) && !b.disabled), "approval in the native window");
        await decide(choices[1], "hour", reviews[1], true);
        const row = await until(() => {
            const rows = buttons(".remote-request");
            return rows.length === 1 && rows[0].textContent.includes("Edit a key") && rows[0];
        }, "remaining request");
        row.querySelector("button").click();
        check(query(".remote-modal").textContent.includes("DEMO_KEY"), "missing target key");
        check(buttons(".remote-actions button").length === 1, "admin command allowed a long grant");
        await decide(query(".remote-footer .danger"), "deny", reviews[0], false);
        check((await window.vault.remoteApprovals()).length === 0, "consumed reviews still waiting");
        // Allow the coalesced autosync push to complete before graceful shutdown.
        await until(async () => (await window.vault.projects()).some(p => p.name === "Delivery confirmed"), "verified server receipt");
        await finish(true, "Desktop remote approval flow passed.");
    }
    window.addEventListener("DOMContentLoaded", () => run().catch(e => finish(false, "Remote approval flow failed. " + e.message)));
})();
