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
        check(reviews.length === 2 && reviews[0].access && !reviews[1].access, "wrong waiting list");
        check(["Build server", "Test reader", "Demo <project>", "read"].every(t => popup.textContent.includes(t)), "incomplete review");
        check(!popup.querySelector("project"), "rendered markup");
        const choices = buttons(".remote-actions button");
        check(choices.map(b => b.textContent).join("/") === "Once/1 hour/Until revoked", "wrong choices");
        await decide(choices[1], "hour", reviews[0], true);
        const row = await until(() => {
            const rows = buttons(".remote-request");
            return rows.length === 1 && rows[0].textContent.includes("Edit a key") && rows[0];
        }, "remaining request");
        row.querySelector("button").click();
        check(query(".remote-modal").textContent.includes("DEMO_KEY"), "missing target key");
        check(buttons(".remote-actions button").length === 1, "admin command allowed a long grant");
        await decide(query(".remote-footer .danger"), "deny", reviews[1], false);
        check((await window.vault.remoteApprovals()).length === 0, "consumed reviews still waiting");
        // Allow the coalesced autosync push to complete before graceful shutdown.
        await until(async () => (await window.vault.projects()).some(p => p.name === "Delivery confirmed"), "verified server receipt");
        await finish(true, "Desktop remote approval flow passed.");
    }
    window.addEventListener("DOMContentLoaded", () => run().catch(e => finish(false, "Remote approval flow failed. " + e.message)));
})();
