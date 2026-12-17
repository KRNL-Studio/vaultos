"use strict";

// The desktop UI flow. scripts/test-desktop-ui.mjs injects this into both windows of a
// `ui-test` debug build. Each window waits for its phase, acts like the human, and moves the
// flow on through the `ui_test` command. Synthetic values only.
(() => {
    const password = "synthetic-ui-password";
    const value = "synthetic-demo-only";
    const isQuick = location.pathname.endsWith("/quick.html");
    const ui = (action, arg = null) => window.__TAURI__.core.invoke("ui_test", {
        action: action,
        arg: arg
    });
    const sleep = ms => new Promise(r => setTimeout(r, ms));
    const assert = (ok, message) => {
        if (!ok) throw new Error(message);
    };
    // Generous: each unlock runs the full key derivation, which a loaded machine slows down.
    const until = async (probe, what, ms = 60000) => {
        const end = Date.now() + ms;
        for (;;) {
            let found = null;
            try {
                found = await probe();
            } catch {}
            if (found) return found;
            if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
            await sleep(50);
        }
    };
    const shown = e => !!e && e.getClientRects().length > 0;
    const named = (e, name, exact) => {
        const label = (e.getAttribute("aria-label") || e.textContent).trim();
        return exact ? label === name : label.includes(name);
    };
    const button = (name, exact = true) => until(() => [ ...document.querySelectorAll("button, [role=button], .crumb") ].find(b => shown(b) && named(b, name, exact)), `button ${name}`);
    const field = placeholder => until(() => [ ...document.querySelectorAll("input, textarea") ].find(e => shown(e) && e.placeholder === placeholder), `field ${placeholder}`);
    const query = selector => until(() => [ ...document.querySelectorAll(selector) ].find(shown), selector);
    const text = t => until(() => document.body.innerText.includes(t), `text ${t}`);
    const click = async name => (await button(name)).click();
    const fill = (e, v) => {
        e.focus();
        e.value = v;
        e.dispatchEvent(new Event("input", {
            bubbles: true
        }));
    };
    const mac = navigator.platform.startsWith("Mac");
    const press = (e, key, withModifier = false) => e.dispatchEvent(new KeyboardEvent("keydown", {
        key: key,
        bubbles: true,
        cancelable: true,
        metaKey: withModifier && mac,
        ctrlKey: withModifier && !mac
    }));
    const failure = async promise => {
        try {
            await promise;
            return null;
        } catch (e) {
            return e.message || String(e);
        }
    };
    const unlockRace = async (first, second) => {
        const a = window.vault.unlock(first);
        await sleep(30);
        return Promise.all([ a, window.vault.unlock(second) ]);
    };

    const confirmBatch = async () => {
        const input = await query("#confirm-password");
        assert(document.activeElement === input, "confirmation focuses the password field");
        fill(input, password);
        press(input, "Enter");
        await until(() => !document.querySelector(".modal"), "confirmation to close");
    };

    const reviewFlow = async () => {
        await ui("prepareReviews");
        (await button("Projects", false)).click();
        await until(() => document.querySelector(".review-link .review-badge")?.textContent === "3", "combined count");
        (await button("Needs your review", false)).click();
        await text("Agent access requests");
        await text("Replaces an existing value");
        await text("Builder");
        await text("Laptop");
        const groups = [...document.querySelectorAll(".review-project")].map(e => e.textContent);
        assert(groups.join() === "Tools,Work", "keys grouped by project");
        const controls = [...document.querySelectorAll(".review-center .navrow button:first-child")];
        const sections = controls.map(b => document.getElementById(b.getAttribute("aria-describedby"))?.textContent);
        assert(sections.join() === "Keys for .env,Agent access requests", "selection controls identify their own group");
        assert(!document.body.textContent.includes("synthetic-waiting"), "the review conceals values");
        const reveal = await query(".review-key .review-reveal");
        reveal.focus();
        reveal.click();
        await until(() => document.querySelector(".review-value")?.textContent.includes("synthetic-waiting"), "requested reveal");
        assert(document.activeElement === reveal && reveal.getAttribute("aria-expanded") === "true", "keyboard focus stays on Hide");
        reveal.click();
        assert(!document.body.textContent.includes("synthetic-waiting"), "Hide clears the value");
        await click("Select all");
        assert(!document.querySelector(".access-reviews:last-child input").checked, "key selection leaves grants alone");
        await click("Approve 2");
        press(await query("#confirm-password"), "Escape");
        assert((await window.vault.pending()).length === 2, "cancel saved nothing");
        await click("Approve 2");
        const invalid = await query("#confirm-password");
        fill(invalid, "synthetic-invalid");
        press(invalid, "Enter");
        await text("Wrong password");
        assert(invalid.value === "" && document.activeElement === invalid, "failed confirmation clears and refocuses the password");
        assert((await window.vault.pending()).length === 2, "wrong password saved nothing");
        await sleep(1100); // The normal password retry delay applies to reviews too.
        await ui("changePending");
        await confirmBatch();
        await text("Skipped Work / AGENT_B");
        await text("Approved 1 key");
        const pending = await window.vault.pending();
        assert(pending.length === 1 && pending[0].key === "AGENT_B", "only the unchanged key was approved");
        (await query(".review-key input")).click();
        await click("Decline 1");
        await confirmBatch();
        await text("Declined 1 key");
        assert((await window.vault.pending()).length === 0, "declined key left the queue");
        await text("Helper");
        await click("Select all");
        await click("Deny");
        await text("You’re all caught up.");
        assert((await window.vault.accessRequests()).length === 0, "access request handled separately");

        await click("Settings");
        await click("Sync");
        await click("Review conflicts");
        await text("Office");
        await text("Value different");
        await text("These are separate items with the same name");
        await text("Keeping one moves the other to Trash as NEW_COPY");
        const refusedPush = await failure(window.vault.syncPush());
        assert(refusedPush?.includes("Concurrent changes need review"), "a preview cannot authorize a push");
        const submit = await button("Save choices and sync");
        assert(submit.disabled, "need a choice for every item");
        assert(!document.body.textContent.includes("synthetic-away"), "conflicts conceal values");
        const showOther = await query(".conflict-version:nth-child(2) .review-reveal");
        showOther.click();
        await until(() => document.body.textContent.includes("synthetic-away"), "explicit remote reveal");
        showOther.click();
        await click("Use the newer version for all");
        assert(!submit.disabled, "newer selects every version");
        const choose = async (key, choice) => {
            const card = await until(() => [...document.querySelectorAll(".conflicts .card")].find(e => e.querySelector(".card-title").textContent.endsWith(key)), "conflict card");
            card.querySelector('input[value="' + choice + '"]').click();
        };
        await choose("FIRST", "both");
        await choose("NEW", "both");
        await choose("SECOND", "local");
        submit.click();
        await query("#confirm-password");
        await ui("changeRemote");
        await confirmBatch();
        await text("Review 1 changed item");
        const retained = [...document.querySelectorAll(".conflicts input:checked")];
        assert(retained.length === 2 && retained.every(input => input.value === "both"), "retained only the unchanged choices");
        assert(!(await window.vault.secrets("Tools")).some(i => i.key === "FIRST_COPY"), "a stale review saved nothing");
        await choose("SECOND", "remote");
        await click("Save choices and sync");
        await confirmBatch();
        await text("Choices saved and sent");
        assert((await window.vault.reveal("Tools", "FIRST_COPY")).value === "synthetic-away", "second version copied under its reviewed name");
        assert((await window.vault.reveal("Tools", "NEW_COPY")).value === "synthetic-away", "separate item kept under its reviewed name");
        assert((await window.vault.reveal("Tools", "SECOND")).value === "synthetic-latest", "refreshed version saved");
        assert((await window.vault.syncConflicts()).conflicts.length === 0, "no conflicts remain");
        await click("Settings");
        (await button("Projects", false)).click();
        await button("Example App", false);
        await ui("log", "Batch key review, access requests and signed conflict resolution passed.");
    };

    const checkActivity = async () => {
        // Enough real, signed events to cross the first page.
        for (let i = 0; i < 41; i++) await window.vault.reveal("Example App", "DEMO_API_KEY");
        await click("Activity");
        await text("Log verified");
        await text("You used DEMO_API_KEY in Example App");
        const list = await query(".activity-list");
        assert(list.children.length === 40, "Activity loads one page at a time");
        assert(list.querySelector("li p span").textContent === "This device", "the row names the recording device");
        assert(list.querySelector("time").dateTime, "the row exposes its recorded timestamp");
        assert(!document.body.innerText.includes(value), "Activity never shows the secret");
        assert(!JSON.stringify(await window.vault.activity({})).includes(value), "Activity IPC carries no values");
        await click("Load older entries");
        await until(() => list.children.length > 40, "older activity");
        assert(document.activeElement === list.children[40], "focus moves to the first older entry");
        const form = await query(".activity-filter");
        form.querySelector("summary").click();
        for (const name of [ "device", "project", "key", "action", "outcome", "agent", "since", "until" ]) {
            assert(form.elements[name].labels.length === 1, "the " + name + " filter has a label");
        }
        fill(form.elements.device, "local");
        fill(form.elements.outcome, "success");
        fill(form.elements.key, "ABSENT");
        await click("Apply filters");
        await text("No matching activity.");
        fill(form.elements.project, "Example App");
        fill(form.elements.key, "DEMO_API_KEY");
        fill(form.elements.action, "reveal");
        await click("Apply filters");
        await until(() => list.children.length === 40, "filtered activity");
        await click("Clear filters");
        await until(() => !form.elements.key.value && !form.querySelector("button").disabled, "the filters to clear");
        const sharing = await query(".activity-checks [role=switch]");
        assert(sharing.checked, "new activity is shared by default");
        sharing.click();
        await text("You paused activity sharing");
        assert(!sharing.checked, "the sharing setting persists when the page reloads");
        sharing.click();
        await text("You turned on activity sharing");
        assert(sharing.checked, "activity sharing can resume");
        // Exercise the verification list with the same IPC shape as the
        // multi-device Git tests, without damaging the flow's live vault.
        const activity = window.vault.activity;
        const issues = [];
        try {
            window.vault.activity = async request => {
                const page = await activity(request);
                page.devices.push({
                    id: "peer", label: "Server", local: false, sharing: true,
                    gaps: [ { from: 2, to: 8, message: "Activity sharing was paused" } ],
                    problems: issues
                });
                page.verified = !issues.length;
                page.complete = false;
                return page;
            };
            await click("Refresh");
            await text("History incomplete");
            await text("Entries 2–8");
            issues.push({ from: 12, message: "Altered activity segment", at: "2026-01-02T12:00:00Z" },
                { from: 18, message: "Missing activity checkpoint", after: "2026-01-02T13:00:00Z" });
            await click("Refresh");
            await text("Verification problem");
            const checks = await query(".activity-checks details");
            assert(checks.open, "the verification details open when a source has a problem");
            const source = checks.querySelector("li");
            assert(source.querySelector("strong").textContent === "Server", "affected devices come first");
            assert(source.querySelectorAll(".activity-problem").length === 2, "all integrity problems appear");
            assert(source.innerText.includes("From entry 12 at ") && source.innerText.includes("From entry 18 after "), "each failure has a trusted time");
            assert(source.innerText.indexOf("Missing activity checkpoint") < source.innerText.indexOf("Entries 2–8"), "failures appear before known gaps");
        } finally {
            window.vault.activity = activity;
        }
        await click("Refresh");
        await text("Log verified");
        await ui("log", "Activity verified, filtered and paged. Sharing paused and resumed. Failures listed before coverage gaps.");
        (await button("Projects", false)).click();
        await button("Example App", false);
    };

    const phases = {
        // Setup, locked IPC, create, reveal, lock, unlock, popups, sync pull, search.
        main: async () => {
            await text("Set up your vault");
            assert(await failure(window.vault.projects()), "IPC must be locked before setup");
            fill(await field("Master password"), password);
            fill(await field("Confirm password"), password);
            await click("Create vault");
            (await button("New project", false)).click();
            fill(await field("Project name"), "Example App");
            await click("Add");
            await text("Add key");
            await window.vault.setSecret("Example App", {
                key: "DEMO_API_KEY",
                value: value,
                provider: "custom",
                note: "Synthetic example. Never a live credential."
            });
            (await button("Projects", false)).click();
            (await button("Example App", false)).click();
            await click("Reveal");
            await text(`Value: ${value}`);
            const name = await until(() => [ ...document.querySelectorAll("*") ].find(e => e.children.length === 0 && e.textContent.trim() === "DEMO_API_KEY"), "the credential name");
            const box = name.getBoundingClientRect();
            assert(box.width > 100 && box.height < 40, "the credential name stays readable beside its icon");
            await click("Lock");
            await button("Unlock");
            assert(!document.body.innerText.includes(value), "lock hides the revealed value");
            assert(await failure(window.vault.reveal("Example App", "DEMO_API_KEY")), "lock must revoke IPC access");
            assert(await failure(window.vault.activity({})), "lock protects activity");
            assert(await failure(window.vault.setActivitySharing(false)), "lock protects the sharing setting");
            fill(await field("Master password"), password);
            await click("Unlock");
            await button("Example App", false);
            assert(window.open("https://example.com") === null, "pages cannot open windows");
            assert(JSON.stringify(await ui("visible")) === "[\"main\"]", "no new window opened");
            const pull = await failure(window.vault.syncPull(false));
            assert(/cannot update the sync repo: .*unreachable\.git/.test(pull || ""), `a failed pull says why (got: ${pull})`);
            const found = await window.vault.search("demo");
            assert(found.length === 1 && found[0].key === "DEMO_API_KEY", "search finds the item");
            assert(!JSON.stringify(found).includes(value), "search results carry no values");
            await checkActivity();
            // Typed items: the generator, a one-time code field, the Trash and Watchtower.
            const pin = await window.vault.generate({
                kind: "pin",
                length: 6
            });
            assert(/^\d{6}$/.test(pin.value), "the generator makes a PIN");
            await window.vault.setSecret("Example App", {
                key: "SYNTH_2FA",
                provider: "custom",
                value: "synthetic-otp-item",
                kind: "login",
                tags: [ "ci" ],
                fields: [ {
                    label: "2FA",
                    kind: "otp",
                    value: "JBSWY3DPEHPK3PXP"
                } ]
            });
            const item = (await window.vault.secrets("Example App")).find(s => s.key === "SYNTH_2FA");
            assert(item && item.hasOtp && item.kind === "login" && !JSON.stringify(item).includes("JBSWY3DP"), "the code's secret stays sealed");
            assert(/^\d{6}$/.test((await window.vault.otp("Example App", "SYNTH_2FA")).code), "a one-time code");
            await window.vault.deleteSecret("Example App", "SYNTH_2FA");
            assert(!(await window.vault.secrets("Example App")).some(s => s.key === "SYNTH_2FA"), "a deleted item leaves the list");
            await click("Trash");
            await text("SYNTH_2FA");
            await click("Restore");
            await text("The Trash is empty");
            assert((await window.vault.secrets("Example App")).some(s => s.key === "SYNTH_2FA"), "Restore brings it back");
            (await button("Projects", false)).click();
            // The editor keeps a sealed field it shows concealed, and saves it unchanged.
            (await button("Example App", false)).click();
            const edit = await until(() => [ ...document.querySelectorAll(".secret.card") ].find(c => c.dataset.key === "SYNTH_2FA")?.querySelector("button:nth-of-type(3)"), "the item's Edit button");
            assert(edit.textContent === "Edit", "the third action edits");
            edit.click();
            const label = await field("Label");
            assert(label.value === "2FA", "the custom field shows its label");
            assert(label.closest(".cfield").querySelector("input[type=password]").value === "JBSWY3DPEHPK3PXP", "the editor holds the field's value concealed");
            await click("Save");
            await text("SYNTH_2FA");
            const saved = (await window.vault.secrets("Example App")).find(s => s.key === "SYNTH_2FA");
            assert(saved.hasOtp && saved.tags.join() === "ci", "saving unchanged keeps the code and tags");
            (await button("Projects", false)).click();
            await click("Watchtower");
            await button("Check now");
            await reviewFlow();
            // The Secret Key: added after its Emergency Kit is saved, the kit saved again, removed.
            await click("Settings");
            fill(await field("Master password"), password);
            await click("Add a Secret Key");
            await button("Replace Secret Key");
            assert((await window.vault.secretKeyState()).secretKey, "the vault uses a Secret Key");
            fill(await field("Master password"), "wrong-" + password);
            await click("Save Emergency Kit");
            await text("Wrong password");
            await sleep(1100); // a wrong password delays the next try by a second
            fill(await field("Master password"), password);
            await click("Save Emergency Kit");
            await text("Emergency Kit saved.");
            fill(await field("Master password"), password);
            await click("Remove Secret Key");
            await click("Click again to remove");
            await button("Add a Secret Key");
            assert(!(await window.vault.secretKeyState()).secretKey, "the Secret Key is removed");
            (await button("Projects", false)).click();
            await button("Example App", false);
            press(document.body, "k", true);
            const box2 = await query(".searchbox input");
            fill(box2, "demo api");
            await query(".results .row.result");
            press(box2, "Enter");
            const card = await query(".secret.card.flash");
            assert(typeof window.quick === "undefined", "the main window has no Quick Access API");
            card.classList.remove("flash");
            await ui("setPhase", "quick");
            await ui("showQuick");
            await until(async () => await ui("phase") === "quick-done", "Quick Access");
            await query(".secret.card.flash");
            await until(async () => JSON.stringify(await ui("visible")) === "[\"main\"]", "Quick Access to hide after opening an item");
            await ui("setPhase", "closed");
            await ui("closeMain");
        },
        // Its own window and API: metadata only, then Mod+Enter opens the item in the main window.
        quick: async () => {
            const q = await query("#q:not([disabled])");
            assert(typeof window.vault === "undefined", "Quick Access has no main-window API");
            assert(await failure(window.__TAURI__.core.invoke("vault", {
                channel: "activity", args: [ {} ]
            })), "Quick Access cannot use Activity IPC");
            const found = await window.quick.search("demo");
            assert(found.length === 1, "Quick Access finds the item");
            assert(!JSON.stringify(found).includes(value), "Quick Access never receives values");
            fill(q, "DEMO");
            await query("#results li[aria-selected=true]");
            await ui("setPhase", "quick-done");
            press(q, "Enter", true);
        },
        // Closing the main window locked the vault; the app waits in the menu bar.
        closed: async () => {
            await until(async () => (await window.quick.state()).unlocked === false, "the vault to lock on close");
            const e = await failure(window.quick.search("demo"));
            assert(/Vault is locked/.test(e || ""), `a locked search is refused (got: ${e})`);
            await ui("setPhase", "reopened");
            await ui("reopen");
        },
        // Overlapping unlocks run one at a time: a wrong password delays the attempt behind it,
        // and a wrong attempt never gives back the ownership a correct one gained.
        reopened: async () => {
            await text("VaultOS is locked");
            fill(await field("Master password"), password);
            await click("Unlock");
            await button("Example App", false);
            await click("Lock");
            await button("Unlock");
            const [ wrong, delayed ] = await unlockRace("synthetic-wrong-password", password);
            assert(wrong.ok === false, "a wrong password fails");
            assert(/Wait a moment/.test(delayed.error || ""), "the queued attempt honours the delay");
            assert(await ui("ownerLock") === null, "a failed unlock releases the vault");
            await sleep(1200);
            const [ right, after ] = await unlockRace(password, "synthetic-wrong-password");
            assert(right.ok === true && after.ok === false, "the right password unlocks; the late wrong one fails");
            assert(await ui("ownerLock") === String(await ui("pid")), "the app still owns the vault");
            // macOS: the vault locks before the Mac sleeps, and releases the vault.
            if (await ui("willSleep")) {
                await text("VaultOS is locked");
                assert((await window.vault.state()).unlocked === false, "sleep locks the vault");
                await until(async () => await ui("ownerLock") === null, "the vault to be released before sleep");
            }
            await ui("finish", {
                ok: true,
                report: "Desktop flow passed: setup, locked IPC, create, reveal, lock, unlock, blocked popups, sync pull reason, search, Activity filters, paging and sharing, typed items, Trash, Watchtower, Secret Key and Emergency Kit, Quick Access, close to menu bar, overlapping unlocks, lock before sleep."
            });
        }
    };
    const mine = isQuick ? [ "quick", "closed" ] : [ "main", "reopened" ];

    const run = async () => {
        const done = new Set();
        for (;;) {
            const phase = await ui("phase") || "main";
            if (mine.includes(phase) && !done.has(phase)) {
                done.add(phase);
                try {
                    await phases[phase]();
                } catch (e) {
                    await ui("finish", {
                        ok: false,
                        report: `${phase}: ${e.message || "desktop call failed"} | ${location.pathname} | ${document.querySelector("h1")?.textContent || "no heading"}`
                    });
                }
            }
            await sleep(100);
        }
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run); else run();
})();
