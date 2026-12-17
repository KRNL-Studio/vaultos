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
    const text = t => until(() => document.body.innerText.includes(t), t.startsWith("Value:") ? "revealed value" : `text ${t}`);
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

    async function projectValuesFlow() {
        const select = (control, name) => {
            control.value = name;
            control.dispatchEvent(new Event("change", { bubbles: true }));
        };
        const create = async name => {
            await click("New environment…");
            const input = await field("dev, staging or prod");
            assert(input.labels.length === 1, "environment name has a label");
            fill(input, name);
            assert((await query(".environment-box input.chk")).checked === (name === "prod"), "prod starts protected");
            await click("Create environment");
            await until(() => document.querySelector(".environment-bar select")?.value === name, "selected environment");
        };
        const card = key => document.querySelector(`.secret.card[data-key="${key}"]`);
        const action = async (key, label) => {
            const b = await until(() => [ ...card(key).querySelectorAll("button") ].find(b => named(b, label, true)), label);
            b.click();
        };
        await create("dev");
        await text("Fallback to normal");
        await action("DEMO_API_KEY", "Set override…");
        const override = "synthetic-development-override";
        fill(await query(".environment-box input[type=password]"), override);
        await click("Save override");
        await until(() => card("DEMO_API_KEY")?.querySelector(".badge")?.textContent === "Override", "saved override");
        await action("DEMO_API_KEY", "Reveal");
        await text("Value: " + override);
        // Simulate changes arriving while the project screen is already open.
        await action("DEMO_API_KEY", "Hide");
        await window.vault.deleteSecret("Example App", "DEMO_API_KEY", { environment: "dev" });
        await action("DEMO_API_KEY", "Reveal");
        await until(() => card("DEMO_API_KEY").querySelector("[data-value-source]").textContent === "Fallback to normal", "actual fallback");
        await action("DEMO_API_KEY", "Hide");
        await window.vault.setSecret("Example App", { key: "DEMO_API_KEY", value: override }, { environment: "dev" });
        await action("DEMO_API_KEY", "Reveal");
        await text("Value: " + override);
        assert(card("DEMO_API_KEY").querySelector("[data-value-source]").textContent === "Override", "actual override");
        await window.vault.setSecret("Example App", { key: "DEMO_API_KEY", value: "synthetic-rotated-dev" }, { environment: "dev" });
        await action("DEMO_API_KEY", "Versions…");
        await button("Restore this version");
        const versions = [ ...document.querySelectorAll(".secret.card button") ].filter(b => named(b, "Restore this version", true));
        versions[1].click();
        await text("Restore only the dev override.");
        assert(!document.querySelector(".environment-box").innerText.includes(override), "version review hides values");
        await click("Restore value");
        await until(() => card("DEMO_API_KEY") && document.querySelector(".environment-bar select")?.value === "dev", "restore returns to dev");
        await action("DEMO_API_KEY", "Reveal");
        await text("Value: " + override);
        await create("prod");
        assert(!document.body.innerText.includes(override), "switch hides the previously revealed value");
        await text("Missing override");
        assert((await query(".environment-bar input.chk")).disabled, "protected environment stays strict");
        assert(await failure(window.vault.copy("Example App", "DEMO_API_KEY", { environment: "prod" })), "protected copy cannot fall back");
        await click("Compare…");
        await click("Compare");
        const diff = await query(".environment-diff table");
        assert(diff.textContent.includes("DEMO_API_KEY") && diff.textContent.includes("Missing"), "compare shows missing keys");
        assert(!diff.textContent.includes(value) && !diff.textContent.includes(override), "compare shows no secret values");
        press(diff, "Escape");
        await until(() => !document.querySelector(".modal"), "dismissed comparison");
        await create("temporary");
        await action("DEMO_API_KEY", "Set override…");
        fill(await query(".environment-box input[type=password]"), override);
        await click("Save override");
        await until(() => card("DEMO_API_KEY")?.querySelector("[data-value-source]")?.textContent === "Override", "override to remove");
        await click("Settings…");
        await click("Remove environment…");
        const removed = await query(".environment-review");
        assert(removed.textContent.includes("DEMO_API_KEY") && !document.querySelector(".environment-box").textContent.includes(override), "value-free removal review");
        await click("Remove environment");
        await until(() => document.querySelector(".environment-bar select")?.value === "", "normal after removal");
        assert(!(await window.vault.environments("Example App")).some(e => e.name === "temporary"), "removed environment");
        select(await query(".environment-bar select"), "");
        await button("Link key…");
        await window.vault.createProject("Shared source");
        await window.vault.setSecret("Shared source", { key: "ORIGINAL", value: "synthetic-linked-item" });
        await click("Link key…");
        const alias = await query(".environment-box input.mono");
        fill(alias, "ALIAS");
        await until(() => document.querySelector(".environment-box select:last-of-type") && !document.querySelector(".environment-box .primary").disabled, "link review");
        await click("Create link");
        await until(() => card("ALIAS")?.innerText.includes("Linked"), "linked badge");
        await action("ALIAS", "Reveal");
        await text("Value: synthetic-linked-item");
        await action("ALIAS", "Change link…");
        await until(() => document.querySelectorAll(".environment-box select")[1]?.selectedOptions[0]?.text === "ORIGINAL", "current source key");
        const source = await query(".environment-box select");
        assert(source.selectedOptions[0].text === "Shared source", "current source project");
        press(source, "Escape");
        await until(() => !document.querySelector(".modal"), "dismissed link");
        assert(await failure(window.vault.setSecret("Example App", { key: "ALIAS", value: "synthetic" })), "editing cannot turn a link into a new secret");
        assert(await failure(window.vault.deleteSecret("Shared source", "ORIGINAL")), "deletion requires reviewing dependent links");
        (await button("Projects", false)).click();
        (await button("Shared source", false)).click();
        await action("ORIGINAL", "Move to Trash");
        await text("Example App/ALIAS");
        await click("Cancel");
        await window.vault.deleteSecret("Shared source", "ORIGINAL", {}, [ "Example App/ALIAS" ]);
        assert((await window.vault.trashLinks()).includes("Example App/ALIAS"), "Trash review lists aliases");
        assert(await failure(window.vault.purgeSecret("Shared source", "ORIGINAL")), "permanent deletion requires review");
        assert(await failure(window.vault.emptyTrash()), "emptying the Trash requires review");
        await window.vault.restoreSecret("Shared source", "ORIGINAL");
        (await button("Projects", false)).click();
        (await button("Example App", false)).click();
        await until(() => card("ALIAS"), "returned to the project");
    }

    async function agentEnvironmentsFlow() {
        const project = (await window.vault.projects()).find(p => p.name === "Example App");
        const { id } = await window.vault.enrolAgent("UI build agent", [ "read" ], [ project.id ], [], {});
        const agent = async () => (await window.vault.agents()).find(a => a.id === id);
        await click("Agents");
        await click("Environments…");
        const checks = () => [ ...document.querySelectorAll(".environment-box input.chk") ];
        await until(() => checks().length === 3, "agent environment choices");
        assert(checks()[0].checked && checks().slice(1).every(c => !c.checked), "agent begins with normal access alone");
        assert(checks().every(c => c.labels.length), "environment grant checkboxes have labels");
        checks()[0].click();
        checks().find(c => c.labels[0].textContent.includes("prod · Protected")).click();
        await click("Save access");
        await until(() => !document.querySelector(".modal"), "grant saved");
        const grant = (await agent()).environmentGrants[project.id];
        assert(!grant.normal && grant.environments.prod && !grant.environments.dev, "only prod granted");
        await click("Environments…");
        await until(() => checks().length === 3, "reopened environment choices");
        assert(!checks()[0].checked && checks().filter(c => c.checked).length === 1, "grant survives reloading");
        await click("Cancel");
        await window.vault.revokeAgent(id);
        await click("Settings");
    }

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
            await projectValuesFlow();
            await ui("log", "Project environments, comparison, linked keys and deletion review passed.");
            (await button("Projects", false)).click();
            await click("Watchtower");
            await button("Check now");
            (await button("Projects", false)).click();
            await click("Settings");
            await agentEnvironmentsFlow();
            await ui("log", "Explicit desktop environment grants passed.");
            // The Secret Key: added after its Emergency Kit is saved, the kit saved again, removed.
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
                report: "Desktop flow passed including setup, unlock, items, environments, links, Trash, Secret Key and Quick Access."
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
                        report: `${phase}: ${e.message} | ${location.href}`
                    });
                }
            }
            await sleep(100);
        }
    };
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run); else run();
})();
