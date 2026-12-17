"use strict";

// Each project screen owns its selection. Returning from search or unlocking
// opens normal values again. No selected environment or key name is persisted.
const projectValues = (() => {
    const sourceNames = {
        override: "Override",
        normal: "Normal value",
        fallback: "Fallback to normal",
        missing: "Missing override",
        unavailable: "Unavailable on this device"
    };

    function element(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text) node.textContent = text;
        return node;
    }

    function button(text, click, className = "iconbtn") {
        const b = element("button", className, text);
        b.type = "button";
        b.onclick = click;
        return b;
    }

    function labelled(parent, text, control) {
        const label = element("label", "environment-field");
        label.append(element("span", "label", text), control);
        parent.append(label);
        return control;
    }

    function check(parent, text, checked) {
        const label = element("label", "environment-check");
        const input = element("input", "chk");
        input.type = "checkbox";
        input.checked = checked;
        label.append(input, document.createTextNode(text));
        parent.append(label);
        return input;
    }

    function choices(parent, label, options, current) {
        const input = labelled(parent, label, element("select", "environment-select"));
        for (const [ value, text ] of options) input.add(new Option(text, value));
        if (current != null) input.value = current;
        return input;
    }

    function dialog(title, action) {
        const modal = el('<div class="modal" role="dialog" aria-modal="true"><div class="box wide card environment-box"><div class="card-head"><h2 class="card-title"></h2></div><form class="card-body"><div class="environment-fields"></div><div class="err" role="alert"></div><div class="row2"><button type="button" class="btn ghost">Cancel</button><button type="submit" class="btn primary"></button></div></form></div></div>');
        modal.querySelector("h2").textContent = title;
        const fields = modal.querySelector(".environment-fields");
        const error = modal.querySelector(".err");
        const cancel = modal.querySelector(".ghost"), submit = modal.querySelector(".primary");
        submit.textContent = action;
        const d = { modal, fields, submit, error, cancel: () => {}, save: () => {} };
        const close = openModal(modal, () => cancel.click());
        cancel.onclick = () => {
            close();
            d.cancel();
        };
        modal.querySelector("form").onsubmit = async event => {
            event.preventDefault();
            if (submit.disabled) return;
            submit.disabled = true;
            error.textContent = "";
            try {
                const changed = await d.save();
                if (!modal.isConnected || changed === false) return;
                close();
                if (changed === true) render();
            } catch (e) {
                error.textContent = cleanError(e);
            } finally {
                submit.disabled = false;
            }
        };
        d.close = close;
        cancel.focus();
        return d;
    }

    const options = catalog => [ [ "", "Normal" ], ...catalog.map(e => [ e.name, e.name + (e.protected ? " · Protected" : "") ]) ];

    function configure(project, catalog, current) {
        const d = dialog(current ? "Environment settings" : "New environment", current ? "Save settings" : "Create environment");
        const name = labelled(d.fields, "Environment name", element("input", "mono"));
        name.required = true;
        name.maxLength = 48;
        name.autocomplete = "off";
        name.placeholder = "dev, staging or prod";
        if (current) {
            name.value = current.name;
            name.readOnly = true;
        }
        const protect = check(d.fields, "Protect this environment", current?.protected || false);
        name.oninput = () => { protect.checked = [ "prod", "production" ].includes(name.value.trim()); };
        d.fields.append(element("p", "note", "Protected environments require an override for every value. Agents need an explicit grant for each environment. Device sharing still covers the whole project."));
        d.save = async () => {
            const value = name.value.trim();
            if (!current && catalog.some(e => e.name === value)) throw new Error("This environment already exists.");
            await human("configureEnvironment", project, value, protect.checked, !current);
            if (!d.modal.isConnected) return;
            view.lookup = { environment: value };
            view.focusEnvironment = true;
            return true;
        };
        if (current) {
            d.fields.append(button("Remove environment…", async () => {
                try {
                    const review = await window.vault.previewEnvironmentRemoval(project, current.name);
                    if (!d.modal.isConnected) return;
                    d.close();
                    removeEnvironment(project, review);
                } catch (e) {
                    d.error.textContent = cleanError(e);
                }
            }, "iconbtn danger"));
        }
        (current ? protect : name).focus();
    }

    function removeEnvironment(project, review) {
        const d = dialog("Remove environment", "Remove environment");
        d.fields.append(element("p", "mono", review.project + " / " + review.environment + (review.protected ? " · Protected" : "")),
            element("p", "note", "The normal values and other environments stay as they are. Check every key below, including keys in the Trash."));
        for (const [label, entries] of [
            [ "Overrides to delete", review.overrides ],
            [ "Linked keys affected", review.linkedKeys ],
            [ "Agent grants to remove on this device", review.agentGrants ]
        ]) {
            d.fields.append(element("p", "label", label + " · " + entries.length));
            if (entries.length) {
                const list = element("ul", "environment-review");
                for (const key of entries) list.append(element("li", "mono", key));
                d.fields.append(list);
            }
        }
        d.fields.append(element("p", "note", "You can undo this in Recent changes while the entry remains in local history. Agents and links need fresh approval for the restored environment."));
        d.save = async () => {
            await human("removeEnvironment", project, review.environment, review.digest);
            if (!d.modal.isConnected) return;
            view = { name: "project", project, lookup: {}, focusEnvironment: true };
            return true;
        };
    }

    function compare(project, catalog, current) {
        const d = dialog("Compare environments", "Compare");
        const groups = element("div", "environment-pair");
        d.fields.append(groups);
        const from = choices(groups, "From", options(catalog), "");
        const to = choices(groups, "To", options(catalog), current?.name || catalog[0].name);
        const status = element("p", "note", "Only key names and differences are shown.");
        status.setAttribute("role", "status");
        const results = element("div", "environment-diff");
        results.tabIndex = 0;
        results.setAttribute("role", "region");
        results.setAttribute("aria-label", "Key differences");
        d.fields.append(status, results);
        from.onchange = to.onchange = () => {
            results.replaceChildren();
            status.textContent = "Choose Compare to update the list.";
        };
        d.save = async () => {
            if (from.value === to.value) throw new Error("Choose two different environments.");
            const result = await human("compareEnvironments", project, from.value || "normal", to.value || "normal");
            if (!d.modal.isConnected || (from.value || "normal") !== result.left || (to.value || "normal") !== result.right) return false;
            const table = element("table");
            const heading = element("tr");
            for (const title of [ "Key", result.left, result.right, "Values" ]) {
                const cell = element("th", "", title);
                cell.scope = "col";
                heading.append(cell);
            }
            table.append(heading);
            let changed = 0, missing = 0;
            for (const item of result.keys) {
                const row = element("tr");
                const key = element("th", "mono", item.key);
                key.scope = "row";
                if (item.linked) key.append(element("span", "badge", "Linked"));
                row.append(key);
                for (const [ side, source ] of [ [ result.left, item.left ], [ result.right, item.right ] ]) {
                    const label = side === "normal" && source === "missing" ? "No normal value" : sourceNames[source];
                    row.append(element("td", "", label));
                }
                if (item.differs == null) missing++;
                else if (item.differs) changed++;
                row.append(element("td", "", item.differs == null ? "Missing" : item.differs ? "Different" : "Same"));
                table.append(row);
            }
            results.replaceChildren(table);
            status.textContent = `${result.keys.length} keys · ${changed} different · ${missing} missing or unavailable`;
            results.focus();
            return false;
        };
        from.focus();
    }

    function override(project, lookup, key) {
        const d = dialog("Set override", "Save override");
        const name = labelled(d.fields, "Key", element("input", "mono"));
        name.required = true;
        name.autocomplete = "off";
        name.value = key || "";
        name.readOnly = !!key;
        const value = labelled(d.fields, "Value for " + lookup.environment, element("input"));
        value.type = "password";
        value.autocomplete = "new-password";
        value.required = true;
        d.fields.append(element("p", "note", "The normal value and other environments stay the same."));
        d.save = async () => {
            await window.vault.setSecret(project, { key: name.value.trim(), value: value.value }, lookup);
            value.value = "";
            return true;
        };
        d.cancel = () => { value.value = ""; };
        (key ? value : name).focus();
    }

    function rename(project, key) {
        const d = dialog("Rename key", "Rename");
        const name = labelled(d.fields, "New key name", element("input", "mono"));
        name.value = key;
        name.required = true;
        d.fields.append(element("p", "note", "Linked keys follow the rename. Update any templates that use the old name."));
        d.save = async () => {
            await human("renameSecret", project, key, name.value.trim());
            return true;
        };
        name.select();
    }

    async function link(project, catalog, existing) {
        const revision = renderVersion;
        const [ projects, current ] = await Promise.all([
            window.vault.projects(), existing ? window.vault.linkSource(project, existing.id) : null
        ]);
        if (revision !== renderVersion) return;
        const target = projects.find(p => p.name === project);
        if (!target) throw new Error("Project changed. Open it again.");
        const d = dialog(existing ? "Change link" : "Link a key", existing ? "Replace link" : "Create link");
        const alias = labelled(d.fields, "Key in " + project, element("input", "mono"));
        alias.required = true;
        alias.autocomplete = "off";
        alias.value = existing?.key || "";
        alias.readOnly = !!existing;
        const sources = projects.filter(p => p.id !== target.id);
        const source = choices(d.fields, "Source project", sources.map(p => [ p.id, p.name ]), current?.projectId);
        if (existing && !current) {
            source.add(new Option("Choose a replacement…", ""), 0);
            source.value = "";
        }
        const key = choices(d.fields, "Source key", []);
        const details = element("p", "note");
        details.setAttribute("role", "status");
        d.fields.append(details, element("p", "note", "Agents with access to this key can use its linked value. No other source keys are shared. A device needs both projects to use the link."));
        let items = [], from = [], request = 0;
        source.onchange = async () => {
            const n = ++request;
            key.replaceChildren();
            d.submit.disabled = true;
            details.textContent = "";
            if (!source.value) {
                details.textContent = existing ? "Current source unavailable on this device. Choose a source only if you want to replace the link." :
                    "Create another project with a key to link first.";
                return;
            }
            try {
                const result = await Promise.all([ window.vault.secrets(source.value), window.vault.environments(source.value) ]);
                if (request !== n || !d.modal.isConnected) return;
                items = result[0].filter(i => !i.linked && !i.archived && i.injectApproved);
                from = result[1];
                for (const item of items) key.add(new Option(item.key, item.id));
                if (source.value === current?.projectId) key.value = current.itemId;
                const matched = catalog.filter(e => from.some(s => s.name === e.name)).map(e => e.name);
                details.textContent = !items.length ? "No eligible source keys in this project." :
                    "This shares the normal value" + (matched.length ? " and matching environments (" + matched.join(", ") + ")" : "") + ". Protected environments require an override.";
                d.submit.disabled = !items.length;
            } catch (e) {
                if (request === n) d.error.textContent = cleanError(e);
            }
        };
        d.save = async () => {
            const provider = sources.find(p => p.id === source.value);
            const item = items.find(i => i.id === key.value);
            if (!provider || !item) throw new Error("Choose a source key.");
            const reviewed = { alias: existing ? { id: existing.id, rev: existing.rev } : null,
                project: target.id, name: target.name, source: provider.id, sourceName: provider.name,
                key: item.id, keyName: item.key, from, to: catalog };
            await human("linkSecret", target.id, alias.value.trim(), provider.id, item.id, !!existing, reviewed);
            return true;
        };
        source.onchange();
        (existing ? source : alias).focus();
    }

    async function reviewDelete(project, key, action) {
        const revision = renderVersion;
        const names = project ? await window.vault.linkedFrom(project, key || null) : await window.vault.trashLinks();
        if (revision !== renderVersion) return null;
        if (!names.length) return [];
        return new Promise(resolve => {
            const d = dialog("Other keys use this value", action);
            d.fields.append(element("p", "note", "This change affects these linked keys on this device."));
            const list = element("ul", "environment-links mono");
            for (const name of names) list.append(element("li", "", name));
            d.fields.append(list);
            d.cancel = () => resolve(null);
            d.save = () => { resolve(names); };
        });
    }

    async function remove(project, item, lookup) {
        const action = lookup.environment ? "Remove override" : "Move to Trash";
        const names = await reviewDelete(project, item.key, action);
        if (!names) return;
        await window.vault.deleteSecret(project, item.key, lookup, names);
        render();
    }

    function toolbar(row, project, catalog, lookup) {
        const current = catalog.find(e => e.name === lookup.environment);
        if (catalog.length) {
            const bar = element("div", "environment-bar");
            const select = choices(bar, "Environment", options(catalog), current?.name || "");
            select.onchange = () => {
                view.lookup = select.value ? { environment: select.value } : {};
                view.focusEnvironment = true;
                render();
            };
            if (current) {
                const strict = check(bar, "Require override", current.protected || !!lookup.strict);
                strict.disabled = current.protected;
                strict.onchange = () => {
                    view.lookup = { environment: current.name, strict: strict.checked };
                    view.focusStrict = true;
                    render();
                };
                bar.append(button("Settings…", () => configure(project, catalog, current)));
            }
            bar.append(button("Compare…", () => compare(project, catalog, current)));
            row.before(bar);
        }
        row.append(button("New environment…", () => configure(project, catalog), "btn ghost"));
        if (!current) row.append(button("Link key…", () => link(project, catalog), "btn ghost"));
    }

    function focus(scroll) {
        if (view.focusEnvironment || view.focusStrict) {
            const control = scroll.querySelector(view.focusStrict ? ".environment-bar input" : ".environment-bar select");
            delete view.focusEnvironment;
            delete view.focusStrict;
            control?.focus();
        }
    }

    function sourceClass(source) {
        return "badge " + (source === "override" ? "" : source === "fallback" ? "exp-amber" : "exp-red");
    }

    // A sync can finish between listing a key and using it. Report what the
    // owner actually returned, never the earlier guess from the card.
    function report(card, origin, action) {
        const badge = card.querySelector("[data-value-source]");
        if (badge && origin.environment) {
            badge.className = sourceClass(origin.source);
            badge.textContent = sourceNames[origin.source];
        }
        const details = [ origin.environment, origin.linked && "Linked",
            origin.environment && sourceNames[origin.source] ].filter(Boolean);
        if (details.length || action === "Copied") {
            announce([ action + " " + origin.key, ...details ].join(" · "));
        }
    }

    function reportSkipped(node, skipped = []) {
        if (!skipped.length) return;
        node.append(element("p", "note", "Exported available entries. Skipped " + skipped.length + "."));
        const list = element("ul");
        for (const item of skipped) list.append(element("li", "", item.key + " · " + item.reason));
        node.append(list);
    }

    function badges(s) {
        const result = s.linked ? [ '<span class="badge perm">Linked</span>' ] : [];
        if (s.source && s.source !== "normal") {
            result.push(`<span class="${sourceClass(s.source)}" data-value-source>${sourceNames[s.source]}</span>`);
        }
        return result;
    }

    async function reviewVersion(project, key, lookup, entry) {
        const revision = renderVersion;
        const review = await window.vault.previewVersion(project, key, entry.id, lookup);
        if (revision !== renderVersion) return;
        const d = dialog("Review version", review.changes ? "Restore value" : "Done");
        const target = review.environment ? review.environment + (review.protected ? " · Protected" : "") : "Normal";
        d.fields.append(element("p", "mono", review.project + " / " + review.key + " · " + target),
            element("p", "note", review.timestamp), element("p", "", review.action));
        if (review.fields.length) d.fields.append(element("p", "note", "Changed fields · " + review.fields.join(", ")));
        if (review.affectedFallbacks.length) {
            d.fields.append(element("p", "note", "Environments using the normal value will also see this change · " + review.affectedFallbacks.join(", ")));
        }
        d.fields.append(element("p", "note", review.environment ?
            "The normal value and all other overrides stay as they are." : "All overrides stay as they are."));
        d.save = async () => {
            if (!review.changes) return;
            await human("restoreVersion", project, key, entry.id, lookup, review);
            if (!d.modal.isConnected) return;
            view = { name: "project", project, lookup, focusKey: key };
            return true;
        };
    }

    function actions(project, s, lookup, catalog, normal) {
        const [ show, copy, ...other ] = normal;
        if (!lookup.environment && !s.linked) {
            if (catalog.length) other.push(button("Rename…", () => rename(project, s.key)));
            return [ show, copy, ...other ];
        }
        const result = s.hasValue ? [ show, copy ] : [];
        if (lookup.environment) {
            if (!s.linked) result.push(button("Set override…", () => override(project, lookup, s.key)),
                button("Versions…", () => {
                    view = { name: "versions", project, secret: s.key, lookup };
                    render();
                }));
            if (!s.linked && s.source === "override") result.push(button("Remove override", () => remove(project, s, lookup), "iconbtn danger"));
        } else {
            result.push(button("Change link…", () => link(project, catalog, s)),
                button("Rename…", () => rename(project, s.key)),
                button("Move to Trash", () => remove(project, s, lookup), "iconbtn danger"));
        }
        return result;
    }

    function agentAccess(actions, agent) {
        if (agent.revoked) return;
        actions.append(button("Environments…", async () => {
            const revision = renderVersion;
            const projects = (await window.vault.projects()).filter(p => agent.allProjects || agent.projects.includes(p.id));
            if (revision !== renderVersion) return;
            const d = dialog("Environment access", "Save access");
            const project = choices(d.fields, "Project", projects.map(p => [ p.id, p.name ]));
            const selection = element("div", "environment-fields");
            const note = element("p", "note", "Only selected environments are granted. Fallback also needs Normal. New environments are never added automatically.");
            d.fields.append(note, selection);
            let catalog = [], boxes = [], request = 0;
            project.onchange = async () => {
                const n = ++request;
                d.submit.disabled = true;
                selection.replaceChildren();
                if (!project.value) {
                    note.textContent = "Grant a project under Project & folder access first.";
                    return;
                }
                try {
                    const envs = await window.vault.environments(project.value);
                    if (!d.modal.isConnected || n !== request) return;
                    catalog = envs;
                    const grant = agent.environmentGrants?.[project.value];
                    boxes = [ [ "normal", check(selection, "Normal", !grant || grant.normal) ] ];
                    for (const e of catalog) {
                        boxes.push([ e.name, check(selection, e.name + (e.protected ? " · Protected" : ""), grant?.environments[e.name] === e.id) ]);
                    }
                    d.submit.disabled = false;
                } catch (e) {
                    d.error.textContent = cleanError(e);
                }
            };
            d.save = async () => {
                const names = boxes.filter(([,input]) => input.checked).map(([name]) => name);
                if (!names.length) throw new Error("Choose at least one value or revoke project access.");
                await human("setAgentEnvironments", project.value, agent.id, names, catalog);
                return true;
            };
            project.onchange();
            project.focus();
        }));
    }

    return { toolbar, focus, badges, report, reportSkipped, actions, override, reviewVersion, reviewDelete, remove, agentAccess };
})();
