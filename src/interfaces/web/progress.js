(() => {
    "use strict";

    const pendingForms = document.querySelectorAll("[data-settings-pending]");
    for (const form of pendingForms) {
        const button = form.querySelector("button[type=submit]");
        const status = form.querySelector("[data-settings-status]");
        form.addEventListener("submit", event => {
            if (button.disabled) {
                event.preventDefault();
                return;
            }
            form.setAttribute("aria-busy", "true");
            button.disabled = true;
            status.textContent = form.dataset.settingsPending;
        });
        addEventListener("pageshow", () => {
            form.removeAttribute("aria-busy");
            button.disabled = false;
            status.textContent = "";
        });
    }
    document.querySelector("[data-settings-error]")?.focus();

    const settingsRefresh = document.querySelector("[data-settings-delivery-refresh]");
    if (settingsRefresh) {
        const reading = document.querySelector("[data-settings-delivery-reading]");
        settingsRefresh.addEventListener("click", event => {
            if (event.button === 0 && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
                reading.hidden = false;
            }
        });
        addEventListener("pageshow", () => { reading.hidden = true; });
    }

    const coverageRegion = document.querySelector("[data-coverage-url]");
    if (coverageRegion) {
        let panel = coverageRegion.querySelector("#test-coverage");
        const reading = coverageRegion.querySelector("[data-coverage-reading]");
        const error = coverageRegion.querySelector("[data-coverage-error]");
        const message = error.querySelector("span");
        const login = coverageRegion.querySelector("[data-coverage-login]");
        const announcement = coverageRegion.querySelector("[data-coverage-announcement]");
        let pendingCoverage = false;
        const coverageTimer = setInterval(refreshCoverage, 5000);

        function notifyCoverage(text) {
            if (announcement.textContent !== text) announcement.textContent = text;
        }

        function coverageError(text) {
            message.textContent = text;
            error.hidden = false;
            notifyCoverage(text);
        }

        async function refreshCoverage() {
            if (document.hidden || pendingCoverage || window.getSelection()?.toString()) return;
            pendingCoverage = true;
            const request = new AbortController();
            const loading = setTimeout(() => { reading.hidden = false; }, 250);
            const timeout = setTimeout(() => request.abort(), 4000);
            try {
                const response = await fetch(coverageRegion.dataset.coverageUrl, {
                    credentials: "same-origin", mode: "same-origin", cache: "no-store", signal: request.signal,
                });
                if (document.hidden || request.signal.aborted) return;
                if (response.status === 401 || response.status === 404) {
                    clearInterval(coverageTimer);
                    const focused = panel.contains(document.activeElement);
                    panel.hidden = true;
                    if (response.status === 401) {
                        error.hidden = true;
                        login.hidden = false;
                        notifyCoverage("Сеанс завершён. Войдите снова.");
                    } else {
                        coverageError("Источник анализа недоступен.");
                    }
                    if (focused) (login.hidden ? error.querySelector("a") : login).focus();
                    return;
                }
                if (!response.ok) throw new Error("coverage unavailable");
                const fragment = new DOMParser().parseFromString(await response.text(), "text/html");
                if (document.hidden || request.signal.aborted || window.getSelection()?.toString()) return;
                const next = fragment.querySelector("#test-coverage[data-coverage-source]");
                if (!next) throw new Error("coverage fragment unavailable");
                // The static result and its source are rendered with the full page.
                // Late evidence for that same run can update independently.
                if (next.dataset.coverageSource !== panel.dataset.coverageSource) {
                    coverageError("Источник анализа изменился. Обновите статус.");
                    return;
                }
                error.hidden = true;
                if (panel.isEqualNode(next)) return;
                const focused = panel.contains(document.activeElement);
                const action = focused ? document.activeElement.dataset.coverageAction : undefined;
                panel.replaceWith(next);
                panel = next;
                if (focused) {
                    const control = Array.from(panel.querySelectorAll("[data-coverage-action]"))
                        .find(item => item.dataset.coverageAction === action);
                    (control ?? panel.querySelector("h2")).focus({preventScroll: true});
                }
                notifyCoverage("Сведения о покрытии обновлены.");
            } catch {
                if (!document.hidden) coverageError("Не удалось прочитать сведения о покрытии. Обновите страницу.");
            } finally {
                clearTimeout(loading);
                clearTimeout(timeout);
                reading.hidden = true;
                pendingCoverage = false;
            }
        }
    }

    const deliveryRegion = document.querySelector("[data-delivery-url]");
    if (deliveryRegion) {
        const panel = deliveryRegion.querySelector("[data-delivery-panel]");
        const deliveryHeading = panel.querySelector("[data-delivery-heading]");
        const deliveryRows = panel.querySelector("[data-delivery-rows]");
        const reading = deliveryRegion.querySelector("[data-delivery-reading]");
        const error = deliveryRegion.querySelector("[data-delivery-error]");
        const login = deliveryRegion.querySelector("[data-delivery-login]");
        const deliveryStatus = deliveryRegion.querySelector("[data-delivery-announcement]");
        let pendingDelivery = false;
        const deliveryTimer = setInterval(refreshDelivery, 5000);

        function restoreDeliveryFocus(target) {
            target ??= deliveryRows.querySelector("summary") ?? document.querySelector("a.refresh, h1");
            if (target?.matches("h1")) target.tabIndex = -1;
            target?.focus({preventScroll: true});
        }

        async function refreshDelivery() {
            if (document.hidden || pendingDelivery) return;
            pendingDelivery = true;
            const request = new AbortController();
            const loading = setTimeout(() => { reading.hidden = false; }, 250);
            const timeout = setTimeout(() => request.abort(), 4000);
            try {
                const response = await fetch(deliveryRegion.dataset.deliveryUrl, {
                    credentials: "same-origin", mode: "same-origin", cache: "no-store", signal: request.signal,
                });
                if (document.hidden) return;
                if (response.status === 401 || response.status === 404) {
                    clearInterval(deliveryTimer);
                    const focused = panel.contains(document.activeElement);
                    deliveryRows.replaceChildren();
                    panel.hidden = true;
                    error.hidden = response.status === 401;
                    login.hidden = response.status !== 401;
                    if (focused) restoreDeliveryFocus(login.hidden ? null : login);
                    deliveryStatus.textContent = login.hidden ? "Доставка больше недоступна." : "Сеанс завершён. Войдите снова.";
                    return;
                }
                if (!response.ok) throw new Error("delivery unavailable");
                const documentPart = new DOMParser().parseFromString(await response.text(), "text/html");
                if (document.hidden || request.signal.aborted) return;
                const fragment = documentPart.querySelector("[data-delivery-panel]");
                if (!fragment) throw new Error("delivery fragment unavailable");
                const rows = new Map(Array.from(deliveryRows.children, row => [row.dataset.deliveryId, row]));
                const incoming = fragment.querySelector("[data-delivery-rows]");
                const active = document.activeElement;
                const activeId = active?.closest("[data-delivery-id]")?.dataset.deliveryId;
                const activeLink = active?.dataset.deliveryLink;
                let focusTarget;
                let changed = false;
                let previous = null;
                for (const row of Array.from(incoming.children)) {
                    const id = row.dataset.deliveryId;
                    const old = rows.get(id);
                    rows.delete(id);
                    if (old) row.querySelector("details").open = old.querySelector("details").open;
                    const element = old?.isEqualNode(row) ? old : row;
                    if (old && element !== old) old.replaceWith(element);
                    const place = previous ? previous.nextElementSibling : deliveryRows.firstElementChild;
                    if (place !== element) deliveryRows.insertBefore(element, place);
                    if (old !== element) changed = true;
                    if (id === activeId) {
                        focusTarget = activeLink ? element.querySelector(`[data-delivery-link="${activeLink}"]`) : element.querySelector("summary");
                    }
                    previous = element;
                }
                for (const row of rows.values()) row.remove();
                const heading = fragment.querySelector("[data-delivery-heading]");
                if (!deliveryHeading.isEqualNode(heading)) deliveryHeading.replaceChildren(...heading.childNodes);
                panel.hidden = fragment.hidden;
                error.hidden = true;
                if (activeId && document.activeElement !== active) {
                    restoreDeliveryFocus(focusTarget);
                }
                if (changed || rows.size) deliveryStatus.textContent = panel.hidden
                    ? "Исчерпанных доставок больше нет." : `Состояние доставки изменилось. Исчерпанных доставок: ${deliveryRows.childElementCount}.`;
            } catch {
                if (!document.hidden) error.hidden = false;
            } finally {
                clearTimeout(loading);
                clearTimeout(timeout);
                reading.hidden = true;
                pendingDelivery = false;
            }
        }
    }

    const card = document.querySelector("[data-progress-identity]");
    if (!card) return;

    const heading = card.querySelector("#active-run");
    const time = card.querySelector("[data-progress-time]");
    const empty = card.querySelector("[data-progress-empty]");
    const summary = card.querySelector("[data-progress-summary]");
    const list = card.querySelector("[data-progress-tools]");
    const announcement = card.querySelector("[data-progress-announcement]");
    const login = card.querySelector("[data-progress-login]");
    const rows = new Map(Array.from(list.children, row => [row.dataset.tool, row]));
    const interval = 1500;
    const maxFailures = 5;
    let failures = 0;
    let timer;
    let pending;
    let stopped = false;
    let away = false;

    function announce(text) {
        showText(announcement, text);
    }

    function showText(node, text) {
        if (node.textContent !== text) node.textContent = text;
    }

    function update(status) {
        let changed = heading.textContent !== status.label;
        showText(heading, status.label);
        card.dataset.progressState = status.state;
        showText(time, status.checked_at);
        const names = new Set();
        for (const tool of status.tools) {
            names.add(tool.name);
            let row = rows.get(tool.name);
            if (!row) {
                row = document.createElement("li");
                row.dataset.tool = tool.name;
                const name = document.createElement("bdi");
                name.textContent = tool.name;
                row.append(name, document.createElement("span"));
                list.append(row);
                rows.set(tool.name, row);
                changed = true;
            }
            const label = tool.reason ? `${tool.label} · ${tool.reason}` : tool.label;
            if (row.dataset.status !== tool.status || row.lastElementChild.textContent !== label) {
                row.dataset.status = tool.status;
                showText(row.lastElementChild, label);
                changed = true;
            }
        }
        for (const [name, row] of rows) {
            if (!names.has(name)) {
                row.remove();
                rows.delete(name);
                changed = true;
            }
        }
        empty.hidden = rows.size > 0;
        summary.hidden = rows.size === 0;
        showText(summary.lastElementChild, status.summary);
        if (changed || failures) {
            announce([status.label, status.summary].filter(Boolean).join(" · "));
        }
    }

    function transition() {
        stopped = true;
        const focus = document.activeElement;
        if (scrollY === 0 && (!focus || focus === document.body || focus === document.documentElement)
            && !window.getSelection()?.toString()) {
            location.reload();
        } else {
            announce("Статус изменился. Обновите страницу.");
        }
    }

    function schedule(delay = interval) {
        clearTimeout(timer);
        if (!stopped && !pending && !document.hidden && !away) timer = setTimeout(poll, delay);
    }

    async function poll() {
        if (stopped || pending || document.hidden || away) return;
        const request = new AbortController();
        pending = request;
        const timeout = setTimeout(() => request.abort(), 4000);
        try {
            const response = await fetch(card.dataset.progressUrl, {
                credentials: "same-origin", mode: "same-origin", cache: "no-store",
                signal: request.signal,
            });
            if (document.hidden || away || request.signal.aborted) return;
            if (response.status === 401) {
                stopped = true;
                login.hidden = false;
                announce("Сеанс завершён. Войдите снова, чтобы продолжить.");
                return;
            }
            if (response.status === 404) {
                transition();
                return;
            }
            if (!response.ok) throw new Error("status unavailable");
            const status = await response.json();
            if (document.hidden || away || request.signal.aborted) return;
            if (!status || status.identity !== card.dataset.progressIdentity) {
                transition();
                return;
            }
            update(status);
            failures = 0;
        } catch {
            if (!document.hidden && !away && request.signal.reason?.name !== "VisibilityChange") {
                failures += 1;
                stopped = failures >= maxFailures;
                announce("Не удалось обновить статус. Показано последнее наблюдение.");
            }
        } finally {
            clearTimeout(timeout);
            pending = undefined;
            schedule(Math.min(interval * 2 ** failures, 12000));
        }
    }

    function pause() {
        clearTimeout(timer);
        pending?.abort(new DOMException("Not visible", "VisibilityChange"));
    }

    document.addEventListener("visibilitychange", () => document.hidden ? pause() : schedule());
    addEventListener("pagehide", () => { away = true; pause(); });
    addEventListener("pageshow", () => { away = false; schedule(); });
    schedule();
})();
