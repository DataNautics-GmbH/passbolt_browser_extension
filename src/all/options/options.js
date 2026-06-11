/**
 * Passbolt ~ Open source password manager for teams
 * Copyright (c) Passbolt SA (https://www.passbolt.com)
 *
 * Licensed under GNU Affero General Public License version 3 of the or any later version.
 * For full copyright and license information, please see the LICENSE.txt
 * Redistributions of files must retain the above copyright notice.
 *
 * @copyright     Copyright (c) Passbolt SA (https://www.passbolt.com)
 * @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
 * @link          https://www.passbolt.com Passbolt(tm)
 * @since         5.12.1
 *
 * Extension options page for device-local autofill preferences. Reads/writes browser.storage.local
 * directly (the options page runs in the extension context). Kept dependency-free so it loads as a
 * plain script under the extension-pages CSP (script-src 'self').
 */
(() => {
  // Must match AUTOFILL_SETTINGS_LOCAL_STORAGE_KEY in background_page/service/autofill/autofillSettingsService.js.
  const STORAGE_KEY = "passbolt-autofill-settings";
  const browserApi = globalThis.browser || globalThis.chrome;
  const checkbox = document.getElementById("autofillOnLaunch");
  const statusEl = document.getElementById("status");

  function notify(message) {
    statusEl.textContent = message;
    if (message) {
      setTimeout(() => {
        statusEl.textContent = "";
      }, 1500);
    }
  }

  async function load() {
    try {
      const data = await browserApi.storage.local.get(STORAGE_KEY);
      checkbox.checked = Boolean(data?.[STORAGE_KEY]?.autofillOnLaunch);
    } catch (error) {
      console.error(error);
    }
  }

  checkbox.addEventListener("change", async () => {
    try {
      await browserApi.storage.local.set({ [STORAGE_KEY]: { autofillOnLaunch: checkbox.checked } });
      notify("Saved.");
    } catch (error) {
      console.error(error);
      checkbox.checked = !checkbox.checked;
      notify("Could not save the setting.");
    }
  });

  load();
})();

/**
 * Automation, enroll / list / revoke ECDSA P-256 public keys and view the
 * (non-secret) automation log. Talks to keyEnrollmentListener in the service
 * worker via chrome.runtime.sendMessage. Dependency-free; DOM is built with
 * createElement + textContent only (no innerHTML, extension-pages CSP + no-unsanitized).
 *
 * The log is an operator DEBUGGING aid (the system of record for auditing is the Passbolt
 * server). It is grouped into one collapsible block per automation session, split into the
 * active session and past sessions, each downloadable / deletable on its own; whole-log
 * download / delete sit in the header and again at the bottom for a long list.
 */
(() => {
  const browserApi = globalThis.browser || globalThis.chrome;

  const labelInput = document.getElementById("automationKeyLabel");
  const keyInput = document.getElementById("automationPublicKey");
  const enrollBtn = document.getElementById("automationEnrollBtn");
  const statusEl = document.getElementById("automation-status");
  const keysList = document.getElementById("automationKeysList");
  const keysEmpty = document.getElementById("automationKeysEmpty");
  const auditSessions = document.getElementById("automationAuditSessions");
  const auditEmpty = document.getElementById("automationAuditEmpty");
  const auditBulk = document.getElementById("automationAuditBulk");
  const auditAuto = document.getElementById("automationAuditAuto");
  const auditRefresh = document.getElementById("automationAuditRefresh");
  const auditDownload = document.getElementById("automationAuditDownload");
  const auditClear = document.getElementById("automationAuditClear");
  const auditDownloadBottom = document.getElementById("automationAuditDownloadBottom");
  const auditClearBottom = document.getElementById("automationAuditClearBottom");

  if (!enrollBtn) {
    return; // card not present
  }

  function notify(message, isError) {
    statusEl.textContent = message;
    statusEl.classList.toggle("error", Boolean(isError));
    if (message && !isError) {
      setTimeout(() => {
        statusEl.textContent = "";
      }, 2000);
    }
  }

  function friendly(status) {
    switch (status) {
      case "invalid_public_key":
        return "That does not look like a valid ECDSA P-256 public key.";
      case "duplicate_key":
        return "That key is already enrolled.";
      case "invalid_label":
        return "Enter a label (1 to 120 characters).";
      case "locked":
        return "Unlock passbolt first, then try again.";
      case "forbidden_sender":
        return "This action is not allowed from here.";
      default:
        // Surface the raw status/error so an unexpected failure is diagnosable
        // (e.g. "internal_error", or a runtime messaging error) rather than opaque.
        return "Something went wrong" + (status ? ` (${status})` : "") + ".";
    }
  }

  function sendToSw(message) {
    return new Promise((resolve, reject) => {
      browserApi.runtime.sendMessage(message, (response) => {
        const err = browserApi.runtime.lastError;
        if (err) {
          reject(new Error(err.message));
          return;
        }
        if (!response || response.ok !== true) {
          reject(new Error(response?.status || "error"));
          return;
        }
        resolve(response);
      });
    });
  }

  function cell(text, cls) {
    const td = document.createElement("td");
    td.textContent = text;
    if (cls) {
      td.className = cls;
    }
    return td;
  }

  function fmtDate(iso) {
    if (!iso) {
      return ",";
    }
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
  }

  function fileStamp() {
    return new Date().toISOString().replace(/[:.]/g, "-");
  }

  function field(dl, label, value, mono) {
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.textContent = value;
    if (mono) {
      dd.className = "mono";
    }
    dl.appendChild(dt);
    dl.appendChild(dd);
  }

  const SVG_NS = "http://www.w3.org/2000/svg";
  const COPY_ICON = [
    "M6 6.5h6.5a1 1 0 0 1 1 1V14a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V7.5a1 1 0 0 1 1-1z",
    "M3.5 10.5a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1H10a1 1 0 0 1 1 1",
  ];
  const TRASH_ICON = [
    "M2.5 4.5h11",
    "M6 4.5v-1a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v1",
    "M4 4.5l.6 9a1.2 1.2 0 0 0 1.2 1.1h4.4a1.2 1.2 0 0 0 1.2-1.1l.6-9",
    "M6.6 7.5v4",
    "M9.4 7.5v4",
  ];
  const DOWNLOAD_ICON = ["M8 2.5v7", "M5 6.5 8 9.5l3-3", "M3 12.5h10"];
  const INFO_ICON = ["M8 14.5a6.5 6.5 0 1 1 0-13 6.5 6.5 0 0 1 0 13z", "M8 7.2v3.6", "M8 4.7h.01"];

  function makeIcon(paths) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.4");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    for (const d of paths) {
      const p = document.createElementNS(SVG_NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    }
    return svg;
  }

  // A small hover-for-context affordance next to a column header.
  function infoIcon(text) {
    const span = document.createElement("span");
    span.className = "info-icon";
    span.title = text;
    span.setAttribute("role", "img");
    span.setAttribute("aria-label", text);
    span.tabIndex = 0;
    span.appendChild(makeIcon(INFO_ICON));
    return span;
  }

  function copyValue(text, btn) {
    if (!navigator.clipboard) {
      notify("Clipboard unavailable, select the value and copy manually.", true);
      return;
    }
    navigator.clipboard
      .writeText(text)
      .then(() => {
        btn.classList.add("copied");
        btn.title = "Copied";
        setTimeout(() => {
          btn.classList.remove("copied");
          btn.title = "Copy";
        }, 1200);
        return null;
      })
      .catch(() => notify("Copy failed, select the value and copy manually.", true));
  }

  // A field whose value the operator needs to copy elsewhere (e.g. the Key ID into the automation client).
  function copyableField(dl, label, value) {
    const dt = document.createElement("dt");
    dt.textContent = label;
    const dd = document.createElement("dd");
    dd.className = "copyable";
    const span = document.createElement("span");
    span.className = "mono";
    span.textContent = value;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "icon-btn";
    btn.title = "Copy";
    btn.setAttribute("aria-label", `Copy ${label}`);
    btn.appendChild(makeIcon(COPY_ICON));
    btn.addEventListener("click", () => copyValue(value, btn));
    dd.appendChild(span);
    dd.appendChild(btn);
    dl.appendChild(dt);
    dl.appendChild(dd);
  }

  function statusField(dl, revoked) {
    const dt = document.createElement("dt");
    dt.textContent = "Status";
    const dd = document.createElement("dd");
    const tag = document.createElement("span");
    tag.className = `tag ${revoked ? "revoked" : "active"}`;
    tag.textContent = revoked ? "Revoked" : "Active";
    dd.appendChild(tag);
    dl.appendChild(dt);
    dl.appendChild(dd);
  }

  function renderKeys(keys) {
    keysList.textContent = "";
    if (!keys.length) {
      keysList.hidden = true;
      keysEmpty.hidden = false;
      return;
    }
    keysList.hidden = false;
    keysEmpty.hidden = true;
    for (const k of keys) {
      const tile = document.createElement("div");
      tile.className = `key-tile${k.revoked ? " revoked" : ""}`;

      // Header: title + the action for this key (Revoke while active, Delete once revoked).
      const head = document.createElement("div");
      head.className = "key-tile-head";
      const label = document.createElement("span");
      label.className = "key-tile-label";
      label.textContent = k.label;
      const actions = document.createElement("div");
      actions.className = "key-tile-actions";
      if (k.revoked) {
        const del = document.createElement("button");
        del.type = "button";
        del.className = "icon-btn delete";
        del.title = "Delete key";
        del.setAttribute("aria-label", "Delete key");
        del.appendChild(makeIcon(TRASH_ICON));
        del.addEventListener("click", () => deleteKey(k.keyId, k.label));
        actions.appendChild(del);
      } else {
        const rev = document.createElement("button");
        rev.type = "button";
        rev.className = "btn secondary";
        rev.textContent = "Revoke";
        rev.addEventListener("click", () => revokeKey(k.keyId, k.label));
        actions.appendChild(rev);
      }
      head.appendChild(label);
      head.appendChild(actions);
      tile.appendChild(head);

      // Full-width fields. Status sits above the Key ID.
      const dl = document.createElement("dl");
      dl.className = "key-fields";
      statusField(dl, k.revoked);
      copyableField(dl, "Key ID", k.keyId);
      field(dl, "Fingerprint", k.fingerprint || ",", true);
      // Capability scope: explicit list, or "All actions" for a legacy key with no scope.
      field(dl, "Allowed", Array.isArray(k.actions) && k.actions.length ? k.actions.join(", ") : "All actions");
      field(dl, "Created", fmtDate(k.created));
      field(dl, "Last used", fmtDate(k.lastUsedAt));
      tile.appendChild(dl);

      keysList.appendChild(tile);
    }
  }

  // Group records (already newest-first) by their real sessionId. A session is a contiguous
  // time block, so consecutive records sharing a sessionId form one group; records with no
  // session (locked polls, pre-unlock) group under a "No active session" header. Each group
  // tracks its time span and the distinct sources that acted in it (multiple automation sources
  // can authenticate within one unlocked window, that is why a session lists "sources", plural).
  function groupBySession(records) {
    const groups = [];
    let current = null;
    for (const r of records) {
      const sid = r.sessionId || null;
      if (!current || current.sessionId !== sid) {
        current = { sessionId: sid, records: [], startTs: null, endTs: null, sources: new Set() };
        groups.push(current);
      }
      current.records.push(r);
      const ts = Date.parse(r.ts);
      if (!Number.isNaN(ts)) {
        current.startTs = current.startTs === null ? ts : Math.min(current.startTs, ts);
        current.endTs = current.endTs === null ? ts : Math.max(current.endTs, ts);
      }
      const src = r.keyLabel || r.keyId;
      if (src) {
        current.sources.add(src);
      }
    }
    return groups;
  }

  // Remembers each session's explicit expand/collapse choice (keyed by session id) so an
  // auto-refresh re-render does not collapse a session the operator just opened.
  const openState = new Map();
  function sessionKey(group) {
    return group.sessionId || "__none__";
  }

  function th(text, info) {
    const el = document.createElement("th");
    el.textContent = text;
    if (info) {
      el.appendChild(infoIcon(info));
    }
    return el;
  }

  // Per-session icon button (download / delete). Rendered outside <details> (overlaid on the
  // head), so it cannot toggle the disclosure; stopPropagation is kept as defence in depth.
  function sessionIconBtn(icon, label, onClick) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "icon-btn";
    btn.title = label;
    btn.setAttribute("aria-label", label);
    btn.appendChild(makeIcon(icon));
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      onClick();
    });
    return btn;
  }

  function sessionSummary(group, isActive) {
    const summary = document.createElement("summary");
    summary.className = "session-head";

    const main = document.createElement("div");
    main.className = "session-head-main";

    const title = document.createElement("div");
    title.className = "session-head-title";
    const heading = document.createElement("span");
    heading.textContent = group.sessionId ? `Session ${group.sessionId.slice(0, 8)}` : "No active session";
    title.appendChild(heading);
    if (isActive && group.sessionId) {
      const tag = document.createElement("span");
      tag.className = "tag active";
      tag.textContent = "Active";
      title.appendChild(tag);
    }
    main.appendChild(title);

    const meta = document.createElement("div");
    meta.className = "session-head-meta";
    const count = group.records.length;
    const when = group.startTs !== null ? fmtDate(new Date(group.startTs).toISOString()) : "unknown time";
    const sources = group.sources.size ? ` · sources: ${Array.from(group.sources).join(", ")}` : "";
    meta.textContent = `${when} · ${count} event${count === 1 ? "" : "s"}${sources}`;
    main.appendChild(meta);

    summary.appendChild(main);

    if (group.sessionId) {
      summary.title = `Session id ${group.sessionId}`;
    }
    return summary;
  }

  // The per-session action buttons (download / delete this session). Rendered as a SIBLING
  // of <summary>, never inside it, interactive controls in a <summary> are not reliably
  // reachable by keyboard / assistive tech. CSS overlays this on the head's right edge.
  function sessionActions(group) {
    const actions = document.createElement("div");
    actions.className = "session-actions";
    actions.appendChild(sessionIconBtn(DOWNLOAD_ICON, "Download this session", () => downloadSession(group)));
    const del = sessionIconBtn(TRASH_ICON, "Delete this session", () => deleteSession(group));
    del.classList.add("delete");
    actions.appendChild(del);
    return actions;
  }

  function sessionTable(group) {
    const table = document.createElement("table");
    table.className = "table";
    const thead = document.createElement("thead");
    const htr = document.createElement("tr");
    htr.appendChild(th("Time"));
    htr.appendChild(th("Event"));
    htr.appendChild(th("Site", "The page (origin) the automation acted on."));
    htr.appendChild(th("Status"));
    htr.appendChild(
      th("Detail", "Granular auth/resolve reason, for operator diagnosis. Never sent back to the caller."),
    );
    thead.appendChild(htr);
    table.appendChild(thead);

    const tbody = document.createElement("tbody");
    for (const r of group.records) {
      const tr = document.createElement("tr");
      tr.appendChild(cell(fmtDate(r.ts)));
      tr.appendChild(cell(r.event || ","));
      tr.appendChild(cell(r.origin || ",", "mono"));
      tr.appendChild(cell(r.status || ","));
      tr.appendChild(cell(r.authReason || ","));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    return table;
  }

  function sessionDetails(group, activeDefault) {
    const key = sessionKey(group);
    // Card wrapper; the actions sit OUTSIDE <details> (see below), so they need a host that
    // is not the disclosure itself.
    const wrapper = document.createElement("div");
    wrapper.className = "session";

    const details = document.createElement("details");
    details.className = "session-disclosure";
    // An explicit user toggle wins; otherwise the active session defaults open and past
    // sessions default collapsed (to save vertical space). Order matters: the `toggle`
    // event fires only on a REAL state change and is dispatched async, after this listener
    // is attached. Past sessions stay open=false (a no-op, no toggle, openState untouched),
    // so a later past→active promotion still opens via the activeDefault branch. Do not
    // attach the listener before setting `.open`, and do not default past sessions to a
    // non-false state, or openState would be seeded with a stale value.
    details.open = openState.has(key) ? openState.get(key) : activeDefault;
    details.addEventListener("toggle", () => openState.set(key, details.open));
    details.appendChild(sessionSummary(group, activeDefault));
    const body = document.createElement("div");
    body.className = "session-body";
    body.appendChild(sessionTable(group));
    details.appendChild(body);

    wrapper.appendChild(details);
    // Sibling of <details>, NOT inside it: a collapsed <details> renders only its <summary>,
    // so an action row placed inside would vanish on past (collapsed) sessions. Outside, it
    // stays visible in both states and is keyboard/AT-reachable (not nested in <summary>).
    wrapper.appendChild(sessionActions(group));
    return wrapper;
  }

  function sessionSection(title, groups, activeDefault) {
    const section = document.createElement("div");
    section.className = "session-section";
    const head = document.createElement("p");
    head.className = "session-section-head";
    head.textContent = title;
    section.appendChild(head);
    for (const g of groups) {
      section.appendChild(sessionDetails(g, activeDefault));
    }
    return section;
  }

  function renderAudit(records, activeSessionId) {
    auditSessions.textContent = "";
    if (!records.length) {
      auditSessions.hidden = true;
      auditEmpty.hidden = false;
      auditBulk.hidden = true;
      return;
    }
    auditSessions.hidden = false;
    auditEmpty.hidden = true;
    auditBulk.hidden = false;

    const groups = groupBySession(records);
    const isActive = (g) => Boolean(g.sessionId) && g.sessionId === activeSessionId;
    const active = groups.filter(isActive);
    const past = groups.filter((g) => !isActive(g));

    // Prune remembered expand/collapse state down to the sessions still on screen, so the
    // map cannot grow without bound as sessions age out of the view / are deleted.
    const liveKeys = new Set(groups.map(sessionKey));
    for (const k of openState.keys()) {
      if (!liveKeys.has(k)) {
        openState.delete(k);
      }
    }

    if (active.length) {
      auditSessions.appendChild(sessionSection("Active session", active, true));
    }
    if (past.length) {
      auditSessions.appendChild(sessionSection("Past sessions", past, false));
    }
  }

  async function loadKeys() {
    try {
      const res = await sendToSw({ type: "passbolt.automation.list-keys" });
      renderKeys(res.keys || []);
    } catch (e) {
      notify(friendly(e.message), true);
    }
  }

  async function loadAudit() {
    try {
      const res = await sendToSw({ type: "passbolt.automation.list-audit" });
      renderAudit(res.audit || [], res.activeSessionId ?? null);
    } catch {
      // Leave the last successful render in place. A transient messaging failure (e.g. the
      // service worker waking, a dropped port) must NOT blank a populated log to the
      // empty-state, which would be a recurring flicker under auto-refresh and would imply
      // the log was wiped. The log only ever empties on an explicit empty response above.
    }
  }

  function saveJson(data, filename) {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    // Revoke after the click has been dispatched so the download isn't cancelled.
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }

  async function downloadAudit() {
    try {
      const res = await sendToSw({ type: "passbolt.automation.export-audit" });
      const data = res.export || { exportedAt: new Date().toISOString(), records: [] };
      saveJson(data, `automation-log-${fileStamp()}.json`);
      notify(`Log downloaded (${(data.records || []).length} records).`);
    } catch (e) {
      notify(friendly(e.message), true);
    }
  }

  // Download just one session: pull the FULL log and filter to this session id, so a long
  // session isn't truncated to the 100-row on-screen view.
  async function downloadSession(group) {
    try {
      const res = await sendToSw({ type: "passbolt.automation.export-audit" });
      const all = (res.export && res.export.records) || [];
      const sid = group.sessionId ?? null;
      const records = all.filter((r) => (r.sessionId ?? null) === sid);
      const data = { exportedAt: new Date().toISOString(), sessionId: sid, records };
      const tag = sid ? sid.slice(0, 8) : "no-session";
      saveJson(data, `automation-session-${tag}-${fileStamp()}.json`);
      notify(`Session downloaded (${records.length} records).`);
    } catch (e) {
      notify(friendly(e.message), true);
    }
  }

  async function clearAudit() {
    if (
      !window.confirm(
        "Delete all automation logs from this browser? The active session (if any) is kept; " +
          "everything else is removed. This cannot be undone.",
      )
    ) {
      return;
    }
    try {
      // Never deletes the active session, the service worker resolves and protects it.
      await sendToSw({ type: "passbolt.automation.clear-past-sessions" });
      notify("Logs deleted.");
      await loadAudit();
    } catch (e) {
      notify(friendly(e.message), true);
    }
  }

  async function deleteSession(group) {
    const sid = group.sessionId ?? null;
    const name = sid ? `session ${sid.slice(0, 8)}` : "the no-session records";
    if (
      !window.confirm(
        `Delete ${name} from this browser's automation log? This affects the local debug log only, ` +
          "the server-side audit is unaffected.",
      )
    ) {
      return;
    }
    try {
      await sendToSw({ type: "passbolt.automation.clear-session", sessionId: sid });
      notify("Session deleted.");
      await loadAudit();
    } catch (e) {
      notify(friendly(e.message), true);
    }
  }

  async function revokeKey(keyId, label) {
    if (
      !window.confirm(
        `Revoke the automation key "${label}"? The automation client will no longer be able to trigger autofill with it.`,
      )
    ) {
      return;
    }
    try {
      await sendToSw({ type: "passbolt.automation.revoke-key", keyId });
      notify("Key revoked.");
      await loadKeys();
    } catch (e) {
      notify(friendly(e.message), true);
    }
  }

  async function deleteKey(keyId, label) {
    if (
      !window.confirm(
        `Delete the automation key "${label}" permanently? It is removed from this list; its past activity stays in the audit log.`,
      )
    ) {
      return;
    }
    try {
      await sendToSw({ type: "passbolt.automation.delete-key", keyId });
      notify("Key deleted.");
      await loadKeys();
    } catch (e) {
      notify(friendly(e.message), true);
    }
  }

  // Auto-refresh: poll the log on an interval, but ONLY while the toggle is on AND the page
  // is actually open in the foreground, a hidden/backgrounded options tab must not keep
  // waking the service worker.
  const AUTO_REFRESH_MS = 5000;
  let autoTimer = null;
  function stopAutoRefresh() {
    if (autoTimer) {
      clearInterval(autoTimer);
      autoTimer = null;
    }
  }
  function applyAutoRefresh() {
    if (auditAuto.checked && document.visibilityState === "visible") {
      if (!autoTimer) {
        autoTimer = setInterval(loadAudit, AUTO_REFRESH_MS);
      }
    } else {
      stopAutoRefresh();
    }
  }

  enrollBtn.addEventListener("click", async () => {
    const label = labelInput.value.trim();
    const publicKey = keyInput.value.trim();
    if (!label) {
      notify("Enter a label.", true);
      return;
    }
    if (!publicKey) {
      notify("Paste the public key.", true);
      return;
    }
    // Least-privilege scope: the checked actions this key may invoke. Require at least one
    // (a key that can do nothing is pointless); the SW defaults an omitted scope to all.
    const actions = Array.from(document.querySelectorAll(".automation-action:checked")).map((el) => el.value);
    if (actions.length === 0) {
      notify("Select at least one allowed action.", true);
      return;
    }
    try {
      const res = await sendToSw({ type: "passbolt.automation.enroll-key", label, publicKey, actions });
      labelInput.value = "";
      keyInput.value = "";
      // Reset the scope checkboxes to the default (all allowed) for the next enrollment.
      document.querySelectorAll(".automation-action").forEach((el) => {
        el.checked = true;
      });
      const keyId = res.key && res.key.keyId;
      // The key_id is what the operator pastes into the automation client's "Set key id", surface it
      // and copy it to the clipboard immediately (the enroll click is a user gesture).
      if (keyId) {
        if (navigator.clipboard) {
          navigator.clipboard.writeText(keyId).catch(() => {});
        }
        notify(`Key enrolled. Key ID ${keyId} copied to clipboard, paste it into the automation client.`);
      } else {
        notify("Key enrolled.");
      }
      await Promise.all([loadKeys(), loadAudit()]);
    } catch (e) {
      notify(friendly(e.message), true);
    }
  });

  auditRefresh.addEventListener("click", loadAudit);
  auditDownload.addEventListener("click", downloadAudit);
  auditClear.addEventListener("click", clearAudit);
  auditDownloadBottom.addEventListener("click", downloadAudit);
  auditClearBottom.addEventListener("click", clearAudit);
  auditAuto.addEventListener("change", applyAutoRefresh);
  document.addEventListener("visibilitychange", applyAutoRefresh);
  window.addEventListener("pagehide", stopAutoRefresh);

  loadKeys();
  loadAudit();
})();
