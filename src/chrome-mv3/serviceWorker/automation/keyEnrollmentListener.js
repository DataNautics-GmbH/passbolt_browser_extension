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
 * @since         5.13.0
 */

import AutomationKeyRegistryService from "../../../all/background_page/service/automation/automationKeyRegistryService";
import AutomationAuditService from "../../../all/background_page/service/automation/automationAuditService";
import AutomationSessionService from "../../../all/background_page/service/automation/automationSessionService";
import PassphraseStorageService from "../../../all/background_page/service/session_storage/passphraseStorageService";

/**
 * Key-enrollment control surface for the automation API.
 *
 * Serves the extension's OWN options page (the "Automation" card) over native
 * chrome.runtime.onMessage. It enrolls / lists / revokes ECDSA P-256 PUBLIC keys and
 * exposes the (non-secret) audit log for operator self-diagnosis.
 *
 * SECURITY, this is the master control for the whole API (whoever enrolls a key can
 * trigger origin-matched autofills until revoked), so the sender gate is strict and
 * fail-closed:
 *   - sender.id === chrome.runtime.id      (this extension)
 *   - sender.tab is undefined              (an extension PAGE, never a content script)
 *   - new URL(sender.url).origin === our extension origin AND pathname starts /options/
 *     (parsed, never a substring match, a web-accessible page with "/options/" in a
 *      query/fragment must not pass).
 * Enroll additionally requires the extension to be unlocked (the strongest local
 * human-presence signal available). A web page / content script cannot reach this
 * listener at all (externally_connectable is {"ids":[]}).
 *
 * @since 5.13.0
 */

const MESSAGE_TYPES = new Set([
  "passbolt.automation.enroll-key",
  "passbolt.automation.list-keys",
  "passbolt.automation.revoke-key",
  "passbolt.automation.delete-key",
  "passbolt.automation.list-audit",
  "passbolt.automation.export-audit",
  "passbolt.automation.clear-audit",
  "passbolt.automation.clear-past-sessions",
  "passbolt.automation.clear-session",
]);
const AUDIT_VIEW_LIMIT = 100;
const KNOWN_ENROLL_ERRORS = new Set(["invalid_public_key", "duplicate_key", "invalid_label"]);

function isPrivilegedOptionsSender(sender) {
  if (!sender || sender.id !== chrome.runtime.id) {
    return false;
  }
  if (typeof sender.url !== "string") {
    return false;
  }
  let url;
  try {
    url = new URL(sender.url);
  } catch {
    return false;
  }
  // The gate is the sender URL being THIS extension's own /options/ page. A content
  // script's sender.url is always the web page it runs in (http/https), never a
  // chrome-extension:// URL, so this check excludes content scripts and external
  // pages on its own. (Do NOT also gate on `!sender.tab`: the options page is
  // options_ui open_in_tab, so it runs IN a tab and HAS sender.tab, gating on that
  // wrongly rejected the options page itself.) chrome-extension: is a non-special
  // scheme so url.origin is "null"; match protocol + host + parsed pathname (a
  // "/options/" smuggled in a query/fragment is not in url.pathname).
  return (
    url.protocol === "chrome-extension:" && url.hostname === chrome.runtime.id && url.pathname.startsWith("/options/")
  );
}

function sanitize(record) {
  return {
    keyId: record.id,
    label: record.label,
    fingerprint: record.fingerprint,
    // The capability scope (which actions this key may invoke). null for a legacy record
    // with no scope (treated as all-allowed); the options UI renders it.
    actions: Array.isArray(record.actions) ? record.actions : null,
    created: record.createdAt,
    lastUsedAt: record.lastUsedAt ?? null,
    revoked: record.revoked === true,
  };
}

async function isUnlocked() {
  return (await PassphraseStorageService.get()) !== null;
}

async function handle(message) {
  switch (message.type) {
    case "passbolt.automation.enroll-key": {
      if (!(await isUnlocked())) {
        return { ok: false, status: "locked" };
      }
      try {
        const { record } = await AutomationKeyRegistryService.enroll({
          label: message.label,
          publicKey: message.publicKey,
          // Optional least-privilege scope from the options UI; omitted means all actions.
          actions: Array.isArray(message.actions) ? message.actions : undefined,
        });
        return {
          ok: true,
          status: "enrolled",
          key: sanitize(record),
        };
      } catch (err) {
        return { ok: false, status: KNOWN_ENROLL_ERRORS.has(err?.message) ? err.message : "error" };
      }
    }
    case "passbolt.automation.list-keys": {
      const records = await AutomationKeyRegistryService.list();
      return { ok: true, status: "ok", keys: records.map(sanitize) };
    }
    case "passbolt.automation.revoke-key": {
      // No vault-unlocked requirement: revoke only REDUCES access (a kill-switch on a
      // public-key record), exposes no secret, and must stay usable when the extension has
      // auto-locked. Enroll (which GRANTS access) keeps the vault-unlocked requirement.
      const revoked = await AutomationKeyRegistryService.revoke(message.keyId);
      return { ok: revoked, status: revoked ? "revoked" : "not_found" };
    }
    case "passbolt.automation.delete-key": {
      // Permanently remove the record (the options-page bin action). No vault-unlocked
      // requirement for the same reason as revoke, it only removes a key.
      const removed = await AutomationKeyRegistryService.remove(message.keyId);
      return { ok: removed, status: removed ? "deleted" : "not_found" };
    }
    case "passbolt.automation.list-audit": {
      const records = await AutomationAuditService.list();
      // The currently-active automation session id (or null) so the options UI can split
      // the log into "active" vs "past". Best-effort, never fail the listing over it.
      let activeSessionId = null;
      try {
        activeSessionId = (await AutomationSessionService.current())?.id ?? null;
      } catch {
        activeSessionId = null;
      }
      return { ok: true, status: "ok", audit: records.slice(-AUDIT_VIEW_LIMIT).reverse(), activeSessionId };
    }
    case "passbolt.automation.export-audit": {
      // Full log (not the 100-row view cap), wrapped with exportedAt for the download file.
      // Non-secret by construction (the audit schema never carries credentials).
      const data = await AutomationAuditService.export();
      return { ok: true, status: "ok", export: data };
    }
    case "passbolt.automation.clear-audit": {
      // No vault-unlocked requirement, same rationale as revoke/delete-key: it only removes local,
      // non-secret operator records, and the erasure self-audits (clear() writes an
      // `audit_log_cleared` meta-record). The strict /options/-page sender gate plus the
      // UI confirm are the human-presence signal.
      await AutomationAuditService.clear();
      return { ok: true, status: "cleared" };
    }
    case "passbolt.automation.clear-past-sessions": {
      // Bulk "Delete all logs" from the options page: remove every PAST session but NEVER
      // the active one, a running automation must keep its own trail. The active session
      // is resolved HERE (not trusted from the caller) so it cannot race; with no active
      // session the whole log clears. Same authz rationale as clear-audit (remove-only,
      // non-secret, gated by the strict /options/ sender + a UI confirm).
      let keep = null;
      try {
        keep = (await AutomationSessionService.current())?.id ?? null;
      } catch {
        keep = null;
      }
      await AutomationAuditService.clearExcept(keep);
      return { ok: true, status: "cleared" };
    }
    case "passbolt.automation.clear-session": {
      // Delete one session's records from the local debug log (the per-session bin icon).
      // Same rationale as clear-audit, local, non-secret operator records, gated by the
      // strict /options/ sender + a UI confirm; server-side audit is unaffected.
      //
      // Require sessionId to be present and exactly a string or null. Targeting the
      // no-session group (locked polls / pre-auth) is a deliberate `null`, so an absent or
      // mistyped field must NOT silently coerce to null and wipe that group, that path is
      // opt-in, and anything else is a caller bug, not a default.
      if (!("sessionId" in message) || (message.sessionId !== null && typeof message.sessionId !== "string")) {
        return { ok: false, status: "bad_request" };
      }
      const removed = await AutomationAuditService.clearSession(message.sessionId);
      return { ok: true, status: removed ? "cleared" : "not_found" };
    }
    default:
      return { ok: false, status: "error" };
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message !== "object" || !MESSAGE_TYPES.has(message.type)) {
    return false; // not for us; let other listeners handle it
  }
  if (!isPrivilegedOptionsSender(sender)) {
    sendResponse({ ok: false, status: "forbidden_sender" });
    return false; // fail closed, do not keep the channel open
  }
  handle(message)
    .then((response) => sendResponse(response))
    .catch((err) => {
      console.error("keyEnrollmentListener:", err);
      sendResponse({ ok: false, status: "internal_error" });
    });
  return true; // keep the channel open for the async sendResponse
});

export const __test__ = { isPrivilegedOptionsSender, sanitize, handle };
