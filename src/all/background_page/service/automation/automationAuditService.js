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

import AutomationSessionService from "./automationSessionService";

/**
 * Automation API audit log.
 *
 * Append-only event log persisted in chrome.storage.local. Each record carries a
 * monotonic `seq` so casual deletion or out-of-order writes are detectable on
 * export. Rotation drops the oldest records when either the size cap (10,000
 * entries) or the time cap (90 days) is reached, whichever fires first, and the
 * next written record carries a synthetic `rotated_at` field documenting the
 * dropped seq range, so retention itself is on the record.
 *
 * Records contain **no credential, username, password, TOTP, token, or hash**.
 * Schema is fixed; new fields can be added but never re-typed.
 *
 * @since 5.13.0
 */

const STORAGE_KEY = "automationAuditLog";
const META_KEY = "automationAuditMeta";
const APPEND_LOCK = "automationAuditLog";
const MAX_ENTRIES = 10_000;
const MAX_AGE_MS = 90 * 24 * 60 * 60 * 1000; // 90 days

class AutomationAuditService {
  /**
   * Append an audit record. Returns the written record (with assigned seq + ts).
   *
   * The whole load → rotate → assign-seq → save is serialised with navigator.locks:
   * every authenticated request also writes an audit record, so two concurrent
   * parallel-session calls would otherwise interleave their read-modify-write and
   * (a) lose a record on the last-write-wins save and (b) assign a duplicate `seq` ,
   * breaking the monotonic-seq tamper-evidence guarantee this log promises. Mirrors
   * the nonce check-and-reserve lock in automationSignatureService.
   *
   * @param {{
   *   event: string,
   *   transport: "external" | "relay" | "extension",
   *   origin?: string|null,
   *   uuid?: string|null,
   *   tabId?: number|null,
   *   status: string,
   *   methodUsed?: string|null,
   *   requestId?: string|null,
   *   authReason?: string|null,
   *   keyId?: string|null,
   *   keyLabel?: string|null,
   *   sessionId?: string|null,
   * }} entry
   * @returns {Promise<object>}
   */
  static async append(entry) {
    const run = () => AutomationAuditService._appendLocked(entry);
    if (globalThis.navigator?.locks?.request) {
      return navigator.locks.request(APPEND_LOCK, run);
    }
    return run();
  }

  static async _appendLocked(entry) {
    const meta = await AutomationAuditService._loadMeta();
    const log = await AutomationAuditService._loadLog();

    // Stamp the active automation session unless the caller pinned one explicitly (the
    // `lock` handler passes the session it is ending, since by reply time it is cleared).
    let sessionId = entry.sessionId ?? null;
    if (entry.sessionId === undefined) {
      try {
        sessionId = (await AutomationSessionService.current())?.id ?? null;
      } catch {
        sessionId = null;
      }
    }

    // Rotation: drop entries that exceed either cap, before appending the new one.
    const now = Date.now();
    const ageThreshold = new Date(now - MAX_AGE_MS).toISOString();
    let dropped = 0;
    let droppedMinSeq = null;
    let droppedMaxSeq = null;

    while (log.length > 0 && (log.length >= MAX_ENTRIES || log[0].ts < ageThreshold)) {
      const removed = log.shift();
      dropped += 1;
      if (droppedMinSeq === null) {
        droppedMinSeq = removed.seq;
      }
      droppedMaxSeq = removed.seq;
    }

    meta.seq = (meta.seq || 0) + 1;
    const record = {
      seq: meta.seq,
      ts: new Date(now).toISOString(),
      event: entry.event,
      transport: entry.transport,
      origin: entry.origin ?? null,
      uuid: entry.uuid ?? null,
      tabId: entry.tabId ?? null,
      status: entry.status,
      methodUsed: entry.methodUsed ?? null,
      requestId: entry.requestId ?? null,
      // Granular auth/resolve reason (relay), audit + operator view only, NEVER in the
      // page reply (the handler collapses every failure to a coarse page-facing status).
      authReason: entry.authReason ?? null,
      // Source attribution: the VERIFIED enrolled key (automation source) behind this request.
      // Null before signature verification or for extension-internal records. keyLabel is the
      // operator-facing name; non-secret.
      keyId: entry.keyId ?? null,
      keyLabel: entry.keyLabel ?? null,
      // The automation session this event belongs to (groups an automation run; see
      // AutomationSessionService). Null when locked / no active session.
      sessionId,
    };
    if (dropped > 0) {
      record.rotatedAt = {
        droppedCount: dropped,
        droppedSeqMin: droppedMinSeq,
        droppedSeqMax: droppedMaxSeq,
      };
    }

    log.push(record);
    await AutomationAuditService._saveLog(log);
    await AutomationAuditService._saveMeta(meta);
    return record;
  }

  /**
   * Return all audit records, optionally filtered.
   * @param {{ since?: string, until?: string, transport?: string, status?: string, origin?: string }} [filter]
   * @returns {Promise<object[]>}
   */
  static async list(filter = {}) {
    const log = await AutomationAuditService._loadLog();
    return log.filter((r) => {
      if (filter.since && r.ts < filter.since) {
        return false;
      }
      if (filter.until && r.ts > filter.until) {
        return false;
      }
      if (filter.transport && r.transport !== filter.transport) {
        return false;
      }
      if (filter.status && r.status !== filter.status) {
        return false;
      }
      if (filter.origin && r.origin !== filter.origin) {
        return false;
      }
      return true;
    });
  }

  /**
   * Export the full log (e.g. for the settings UI download button).
   * @returns {Promise<{ exportedAt: string, records: object[] }>}
   */
  static async export() {
    const log = await AutomationAuditService._loadLog();
    return { exportedAt: new Date().toISOString(), records: log };
  }

  /**
   * Clear the log. The clear action itself audits a meta-record so the erasure
   * is visible in the next session's log.
   * @returns {Promise<void>}
   */
  static async clear() {
    const beforeCount = (await AutomationAuditService._loadLog()).length;
    await AutomationAuditService._saveLog([]);
    // meta.seq is intentionally NOT reset, seq is monotonic for the lifetime of
    // the install, so gaps after a clear remain visible.
    await AutomationAuditService.append({
      event: "audit_log_cleared",
      transport: "extension",
      status: "ok",
      origin: null,
      uuid: null,
      tabId: null,
      methodUsed: null,
      requestId: `cleared_${beforeCount}_records`,
    });
  }

  /**
   * Delete every record belonging to one automation session, the per-session "delete"
   * action in the settings UI. The extension-side log is an operator DEBUGGING aid; the
   * system of record for auditing is the Passbolt server, so this is a plain removal with
   * no self-audit meta-record. `seq` stays monotonic for the surviving records (a gap
   * where the session was is expected and harmless here). Pass `null` to target the
   * records that have no session (locked polls / pre-auth).
   *
   * Serialised under the same lock as append() so it cannot interleave with a concurrent
   * write and lose a record on the last-write-wins save.
   * @param {string|null} sessionId
   * @returns {Promise<boolean>} true if at least one record was removed.
   */
  static async clearSession(sessionId) {
    const target = sessionId ?? null;
    const run = async () => {
      const log = await AutomationAuditService._loadLog();
      const next = log.filter((r) => (r.sessionId ?? null) !== target);
      if (next.length === log.length) {
        return false; // nothing matched, no write
      }
      await AutomationAuditService._saveLog(next);
      return true;
    };
    if (globalThis.navigator?.locks?.request) {
      return navigator.locks.request(APPEND_LOCK, run);
    }
    return run();
  }

  /**
   * Delete every record EXCEPT those belonging to one session to keep, the bulk
   * "Delete all logs" action in the settings UI, which must NEVER remove the active
   * automation session's own trail. `keepSessionId` is the session to preserve; pass
   * null to clear the whole log (no active session to protect). Debug-aid log, so no
   * self-audit meta-record. Serialised under the same lock as append().
   * @param {string|null} keepSessionId
   * @returns {Promise<number>} how many records were removed.
   */
  static async clearExcept(keepSessionId) {
    const keep = keepSessionId ?? null;
    const run = async () => {
      const log = await AutomationAuditService._loadLog();
      const next = keep === null ? [] : log.filter((r) => (r.sessionId ?? null) === keep);
      if (next.length === log.length) {
        return 0; // nothing to remove (everything is the kept session), no write
      }
      const removed = log.length - next.length;
      await AutomationAuditService._saveLog(next);
      return removed;
    };
    if (globalThis.navigator?.locks?.request) {
      return navigator.locks.request(APPEND_LOCK, run);
    }
    return run();
  }

  // ---- internal ----

  static async _loadLog() {
    const got = await browser.storage.local.get(STORAGE_KEY);
    const log = got?.[STORAGE_KEY];
    return Array.isArray(log) ? log : [];
  }

  static async _saveLog(log) {
    await browser.storage.local.set({ [STORAGE_KEY]: log });
  }

  static async _loadMeta() {
    const got = await browser.storage.local.get(META_KEY);
    const meta = got?.[META_KEY];
    return meta && typeof meta === "object" ? meta : { seq: 0 };
  }

  static async _saveMeta(meta) {
    await browser.storage.local.set({ [META_KEY]: meta });
  }
}

export default AutomationAuditService;
