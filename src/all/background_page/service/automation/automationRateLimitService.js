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

/**
 * Service-worker-side rate limiter for the automation API.
 *
 * The content-script relay (AutomationRelay) carries its own per-page token bucket,
 * but that is per content-script instance, a caller can reset it by reloading the
 * tab and multiply it across tabs, and it does nothing for any other transport. This
 * limiter lives inside the trust boundary (the service worker) and bounds the work an
 * authenticated-or-not caller can drive: a global bucket caps total inbound message
 * rate (so a flood of malformed envelopes cannot pin the worker doing audit writes),
 * and a per-key bucket caps a single enrolled key, checked BEFORE the expensive
 * ECDSA verify, so a single hostile or replayed key cannot pin the worker.
 *
 * Token-bucket state lives in storage.session (in-memory, cleared on browser restart),
 * mutated under navigator.locks so concurrent calls cannot double-spend. Buckets that
 * sit idle and full are pruned so the per-key map cannot grow without bound.
 *
 * Limits are generous relative to real automation (a workflow makes a handful of calls)
 * but small enough to cap an abusive flood.
 *
 * @since 5.13.0
 */

const STORAGE_KEY = "automationRateBuckets";
const DENIAL_KEY = "automationRateDenials";
const LOCK = "automationRateLimit";

// Global bucket: bounds total inbound automation messages across all tabs/keys.
// Set GLOBAL_CAPACITY to 0 to DISABLE the global limit entirely.
const GLOBAL_CAPACITY = 120; // burst
const GLOBAL_REFILL_PER_SEC = 30; // sustained

// Per-enrolled-key bucket: bounds one key's request rate.
// Set KEY_CAPACITY to 0 to DISABLE the per-key limit entirely.
const KEY_CAPACITY = 60; // burst
const KEY_REFILL_PER_SEC = 10; // sustained

// Drop a bucket that has refilled to capacity and not been touched for this long, so
// the per-key map does not accumulate stale entries forever.
const PRUNE_IDLE_MS = 10 * 60 * 1000; // 10 minutes

// Audit denials in AGGREGATE: at most one record per window, carrying the count of
// denials since the last one. A flood is bounded work, so it must not become a flood of
// audit writes that rotates the log and evicts genuine history.
const DENIAL_AUDIT_WINDOW_MS = 30 * 1000; // 30 seconds

class AutomationRateLimitService {
  /**
   * Consume one token from the GLOBAL bucket.
   * @returns {Promise<{ok: true} | {ok: false, scope: "global"}>}
   */
  static async checkGlobal() {
    if (GLOBAL_CAPACITY <= 0) {
      return { ok: true }; // disabled
    }
    const ok = await AutomationRateLimitService._consume("global", GLOBAL_CAPACITY, GLOBAL_REFILL_PER_SEC);
    return ok ? { ok: true } : { ok: false, scope: "global" };
  }

  /**
   * Consume one token from the per-key bucket. A null/empty keyId is a no-op success
   * (the caller bucket is only meaningful once a key_id is present in the envelope).
   * @param {string|null} keyId
   * @returns {Promise<{ok: true} | {ok: false, scope: "key"}>}
   */
  static async checkKey(keyId) {
    if (KEY_CAPACITY <= 0 || typeof keyId !== "string" || keyId.length === 0) {
      return { ok: true }; // disabled, or no key to bucket on
    }
    const ok = await AutomationRateLimitService._consume(`key:${keyId}`, KEY_CAPACITY, KEY_REFILL_PER_SEC);
    return ok ? { ok: true } : { ok: false, scope: "key" };
  }

  /**
   * Record a denial and decide whether it should be written to the audit log now.
   * Denials are audited in AGGREGATE, at most one record per DENIAL_AUDIT_WINDOW_MS,
   * carrying the count of denials accumulated since the last audited one, so a flood
   * cannot turn into a flood of audit writes.
   * @param {"global"|"key"} scope
   * @returns {Promise<{audit: boolean, count: number}>}
   */
  static async noteDenial(scope) {
    const run = async () => {
      const area = AutomationRateLimitService._area();
      const got = await area.get(DENIAL_KEY);
      const store = got?.[DENIAL_KEY] && typeof got[DENIAL_KEY] === "object" ? got[DENIAL_KEY] : {};
      const prev = store[scope] && typeof store[scope] === "object" ? store[scope] : { count: 0, lastAuditMs: 0 };
      const now = Date.now();
      const count = (prev.count || 0) + 1;

      let result;
      if (now - (prev.lastAuditMs || 0) >= DENIAL_AUDIT_WINDOW_MS) {
        store[scope] = { count: 0, lastAuditMs: now };
        result = { audit: true, count };
      } else {
        store[scope] = { count, lastAuditMs: prev.lastAuditMs || 0 };
        result = { audit: false, count };
      }
      await area.set({ [DENIAL_KEY]: store });
      return result;
    };
    if (globalThis.navigator?.locks?.request) {
      return navigator.locks.request(LOCK, run);
    }
    return run();
  }

  /**
   * Refill + consume one token from a named bucket, atomic under the lock.
   * @returns {Promise<boolean>} true if a token was available and consumed.
   */
  static async _consume(bucketId, capacity, refillPerSec) {
    const run = async () => {
      const area = AutomationRateLimitService._area();
      const got = await area.get(STORAGE_KEY);
      const buckets = got?.[STORAGE_KEY] && typeof got[STORAGE_KEY] === "object" ? got[STORAGE_KEY] : {};
      const now = Date.now();

      const prev = buckets[bucketId];
      let tokens = capacity;
      let ts = now;
      if (prev && typeof prev.tokens === "number" && typeof prev.ts === "number") {
        const elapsedSec = Math.max(0, (now - prev.ts) / 1000);
        tokens = Math.min(capacity, prev.tokens + elapsedSec * refillPerSec);
        ts = now;
      }

      let allowed = false;
      if (tokens >= 1) {
        tokens -= 1;
        allowed = true;
      }
      buckets[bucketId] = { tokens, ts };

      // Prune idle-and-full buckets to keep the per-key map bounded.
      for (const id of Object.keys(buckets)) {
        const b = buckets[id];
        if (id !== bucketId && b && now - b.ts > PRUNE_IDLE_MS) {
          delete buckets[id];
        }
      }

      await area.set({ [STORAGE_KEY]: buckets });
      return allowed;
    };
    if (globalThis.navigator?.locks?.request) {
      return navigator.locks.request(LOCK, run);
    }
    return run();
  }

  static _area() {
    return browser.storage.session ?? browser.storage.local;
  }
}

export default AutomationRateLimitService;
export { GLOBAL_CAPACITY, GLOBAL_REFILL_PER_SEC, KEY_CAPACITY, KEY_REFILL_PER_SEC };
