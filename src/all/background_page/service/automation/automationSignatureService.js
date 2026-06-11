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

import AutomationKeyRegistryService from "./automationKeyRegistryService";

/**
 * Per-request signature verifier + anti-replay for the automation relay.
 *
 * Replaces the auth role of the superseded automationTokenService. Each relay call
 * carries an ECDSA P-256 signature (proof-of-possession) over a fixed canonical
 * input; the caller's PUBLIC key was enrolled via automationKeyRegistryService.
 *
 * Signature encoding is raw IEEE P1363 (r||s, exactly 64 bytes), what
 * crypto.subtle.verify consumes. A DER signature (Java default
 * "SHA256withECDSA", ~70-72 bytes) is REJECTED with no fallback; the client side
 * must use "SHA256withECDSAinP1363Format".
 *
 * Canonical input (byte-exact; 6 fields, 5 "\n" = 0x0A, NO trailing newline, UTF-8):
 *   passbolt-automation\nv1\n<action>\n<resource_id>\n<nonce>\n<timestamp>
 * resource_id is the empty string for extension_status (the separator stays).
 *
 * Anti-replay: a nonce is single-use; timestamp must be within an action-aware skew
 * window (autofill ±2 min; extension_status ±1 h so it can serve as a clock-sync
 * anchor even when the caller's clock has drifted). The nonce cache lives in
 * browser.storage.session (survives SW eviction, cleared on browser restart) and is
 * pruned purely by time (no count cap). The check-and-reserve is serialised with
 * navigator.locks so concurrent parallel-session calls cannot double-spend a nonce;
 * the nonce is reserved BEFORE verify() returns ok (i.e. before the handler
 * dispatches the fill), and a bad signature never burns a nonce.
 *
 * All failure reasons are granular for the AUDIT log only, the handler collapses
 * every failure to the page-facing "unauthorized" (no key-id / replay enumeration).
 * Reason vocabulary: malformed_request | key_not_enrolled |
 * key_revoked | timestamp_expired | signature_failed | nonce_replayed.
 *
 * @since 5.13.0
 */

const SKEW_MS_AUTOFILL = 120_000; // ±2 min for autofill_by_uuid
const SKEW_MS_STATUS = 3_600_000; // ±1 h for extension_status (clock-sync anchor)
const FUTURE_GRACE_MS = 5_000; // reject timestamps further in the future than this
const NONCE_RETENTION_MS = SKEW_MS_STATUS + FUTURE_GRACE_MS; // retain a nonce as long as it could still pass skew
const NONCE_KEY = "automationNonceCache";
const NONCE_LOCK = "automationNonceCache";
const SIGNED_ACTIONS = new Set(["autofill_by_uuid", "extension_status"]);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

class AutomationSignatureService {
  /**
   * Build the exact canonical signing input. Throws on invalid fields.
   * @param {{action:string, resource_id:string, nonce:string, timestamp:number}} fields
   * @returns {Uint8Array}
   */
  static buildCanonicalInput({ action, resource_id, nonce, timestamp }) {
    if (!SIGNED_ACTIONS.has(action)) {
      throw new Error("invalid_action");
    }
    if (typeof resource_id !== "string") {
      throw new Error("invalid_resource_id");
    }
    if (action === "autofill_by_uuid" && resource_id.length === 0) {
      throw new Error("invalid_resource_id");
    }
    if (typeof nonce !== "string" || !UUID_RE.test(nonce)) {
      throw new Error("invalid_nonce");
    }
    if (!Number.isInteger(timestamp) || timestamp <= 0) {
      throw new Error("invalid_timestamp");
    }
    const s = `passbolt-automation\nv1\n${action}\n${resource_id}\n${nonce}\n${timestamp}`;
    return new TextEncoder().encode(s);
  }

  /**
   * Verify a signed envelope.
   * @param {{action,resource_id,key_id,nonce,timestamp,signature}} envelope
   * @returns {Promise<{ok:true, keyRecord:object} | {ok:false, reason:string}>}
   */
  static async verify(envelope) {
    const shape = AutomationSignatureService._validateShape(envelope);
    if (!shape.ok) {
      return { ok: false, reason: "malformed_request" };
    }
    const { action, resource_id, key_id, nonce, timestamp, signature } = shape.value;

    const keyRecord = await AutomationKeyRegistryService.getByKeyId(key_id);
    if (!keyRecord) {
      return { ok: false, reason: "key_not_enrolled" };
    }
    if (keyRecord.revoked) {
      return { ok: false, reason: "key_revoked" };
    }

    // Action-aware freshness; reject meaningful future skew so a future-dated nonce
    // can't be pruned while still replayable.
    const window = action === "extension_status" ? SKEW_MS_STATUS : SKEW_MS_AUTOFILL;
    const now = Date.now();
    if (timestamp > now + FUTURE_GRACE_MS || timestamp < now - window) {
      return { ok: false, reason: "timestamp_expired" };
    }

    // Signature verify (no lock, parallel-safe). P1363 raw 64 bytes only.
    let canonical;
    try {
      canonical = AutomationSignatureService.buildCanonicalInput({
        action,
        resource_id,
        nonce,
        timestamp,
      });
    } catch {
      return { ok: false, reason: "malformed_request" };
    }
    let sigBytes;
    try {
      sigBytes = AutomationSignatureService._b64urlDecode(signature);
    } catch {
      return { ok: false, reason: "signature_failed" };
    }
    if (sigBytes.length !== 64) {
      return { ok: false, reason: "signature_failed" }; // DER / wrong length: reject, no fallback
    }
    let valid = false;
    try {
      const key = await AutomationKeyRegistryService.importVerifyKey(keyRecord);
      valid = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sigBytes, canonical);
    } catch {
      valid = false;
    }
    if (!valid) {
      return { ok: false, reason: "signature_failed" };
    }

    // Replay check + reserve, atomic under the lock; reserve before returning ok.
    const reserved = await AutomationSignatureService._checkAndReserveNonce(nonce, timestamp);
    if (!reserved) {
      return { ok: false, reason: "nonce_replayed" };
    }

    await AutomationKeyRegistryService.markUsed(keyRecord.id);
    return { ok: true, keyRecord };
  }

  // ---- internal ----

  static _validateShape(envelope) {
    if (!envelope || typeof envelope !== "object") {
      return { ok: false };
    }
    const { action, resource_id, key_id, nonce, timestamp, signature } = envelope;
    if (!SIGNED_ACTIONS.has(action)) {
      return { ok: false };
    }
    if (typeof resource_id !== "string") {
      return { ok: false };
    }
    if (action === "autofill_by_uuid" && resource_id.length === 0) {
      return { ok: false };
    }
    if (typeof key_id !== "string" || key_id.length === 0 || key_id.length > 128) {
      return { ok: false };
    }
    if (typeof nonce !== "string" || !UUID_RE.test(nonce)) {
      return { ok: false };
    }
    if (!Number.isInteger(timestamp) || timestamp <= 0) {
      return { ok: false };
    }
    if (typeof signature !== "string" || signature.length === 0 || signature.length > 512) {
      return { ok: false };
    }
    return { ok: true, value: { action, resource_id, key_id, nonce, timestamp, signature } };
  }

  /**
   * Returns true if the nonce was unseen and is now reserved; false if it was
   * already seen (replay). Serialised with navigator.locks to defeat the
   * read-modify-write race under concurrent parallel-session calls.
   */
  static async _checkAndReserveNonce(nonce, timestamp) {
    const run = async () => {
      const area = AutomationSignatureService._nonceArea();
      const got = await area.get(NONCE_KEY);
      const existing = Array.isArray(got?.[NONCE_KEY]?.entries) ? got[NONCE_KEY].entries : [];
      const cutoff = Date.now() - NONCE_RETENTION_MS;
      const pruned = existing.filter((e) => typeof e?.t === "number" && e.t >= cutoff);
      if (pruned.some((e) => e.n === nonce)) {
        await area.set({ [NONCE_KEY]: { entries: pruned } }); // housekeeping prune
        return false;
      }
      pruned.push({ n: nonce, t: timestamp });
      await area.set({ [NONCE_KEY]: { entries: pruned } });
      return true;
    };
    if (globalThis.navigator?.locks?.request) {
      return navigator.locks.request(NONCE_LOCK, run);
    }
    return run();
  }

  static _nonceArea() {
    return browser.storage.session ?? browser.storage.local;
  }

  /** Decode base64 OR base64url, padded or not. */
  static _b64urlDecode(s) {
    const std = String(s).replace(/-/g, "+").replace(/_/g, "/");
    const pad = std.length % 4 === 0 ? "" : "=".repeat(4 - (std.length % 4));
    const bin = atob(std + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
}

export default AutomationSignatureService;
export { SKEW_MS_AUTOFILL, SKEW_MS_STATUS, FUTURE_GRACE_MS };
