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
 * Automation public-key registry.
 *
 * Stores the ECDSA P-256 PUBLIC keys of enrolled automation callers (e.g. an automation
 * client). A public key is NOT secret, so, unlike the superseded
 * automationTokenService, there is no pepper, no HMAC-at-rest, no constant-time
 * compare, and no "show plaintext once" ceremony. The registry just keeps the
 * SubjectPublicKeyInfo bytes plus management metadata; the per-request signature
 * (automationSignatureService) is what authenticates each call.
 *
 * Key generation happens in the caller; the private key never reaches the
 * extension. The user pastes only the public key into the options page, which
 * reaches this registry through the keyEnrollmentListener.
 *
 * Storage: chrome.storage.local under STORAGE_KEY, shape { version, records: [] }.
 * Record schema:
 *   { id, label, alg, publicKeySpki (base64url), fingerprint (sha256 hex),
 *     actions (string[]), createdAt, lastUsedAt, revoked, revokedAt }
 * `id` is the key_id the caller echoes on every request. `actions` is the set of
 * automation actions this key may invoke (least-privilege capability scoping); a record
 * with NO `actions` field (enrolled before scoping shipped) is treated as all-allowed for
 * backward compatibility, see recordAllowsAction. Revocation is a flag, never a delete
 * (preserves audit context, mirroring the token store).
 *
 * @since 5.13.0
 */

const STORAGE_KEY = "automationKeys";
const STORE_LOCK = "automationKeys";
const STORE_VERSION = 1;
const ALG = "ECDSA_P256";
const EC_IMPORT_PARAMS = { name: "ECDSA", namedCurve: "P-256" };
// The automation actions a key may be scoped to. Canonical order is preserved when a
// record's scope is normalised. Mirror this list in the options enrollment UI.
const ALLOWED_ACTIONS = ["extension_status", "autofill_by_uuid"];

class AutomationKeyRegistryService {
  /**
   * Serialise a load → modify → save of the key store with navigator.locks, so two
   * concurrent mutators (e.g. an enrollment racing a markUsed/revoke from an in-flight
   * request) cannot interleave their read-modify-write and drop one update on the
   * last-write-wins save. Mirrors the audit-log append + nonce-reserve locks.
   * @param {(store: object) => (boolean|void|Promise<boolean|void>)} mutate
   *   Receives the loaded store; mutate it in place. Persist happens here once it
   *   returns a truthy value (or undefined = persist by default; return false to skip).
   * @returns {Promise<boolean>} whatever the mutate decided about persistence.
   */
  static async _withStoreLock(mutate) {
    const run = async () => {
      const store = await AutomationKeyRegistryService._loadStore();
      const result = await mutate(store);
      if (result !== false) {
        await AutomationKeyRegistryService._saveStore(store);
      }
      return result !== false;
    };
    if (globalThis.navigator?.locks?.request) {
      return navigator.locks.request(STORE_LOCK, run);
    }
    return run();
  }
  /**
   * Enroll a caller's public key. SPKI only (the body of a PEM "PUBLIC KEY"
   * block / openssl ec -pubout / Java X509EncodedKeySpec). The pasted value is
   * decoded tolerantly (base64 or base64url, with or without padding, PEM armor
   * stripped) and validated by an actual ECDSA P-256 import, a key of the wrong
   * curve or malformed bytes is rejected.
   *
   * @param {{ label: string, publicKey: string, actions?: string[] }} opts
   *   `actions` (optional) scopes the key to a subset of the automation actions; omitted /
   *   empty / all-unknown defaults to ALL actions (backward-compatible enrollment).
   * @returns {Promise<{ id: string, record: object }>}
   * @throws {Error} "invalid_label" | "invalid_public_key" | "duplicate_key"
   */
  static async enroll(opts) {
    const label = typeof opts?.label === "string" ? opts.label.trim() : "";
    if (!label || label.length > 120) {
      throw new Error("invalid_label");
    }
    if (typeof opts?.publicKey !== "string" || opts.publicKey.trim().length === 0) {
      throw new Error("invalid_public_key");
    }

    let spkiBytes;
    try {
      spkiBytes = AutomationKeyRegistryService._decodeKeyMaterial(opts.publicKey);
    } catch {
      throw new Error("invalid_public_key");
    }
    // Validate by importing as an ECDSA P-256 verify key; rejects wrong curve / junk.
    try {
      await crypto.subtle.importKey("spki", spkiBytes, EC_IMPORT_PARAMS, false, ["verify"]);
    } catch {
      throw new Error("invalid_public_key");
    }

    const publicKeySpki = AutomationKeyRegistryService._b64url(spkiBytes);
    const fingerprint = await AutomationKeyRegistryService._fingerprint(spkiBytes);
    const record = {
      id: crypto.randomUUID(),
      label,
      alg: ALG,
      publicKeySpki,
      fingerprint,
      actions: AutomationKeyRegistryService._normalizeActions(opts?.actions),
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
      revoked: false,
      revokedAt: null,
    };
    // Dedupe + append under the store lock so a concurrent enrollment of the same key
    // cannot slip past the check between two unsynchronised load/save passes.
    await AutomationKeyRegistryService._withStoreLock((store) => {
      if (store.records.some((r) => !r.revoked && r.publicKeySpki === publicKeySpki)) {
        throw new Error("duplicate_key");
      }
      store.records.push(record);
    });
    return { id: record.id, record: { ...record } };
  }

  /**
   * @param {string} keyId
   * @returns {Promise<object|null>} the raw record (incl. revoked ones) or null.
   */
  static async getByKeyId(keyId) {
    if (typeof keyId !== "string" || keyId.length === 0) {
      return null;
    }
    const store = await AutomationKeyRegistryService._loadStore();
    return store.records.find((r) => r.id === keyId) || null;
  }

  /**
   * List all enrolled keys (a public key is not secret; returns a copy).
   * @returns {Promise<object[]>}
   */
  static async list() {
    const store = await AutomationKeyRegistryService._loadStore();
    return store.records.map((r) => ({ ...r }));
  }

  /**
   * Revoke a key (flag, never delete). Idempotent.
   * @param {string} id
   * @returns {Promise<boolean>} true if a record was found, false if id unknown.
   */
  static async revoke(id) {
    let found = false;
    await AutomationKeyRegistryService._withStoreLock((store) => {
      const r = store.records.find((x) => x.id === id);
      if (!r) {
        return false; // nothing to persist
      }
      found = true;
      if (r.revoked) {
        return false; // idempotent: already revoked, no write
      }
      r.revoked = true;
      r.revokedAt = new Date().toISOString();
    });
    return found;
  }

  /**
   * Permanently remove a key record from the registry. Unlike revoke (a flag),
   * this deletes the record entirely, used by the options-page "delete" (bin)
   * action on an already-revoked key. The append-only audit log is unaffected, so
   * the key's past activity remains on the record there.
   * @param {string} id
   * @returns {Promise<boolean>} true if a record was removed, false if id unknown.
   */
  static async remove(id) {
    let removed = false;
    await AutomationKeyRegistryService._withStoreLock((store) => {
      const next = store.records.filter((x) => x.id !== id);
      if (next.length === store.records.length) {
        return false; // id unknown, no write
      }
      store.records = next;
      removed = true;
    });
    return removed;
  }

  /**
   * Record last-used time after a successful verification. Best-effort.
   * @param {string} id
   * @returns {Promise<void>}
   */
  static async markUsed(id) {
    await AutomationKeyRegistryService._withStoreLock((store) => {
      const r = store.records.find((x) => x.id === id);
      if (!r) {
        return false; // id unknown, no write
      }
      r.lastUsedAt = new Date().toISOString();
    });
  }

  /**
   * Import a record's stored public key as a Web Crypto verify key.
   * @param {object} record
   * @returns {Promise<CryptoKey>}
   */
  static async importVerifyKey(record) {
    const spkiBytes = AutomationKeyRegistryService._b64urlDecode(record.publicKeySpki);
    return crypto.subtle.importKey("spki", spkiBytes, EC_IMPORT_PARAMS, false, ["verify"]);
  }

  /**
   * Whether an enrolled key record is scoped to perform a given action. The check is
   * fail-closed for a missing record but BACKWARD-COMPATIBLE for a record that predates
   * scoping: a record with no `actions` array is treated as all-allowed, so existing
   * enrollments keep working. The handler's auth gate calls this AFTER signature verify;
   * a denied action collapses to the same page-facing `unauthorized` (no enumeration).
   * @param {object|null} record
   * @param {string} action
   * @returns {boolean}
   */
  static recordAllowsAction(record, action) {
    if (!record) {
      return false;
    }
    if (!Array.isArray(record.actions)) {
      return true; // legacy record enrolled before scoping → all-allowed
    }
    return record.actions.includes(action);
  }

  // ---- internal ----

  /**
   * Normalise a requested action scope to a stored `actions` array. Undefined / empty /
   * all-unknown defaults to ALL actions (a key that can do nothing is never enrolled, and
   * an omitted scope must preserve the pre-scoping "all actions" behaviour). Known values
   * are kept in canonical order and de-duplicated.
   * @param {*} actions
   * @returns {string[]}
   */
  static _normalizeActions(actions) {
    if (!Array.isArray(actions) || actions.length === 0) {
      return [...ALLOWED_ACTIONS];
    }
    const filtered = ALLOWED_ACTIONS.filter((a) => actions.includes(a));
    return filtered.length > 0 ? filtered : [...ALLOWED_ACTIONS];
  }

  static async _loadStore() {
    const got = await browser.storage.local.get(STORAGE_KEY);
    const store = got?.[STORAGE_KEY];
    if (store && Array.isArray(store.records)) {
      return store;
    }
    return { version: STORE_VERSION, records: [] };
  }

  static async _saveStore(store) {
    await browser.storage.local.set({ [STORAGE_KEY]: store });
  }

  static async _fingerprint(spkiBytes) {
    const digest = await crypto.subtle.digest("SHA-256", spkiBytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  /**
   * Tolerant decode of pasted public-key material: strips PEM armor + whitespace,
   * accepts base64 or base64url, with or without padding. Returns SPKI bytes.
   * Throws if the result is empty or not decodable.
   */
  static _decodeKeyMaterial(input) {
    let s = String(input)
      .replace(/-----BEGIN[^-]*-----/g, "")
      .replace(/-----END[^-]*-----/g, "")
      .replace(/\s+/g, "");
    if (s.length === 0) {
      throw new Error("empty");
    }
    return AutomationKeyRegistryService._b64urlDecode(s);
  }

  static _b64url(bytes) {
    let s = "";
    for (const b of bytes) {
      s += String.fromCharCode(b);
    }
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  /**
   * Decode base64 OR base64url, padded or not. (Tolerant, accepts both alphabets.)
   */
  static _b64urlDecode(s) {
    const std = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = std.length % 4 === 0 ? "" : "=".repeat(4 - (std.length % 4));
    const bin = atob(std + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
}

export default AutomationKeyRegistryService;
export { ALLOWED_ACTIONS };
