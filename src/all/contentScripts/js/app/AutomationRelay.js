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

import {
  PAGE_CHANNEL,
  PROTOCOL_VERSION,
  SW_RELAY_MARKER,
  RELAY_ACTIONS,
} from "../../../background_page/service/automation/relayConstants";

/**
 * Automation relay, the window-message bridge for the automation one-tab model.
 *
 * The automation client uses an injected main-world script (a browser-automation
 * driver) that posts a SIGNED envelope via window.postMessage. This module runs in the
 * Passbolt content-script ISOLATED world (already injected on login pages) and
 * forwards a validated envelope to the SW handler over native chrome.runtime
 * messaging (sender.id === chrome.runtime.id), then posts the status-only reply back.
 *
 * SECURITY MODEL, the page is UNTRUSTED. The `event.source === window` and
 * `event.origin === location.origin` checks are anti-noise (reject iframes / other
 * windows / cross-origin posts); the TRUST BOUNDARY is the per-request ECDSA P-256
 * SIGNATURE verified in the SW. Do NOT relax the SW signature gate on the strength
 * of these checks. The relay forwards by EXPLICIT field extraction (never a spread
 * of event.data) and never injects script/HTML into the page. Nothing but the
 * status enum (+ non-secret discovery fields) ever crosses back to the page.
 *
 * The listener is registered ONLY when at least one automation key is enrolled
 * (and only in the top frame), so it is inert on every site for users who have not
 * opted in. Pro/edition gating + the actual fill all happen in the SW handler.
 *
 * The SW-side relay transport exists only on Chrome MV3; on MV2/Firefox/Safari no
 * automation listener is registered, so the relay degrades to an error reply by design.
 *
 * @since 5.13.0
 */

const KEYS_STORAGE_KEY = "automationKeys";
const MAX_NONCE_LEN = 64;
const MAX_KEY_ID_LEN = 128;
const MAX_SIGNATURE_LEN = 512;
const MAX_RESOURCE_ID_LEN = 64;

// Per-page token bucket, drops floods before the SW/crypto hop. Legitimate automation
// calls are low-rate and never hit it.
const THROTTLE_CAPACITY = 30;
const THROTTLE_REFILL_MS = 1000;

// Handler status -> page-facing enum, applied at this boundary only (the SW keeps its
// own taxonomy). not_found and origin_uri_mismatch COLLAPSE to not_found (no vault
// enumeration); transport-sanity failures collapse to unauthorized.
const AUTOFILL_STATUS_MAP = {
  ok: "filled",
  filled: "filled",
  // filled_none: the tab matched the resource URI but carried no fillable form (the handler
  // confirmed zero fields written). Distinct + catchable so the caller can tell "matched
  // page, nothing to fill" from a true fill. NOT an enumeration leak, the URI-match gate
  // has already passed, so the caller proved it owns a matching resource.
  filled_none: "filled_none",
  locked: "locked",
  unsupported_edition: "unsupported_edition",
  not_found: "not_found",
  origin_uri_mismatch: "not_found",
  unauthorized: "unauthorized",
  origin_mismatch: "unauthorized",
};
const STATUS_STATUS_MAP = { ok: "ok", locked: "locked", unauthorized: "unauthorized" };

let registered = false;
let tokens = THROTTLE_CAPACITY;
let lastRefill = Date.now();

function takeToken() {
  const now = Date.now();
  const refill = Math.floor((now - lastRefill) / THROTTLE_REFILL_MS);
  if (refill > 0) {
    tokens = Math.min(THROTTLE_CAPACITY, tokens + refill);
    lastRefill = now;
  }
  if (tokens <= 0) {
    return false;
  }
  tokens -= 1;
  return true;
}

function isValidEnvelope(data) {
  if (typeof data !== "object" || data === null) {
    return false;
  }
  if (data.channel !== PAGE_CHANNEL || data.v !== PROTOCOL_VERSION) {
    return false;
  }
  if (!RELAY_ACTIONS.includes(data.action)) {
    return false;
  }
  if (typeof data.nonce !== "string" || data.nonce.length === 0 || data.nonce.length > MAX_NONCE_LEN) {
    return false;
  }
  if (typeof data.key_id !== "string" || data.key_id.length === 0 || data.key_id.length > MAX_KEY_ID_LEN) {
    return false;
  }
  if (typeof data.signature !== "string" || data.signature.length === 0 || data.signature.length > MAX_SIGNATURE_LEN) {
    return false;
  }
  if (typeof data.timestamp !== "number" || !Number.isFinite(data.timestamp)) {
    return false;
  }
  if (data.action === "autofill_by_uuid") {
    if (
      typeof data.resource_id !== "string" ||
      data.resource_id.length === 0 ||
      data.resource_id.length > MAX_RESOURCE_ID_LEN
    ) {
      return false;
    }
  } else if (data.resource_id !== undefined && typeof data.resource_id !== "string") {
    return false;
  }
  return true;
}

function postReply(nonce, action, response) {
  const reply = { channel: PAGE_CHANNEL, v: PROTOCOL_VERSION, nonce, status: "error" };
  if (action === "extension_status") {
    const status = STATUS_STATUS_MAP[response?.status] || "error";
    reply.status = status;
    if (status === "ok" || status === "locked") {
      if (typeof response.edition === "string") {
        reply.edition = response.edition;
      }
      if (typeof response.version === "string") {
        reply.version = response.version;
      }
      if (Array.isArray(response.supported_methods)) {
        reply.supported_methods = response.supported_methods;
      }
      if (Array.isArray(response.supported_envelope_versions)) {
        reply.supported_envelope_versions = response.supported_envelope_versions;
      }
      if (typeof response.server_time_ms === "number") {
        reply.server_time_ms = response.server_time_ms;
      }
      if (Array.isArray(response.supported_actions)) {
        reply.supported_actions = response.supported_actions;
      }
      reply.locked = status === "locked";
    }
  } else {
    reply.status = AUTOFILL_STATUS_MAP[response?.status] || "error";
    // On a confirmed fill, forward the non-secret outcome fields the caller needs to verify
    // the fill (method used, whether it was submitted, and the count of fields written).
    // None of these carry a credential. Only on "filled", other statuses are status-only.
    if (reply.status === "filled") {
      if (typeof response.method_used === "string") {
        reply.method_used = response.method_used;
      }
      if (typeof response.submitted === "boolean") {
        reply.submitted = response.submitted;
      }
      if (Number.isInteger(response.filled_count)) {
        reply.filled_count = response.filled_count;
      }
    }
  }
  window.postMessage(reply, window.location.origin);
}

function handleWindowMessage(event) {
  // Anti-noise guards (NOT the trust boundary, the SW signature is). Reject messages that
  // are not same-window same-origin (iframes, other windows, cross-origin posts).
  if (event.source !== window || event.origin !== window.location.origin) {
    // Diagnostic only (console.debug, off by default): surface an envelope-shaped message
    // dropped HERE, e.g. one posted from an injected execution context (a browser-automation
    // driver) whose event.source/event.origin differ from a page main-world post. Gated on the
    // channel tag so unrelated cross-origin/iframe noise is not logged. Logs only
    // non-secret routing metadata. Drop behaviour and trust boundary are unchanged.
    if (event.data && typeof event.data === "object" && event.data.channel === PAGE_CHANNEL) {
      console.debug(
        `[passbolt automation] relay dropped message: source/origin guard ` +
          `(event.origin=${event.origin}, expected=${window.location.origin}, sourceIsWindow=${event.source === window})`,
      );
    }
    return;
  }
  const data = event.data;
  if (!isValidEnvelope(data)) {
    // Diagnostic only (console.debug, off by default): surface an envelope-shaped message
    // that was dropped, so a channel/version mismatch, the #1 cross-version pairing
    // failure, is visible instead of silent. Gated on a string `channel` so unrelated
    // page postMessages don't spam the console. Logs ONLY non-secret routing metadata
    // (channel/version/action); never the nonce or signature. This does not change the
    // drop behaviour or the trust boundary (the SW signature remains the gate).
    if (data && typeof data === "object" && typeof data.channel === "string") {
      if (data.channel !== PAGE_CHANNEL) {
        console.debug(`[passbolt automation] relay dropped message: channel "${data.channel}" != "${PAGE_CHANNEL}"`);
      } else if (data.v !== PROTOCOL_VERSION) {
        console.debug(`[passbolt automation] relay dropped message: protocol v=${data.v} != ${PROTOCOL_VERSION}`);
      } else {
        console.debug(`[passbolt automation] relay dropped message: invalid envelope shape (action=${data.action})`);
      }
    }
    return;
  }
  if (!takeToken()) {
    console.debug("[passbolt automation] relay dropped message: page-side rate limit");
    return; // throttled flood; drop before the SW/crypto hop
  }

  const action = data.action;
  const nonce = data.nonce;
  const resourceId = action === "autofill_by_uuid" ? data.resource_id : "";
  // Explicit extraction, never spread page-controlled data.
  const envelope = {
    channel: PAGE_CHANNEL,
    v: PROTOCOL_VERSION,
    action,
    resource_id: resourceId,
    key_id: data.key_id,
    nonce,
    timestamp: data.timestamp,
    signature: data.signature,
  };
  const swMessage = {
    type: action, // handler dispatches on type; equals the signed action
    _relay: true,
    _relayChannel: SW_RELAY_MARKER,
    request_id: nonce,
    uuid: resourceId,
    method: "auto",
    envelope,
  };

  try {
    // NATIVE chrome.runtime.sendMessage (not the webextension-polyfill), the polyfill
    // drops responses to a native sender. lastError must be read first.
    chrome.runtime.sendMessage(swMessage, (response) => {
      if (chrome.runtime.lastError || !response) {
        postReply(nonce, action, { status: "error" });
        return;
      }
      postReply(nonce, action, response);
    });
  } catch {
    postReply(nonce, action, { status: "error" });
  }
}

function register() {
  if (registered || window.top !== window) {
    return;
  }
  registered = true;
  window.addEventListener("message", handleWindowMessage, false);
}

function hasEnrolledKey(records) {
  return Array.isArray(records) && records.some((r) => r && r.revoked !== true);
}

/**
 * Register the relay listener, only in the top frame and only once at least one
 * automation key is enrolled. Also activates lazily if a key is enrolled while the
 * page is open (no reload needed). Idempotent.
 *
 * @returns {Promise<void>}
 */
export async function initAutomationRelay() {
  if (window.top !== window) {
    return;
  }
  try {
    const got = await chrome.storage.local.get(KEYS_STORAGE_KEY);
    if (hasEnrolledKey(got?.[KEYS_STORAGE_KEY]?.records)) {
      register();
    }
  } catch {
    // storage unavailable, stay inert.
  }
  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== "local" || !changes[KEYS_STORAGE_KEY]) {
        return;
      }
      if (hasEnrolledKey(changes[KEYS_STORAGE_KEY].newValue?.records)) {
        register();
      }
    });
  } catch {
    // no storage change events, init-time check still applies.
  }
}

export const __test__ = { handleWindowMessage, isValidEnvelope, postReply, takeToken, register };
