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

import GetActiveAccountService from "../account/getActiveAccountService";
import User from "../../model/user";
import PassphraseStorageService from "../session_storage/passphraseStorageService";
import GetOrFindResourcesService from "../resource/getOrFindResourcesService";
import ResourceTypeModel from "../../model/resourceType/resourceTypeModel";
import FindSecretService from "../secret/findSecretService";
import GetDecryptedUserPrivateKeyService from "../account/getDecryptedUserPrivateKeyService";
import DecryptAndParseResourceSecretService from "../secret/decryptAndParseResourceSecretService";
import WorkerService from "../worker/workerService";
import AutomationEditionService from "./automationEditionService";
import AutomationKeyRegistryService from "./automationKeyRegistryService";
import AutomationSignatureService from "./automationSignatureService";
import AutomationAuditService from "./automationAuditService";
import AutomationRateLimitService from "./automationRateLimitService";
import AutomationSessionService from "./automationSessionService";

/**
 * Automation API handler, the single source of truth for the automation messages
 * (`autofill_by_uuid`, `extension_status`).
 *
 * Transports terminate here (the relay, and the inert externally_connectable). The
 * transport difference lives only in the calling listener and the auth gate; the
 * resolve/fill action and the audit envelope are identical. The relay authenticates
 * each call with a per-request ECDSA P-256 signature (proof-of-possession); external
 * is inert.
 *
 * Gate ordering:
 *   edition, sender, signature (relay; before resolve so failures don't leak
 *           not_found vs origin_uri_mismatch), locked, resolve, tab,
 *           URI-match (resource.isSuggestion, parent-domain, anti-phishing),
 *           method, act, audit, reply
 *
 * Opacity invariant: no response field carries a credential, username, password,
 * or TOTP. The plaintext flows from this handler into the WebIntegration content-
 * script worker via a port message; it never returns to the caller.
 *
 * @since 5.13.0
 */

const SUPPORTED_METHODS = ["auto", "dom_fill"]; // basic_auth deferred; method_unsupported
const SUPPORTED_ENVELOPE_VERSIONS = [1]; // relay envelope `v`; clients pin one, server keeps old ones
const SUPPORTED_ACTIONS = ["extension_status", "autofill_by_uuid"];
// Upper bound on how long the autofill handler waits for the WebIntegration worker to
// confirm a fill. A real headless fill completes in well under a second; this only bounds
// a worker that never replies (stale styleguide build / listener not initialised) so the
// handler returns internal_error instead of hanging the relay round-trip.
const FILL_CONFIRM_TIMEOUT_MS = 4000;

class AutomationHandlerService {
  /**
   * Dispatch a message to its handler. Listeners (relay / external) call this.
   *
   * @param {object} message The parsed message payload.
   * @param {{
   *   transport: "relay"|"external",
   *   senderTabId?: number|null,
   *   senderOrigin?: string|null,
   *   senderExtensionId?: string|null,
   * }} context
   * @returns {Promise<object>} Response object per the handler response contract.
   */
  static async handle(message, context) {
    const baseResponse = {
      request_id: message?.request_id ?? null,
      transport: context.transport,
      ok: false,
    };
    if (!message || typeof message !== "object" || typeof message.type !== "string") {
      return AutomationHandlerService._reply(baseResponse, "unknown_message_type", message, context);
    }
    // Global SW-side rate limit, bounds total inbound work (incl. malformed floods)
    // before any handler runs. The per-key bucket is applied in _authGate, ahead of the
    // expensive signature verify. See AutomationRateLimitService.
    const globalRate = await AutomationRateLimitService.checkGlobal();
    if (!globalRate.ok) {
      return AutomationHandlerService._rateLimitReply(baseResponse, "global", message, context);
    }
    try {
      switch (message.type) {
        case "extension_status":
          return await AutomationHandlerService._statusHandler(message, context, baseResponse);
        case "autofill_by_uuid":
          return await AutomationHandlerService._autofillHandler(message, context, baseResponse);
        default:
          return AutomationHandlerService._reply(baseResponse, "unknown_message_type", message, context);
      }
    } catch (err) {
      // Unexpected fault, never leaks an exception payload to the caller.
      console.error("AutomationHandlerService:", err);
      return AutomationHandlerService._reply(baseResponse, "internal_error", message, context);
    }
  }

  // ---- handlers ----

  /**
   * Discovery call: works on community so callers can detect the configuration.
   * No edition gate.
   */
  static async _statusHandler(message, context, base) {
    // Discovery confirms a signed-in session exists, so over the (untrusted) relay it MUST
    // be signature-gated. The response itself is deliberately PII-free (no account/user
    // identifier, see the response builder below); the gate protects the act of probing,
    // not a secret in the reply. external is inert.
    const authReply = await AutomationHandlerService._authGate(message, context, base, "extension_status");
    if (authReply) {
      return authReply;
    }
    // Authenticated contact: start/continue this run's session so even a locked-state
    // status poll is grouped with the fills that follow it.
    await AutomationSessionService.touch();

    let apiClientOptions, edition, locked;
    try {
      // GetActiveAccountService.get() is the signed-in probe (throws → unauthorized below);
      // the account id is intentionally NOT echoed back (see the PII-free note on the response).
      await GetActiveAccountService.get();
      apiClientOptions = await User.getInstance().getApiClientOptions();
      edition = await AutomationEditionService.getEdition(apiClientOptions);
      locked = (await PassphraseStorageService.get()) === null;
    } catch {
      // Not signed in / extension not initialised, return a minimal response
      // without leaking error details.
      return AutomationHandlerService._reply(base, "unauthorized", message, context);
    }

    // Discovery response carries NO PII: it is deliberately free of any account
    // identifier. The signature window for extension_status is wide (clock-sync anchor,
    // see automationSignatureService), so a captured status envelope could be replayed
    // within that window. Keeping the response to public discovery data (version,
    // edition, locked-state, server clock) means such a replay discloses nothing
    // sensitive. The caller confirms identity, if it needs to, out of band, not from
    // this endpoint.
    const response = {
      ...base,
      ok: true,
      status: locked ? "locked" : "ok",
      version: browser.runtime.getManifest().version,
      edition,
      supported_methods: SUPPORTED_METHODS,
      supported_envelope_versions: SUPPORTED_ENVELOPE_VERSIONS,
      supported_actions: SUPPORTED_ACTIONS,
      // Clock-sync anchor: lets the caller measure its drift and correct the timestamp
      // it signs for autofill calls (which use a tight ±2-min window). Non-secret.
      server_time_ms: Date.now(),
    };
    await AutomationAuditService.append({
      event: "extension_status",
      transport: context.transport,
      origin: context.senderOrigin,
      uuid: null,
      tabId: null,
      status: response.status,
      methodUsed: null,
      requestId: message.request_id,
      keyId: context.verifiedKeyId ?? null,
      keyLabel: context.verifiedKeyLabel ?? null,
    });
    return response;
  }

  /**
   * The full gate chain for `autofill_by_uuid`.
   * dryRun=true skips decryption + fill but runs every other gate.
   */
  static async _autofillHandler(message, context, base) {
    // Resolve account + apiClientOptions; failure here is treated as `unauthorized`.
    let account, apiClientOptions;
    try {
      account = await GetActiveAccountService.get();
      apiClientOptions = await User.getInstance().getApiClientOptions();
    } catch {
      return AutomationHandlerService._reply(base, "unauthorized", message, context);
    }

    // 1. edition gate, outermost, cheapest to fail-fast on.
    const edition = await AutomationEditionService.getEdition(apiClientOptions);
    if (edition !== "pro") {
      return AutomationHandlerService._reply(base, "unsupported_edition", message, context);
    }

    // 2. sender / transport sanity.
    if (context.transport === "relay") {
      if (!context.senderOrigin || typeof context.senderTabId !== "number") {
        return AutomationHandlerService._reply(base, "origin_mismatch", message, context);
      }
    } else if (context.transport === "external") {
      if (!context.senderOrigin) {
        return AutomationHandlerService._reply(base, "origin_mismatch", message, context);
      }
    } else {
      return AutomationHandlerService._reply(base, "origin_mismatch", message, context);
    }

    // 3. auth gate, per-request signature for the relay (proof-of-possession). Runs
    //    BEFORE resource resolution so an unsigned caller never learns not_found vs
    //    origin_uri_mismatch. external is inert.
    const authReply = await AutomationHandlerService._authGate(message, context, base, "autofill_by_uuid");
    if (authReply) {
      return authReply;
    }
    // Authenticated contact: start/continue this run's session (attributes even a
    // locked-fill attempt to the run).
    await AutomationSessionService.touch();

    // 4. locked gate, PassphraseStorageService.get() returns null when locked.
    const passphrase = await PassphraseStorageService.get();
    if (passphrase === null) {
      return AutomationHandlerService._reply(base, "locked", message, context);
    }

    // 5. resource resolve by UUID. Resolve via GetOrFindResourcesService: local-storage
    //    fast path (decrypted metadata) with an API fallback that fetches + decrypts on a
    //    cache miss. Do NOT use ResourceModel.getById: it reads the local cache ONLY, and
    //    that cache is warmed solely by the popup / in-form UI, never by login. A headless
    //    automation session (no UI ever opened) would otherwise always miss and return
    //    not_found for a valid UUID. The on-miss decrypt sources the cached passphrase
    //    (PassphraseStorageService.getOrFail), which the step-4 locked gate above
    //    guarantees is present.
    const resourceUuid = message.uuid;
    if (typeof resourceUuid !== "string" || resourceUuid.length === 0) {
      return AutomationHandlerService._reply(base, "not_found", message, context);
    }
    let resource;
    try {
      const resources = await new GetOrFindResourcesService(account, apiClientOptions).getOrFindByIds([resourceUuid]);
      resource = resources.getFirstById(resourceUuid);
    } catch {
      // Invalid-UUID assertion, API error, or a resource whose metadata could not be
      // decrypted (filtered out) all collapse to not_found, no enumeration.
      return AutomationHandlerService._reply(base, "not_found", message, context);
    }
    if (!resource) {
      return AutomationHandlerService._reply(base, "not_found", message, context);
    }

    // 6. tab resolve.
    const tabId = AutomationHandlerService._resolveTabId(message, context);
    if (tabId === null) {
      return AutomationHandlerService._reply(base, "origin_mismatch", message, context);
    }
    let tab;
    try {
      tab = await browser.tabs.get(tabId);
    } catch {
      return AutomationHandlerService._reply(base, "origin_mismatch", message, context);
    }

    // 7. URI-match, reuse Passbolt's own suggestion matcher (resource.isSuggestion),
    //    the same logic the quick-access "Suggested" list uses. This is v4/v5-correct
    //    (reads metadata.uris via CanSuggestService), do NOT hand-roll host compares.
    if (typeof resource.isSuggestion !== "function" || !resource.isSuggestion(tab.url)) {
      return AutomationHandlerService._reply(base, "origin_uri_mismatch", message, context, {
        uuid: resourceUuid,
        tabId,
      });
    }

    // 8. method support.
    const requestedMethod = message.method || "auto";
    if (!SUPPORTED_METHODS.includes(requestedMethod)) {
      return AutomationHandlerService._reply(base, "method_unsupported", message, context, {
        uuid: resourceUuid,
        tabId,
      });
    }
    const methodUsed = "dom_fill"; // auto -> dom_fill; basic_auth ships in a later PR

    // 9. act, decrypt + emit fill to the WebIntegration worker on the target tab.
    let webIntegrationWorker;
    try {
      webIntegrationWorker = await WorkerService.get("WebIntegration", tabId);
    } catch {
      return AutomationHandlerService._reply(base, "method_unsupported", message, context, {
        uuid: resourceUuid,
        tabId,
      });
    }
    if (!webIntegrationWorker) {
      return AutomationHandlerService._reply(base, "method_unsupported", message, context, {
        uuid: resourceUuid,
        tabId,
      });
    }

    let filledCount;
    try {
      const secret = await new FindSecretService(account, apiClientOptions).findByResourceId(resourceUuid);
      const secretSchema = await new ResourceTypeModel(apiClientOptions).getSecretSchemaById(resource.resourceTypeId);
      const privateKey = await GetDecryptedUserPrivateKeyService.getKey(passphrase);
      const plaintextSecret = await DecryptAndParseResourceSecretService.decryptAndParse(
        secret,
        secretSchema,
        privateKey,
      );
      const credentials = {
        username: resource.metadata?.username || "",
        password: plaintextSecret?.password,
        totp: plaintextSecret?.totp,
      };
      // TOCTOU re-check before dispatching the credential. The tab could have navigated
      // between the step-7 URI-match and now. The window is small here (the passphrase is
      // already cached, so there is no multi-second human prompt to stall on, unlike
      // launchResourceController), but re-assert anyway: re-fetch the browser-verified tab URL
      // and refuse on mismatch, so the credential cannot land on a navigated-away origin.
      const recheckTab = await browser.tabs.get(tabId);
      if (typeof resource.isSuggestion !== "function" || !resource.isSuggestion(recheckTab.url)) {
        return AutomationHandlerService._reply(base, "origin_uri_mismatch", message, context, {
          uuid: resourceUuid,
          tabId,
        });
      }
      // The plaintext flows ONLY into the content-script worker. The caller
      // sees the status response below; the credentials never return.
      // Automation uses the HEADLESS fill: the in-form handler fills the
      // auto-detected fields directly. The attended "fill-credentials" path needs a
      // human in-form click anchor (lastCallToActionFieldClicked) that automation never sets.
      //
      // REQUEST (not fire-and-forget emit): we AWAIT the WebIntegration worker's
      // confirmation of how many fields it actually wrote, so the status below reflects a
      // real DOM fill, not merely a successful emit. port.request rejects if the port is
      // torn down (e.g. a navigation between the gate and the fill, the "disconnected port"
      // case), and the timeout guards a worker that never replies (a stale styleguide
      // build without the responder, or a listener not yet initialised). Either failure
      // collapses to internal_error; we never report a fill we could not confirm.
      const fillResult = await AutomationHandlerService._requestFill(webIntegrationWorker.port, credentials);
      filledCount = Number.isInteger(fillResult?.filledCount) ? fillResult.filledCount : 0;
    } catch (err) {
      console.error("AutomationHandlerService autofill act:", err);
      return AutomationHandlerService._reply(base, "internal_error", message, context, {
        uuid: resourceUuid,
        tabId,
        methodUsed,
      });
    }

    // Honest status: the URI-match gate (step 7) proved the tab matches the resource, but a
    // matching tab can still carry no fillable form (e.g. the caller posted the envelope into
    // a page that has no detected login fields). filledCount === 0 means "matched page,
    // nothing to fill"; surface it as a distinct, catchable `filled_none` rather than a false
    // `ok`/filled. This is NOT a vault-enumeration leak: the caller already proved (via the
    // passed URI-match gate) that it owns a resource matching this tab.
    if (filledCount === 0) {
      // Page-facing status `filled_none` maps to the audit reason `no_fillable_fields`.
      return AutomationHandlerService._reply(base, "filled_none", message, context, {
        uuid: resourceUuid,
        tabId,
        methodUsed,
        authReason: "no_fillable_fields",
      });
    }

    const submitted = false; // submit_after_fill not implemented in A2; explicit submit is the caller's job
    const response = {
      ...base,
      ok: true,
      status: "ok",
      method_used: methodUsed,
      submitted,
      filled_count: filledCount, // non-secret: count of fields written, lets the caller verify the fill landed
    };
    await AutomationAuditService.append({
      event: "autofill_by_uuid",
      transport: context.transport,
      origin: context.senderOrigin,
      uuid: resourceUuid,
      tabId,
      status: "ok",
      methodUsed,
      requestId: message.request_id,
      keyId: context.verifiedKeyId ?? null,
      keyLabel: context.verifiedKeyLabel ?? null,
    });
    return response;
  }

  /**
   * Request a headless fill from the WebIntegration content-script worker and await its
   * confirmation ({ filledCount }). port.request() rejects on port disconnect but has no
   * timeout of its own, so a worker that never replies (stale build / uninitialised
   * listener) would hang the handler; the Promise.race timeout bounds that. Rejection or
   * timeout is handled by the caller (→ internal_error).
   *
   * @param {object} port The WebIntegration worker's SW-side port (has request()).
   * @param {{username:string, password:*, totp:*}} credentials
   * @returns {Promise<{filledCount:number}>}
   */
  static _requestFill(port, credentials) {
    let timer;
    const timeout = new Promise((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error("fill_confirm_timeout")), FILL_CONFIRM_TIMEOUT_MS);
    });
    return Promise.race([
      port.request("passbolt.web-integration.autofill-credentials", credentials),
      timeout,
    ]).finally(() => clearTimeout(timer));
  }

  // ---- helpers ----

  /**
   * Resolve the target tab id from message + context.
   * - relay: the login tab IS the sender; a caller-supplied tab_id is ignored.
   * - external: message.tab_id is REQUIRED, sender is a relay page, not the form.
   *
   * @returns {number|null}
   */
  static _resolveTabId(message, context) {
    // Relay first and exclusively: the login tab IS the sender; a caller-supplied
    // tab_id must NOT be able to redirect the fill to another tab.
    if (context.transport === "relay") {
      return typeof context.senderTabId === "number" ? context.senderTabId : null;
    }
    if (typeof message.tab_id === "number") {
      return message.tab_id;
    }
    return null;
  }

  /**
   * Auth gate. Returns a reply object if the call is DENIED, or null if allowed.
   * - relay: verify the per-request ECDSA P-256 signature (proof-of-possession).
   *   Every failure collapses to page-facing `unauthorized`; the granular reason
   *   goes to the audit log only (no key-id / replay enumeration). The signed
   *   `action` must match the message being processed.
   * - external / unknown: inert in v1, fail closed.
   *
   * @returns {Promise<object|null>}
   */
  static async _authGate(message, context, base, expectedAction) {
    if (context.transport === "relay") {
      const envelope = context.signatureEnvelope;
      if (!envelope || envelope.action !== expectedAction) {
        return AutomationHandlerService._reply(base, "unauthorized", message, context, {
          authReason: "malformed_request",
        });
      }
      // Per-key rate limit, BEFORE the expensive ECDSA verify, so an enrolled-but-hostile
      // (or replayed) key cannot pin the worker doing crypto. key_id is a cheap shape check here.
      const keyId = typeof envelope.key_id === "string" ? envelope.key_id : null;
      const keyRate = await AutomationRateLimitService.checkKey(keyId);
      if (!keyRate.ok) {
        return AutomationHandlerService._rateLimitReply(base, "key", message, context);
      }
      const sig = await AutomationSignatureService.verify(envelope);
      if (!sig.ok) {
        return AutomationHandlerService._reply(base, "unauthorized", message, context, { authReason: sig.reason });
      }
      // Per-key capability scope (least privilege): an enrolled key may be limited to a
      // subset of actions at enrollment (default = all; legacy keys with no scope = all).
      // A call for an action the key is not scoped to collapses to the SAME page-facing
      // `unauthorized` as any other auth failure (no enumeration); the granular reason is
      // audit-only. The check runs AFTER verify so an unsigned caller never learns scope.
      if (!AutomationKeyRegistryService.recordAllowsAction(sig.keyRecord, expectedAction)) {
        // Attribute the denial to the (verified) key in the audit log.
        context.verifiedKeyId = sig.keyRecord?.id ?? null;
        context.verifiedKeyLabel = sig.keyRecord?.label ?? null;
        return AutomationHandlerService._reply(base, "unauthorized", message, context, {
          authReason: "action_not_permitted",
        });
      }
      // Stash the VERIFIED source identity so every audit record for this request can
      // attribute it to the enrolled key (automation source), see _reply / the success appends.
      context.verifiedKeyId = sig.keyRecord?.id ?? null;
      context.verifiedKeyLabel = sig.keyRecord?.label ?? null;
      return null;
    }
    // external (inert, no signed-envelope arm built in v1) or unknown transport.
    return AutomationHandlerService._reply(base, "unauthorized", message, context, {
      authReason: "transport_disabled",
    });
  }

  /**
   * Reply for a rate-limit denial. Unlike _reply, this does NOT write one audit record
   * per denied message: denials are audited in AGGREGATE (at most one record per window,
   * carrying the suppressed count), so a flood cannot churn the audit log and evict real
   * history. The granular `rate_limited_<scope>_xN` reason is audit-only.
   * @param {object} base
   * @param {"global"|"key"} scope
   */
  static async _rateLimitReply(base, scope, message, context) {
    const response = { ...base, ok: false, status: "rate_limited" };
    const note = await AutomationRateLimitService.noteDenial(scope);
    if (note.audit) {
      await AutomationAuditService.append({
        event: message?.type || "unknown",
        transport: context.transport,
        origin: context.senderOrigin,
        uuid: null,
        tabId: null,
        status: "rate_limited",
        methodUsed: null,
        requestId: message?.request_id ?? null,
        authReason: `rate_limited_${scope}_x${note.count}`,
        keyId: context.verifiedKeyId ?? null,
        keyLabel: context.verifiedKeyLabel ?? null,
      });
    }
    return response;
  }

  /**
   * Build the reply object + write the audit record, in one place, so every error
   * path produces both atomically (no audit gap on a failed handler).
   */
  static async _reply(base, status, message, context, extra = {}) {
    // authReason is audit-only, it must NEVER reach the response body (opacity).
    const { authReason, ...responseExtra } = extra;
    const response = { ...base, ok: status === "ok", status, ...responseExtra };
    await AutomationAuditService.append({
      event: message?.type || "unknown",
      transport: context.transport,
      origin: context.senderOrigin,
      uuid: extra.uuid ?? null,
      tabId: extra.tabId ?? null,
      status,
      methodUsed: extra.methodUsed ?? null,
      requestId: message?.request_id ?? null,
      authReason: authReason ?? null,
      keyId: context.verifiedKeyId ?? null,
      keyLabel: context.verifiedKeyLabel ?? null,
    });
    return response;
  }
}

export default AutomationHandlerService;
