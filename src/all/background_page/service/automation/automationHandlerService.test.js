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

jest.mock("../account/getActiveAccountService", () => ({ __esModule: true, default: { get: jest.fn() } }));
jest.mock("../../model/user", () => ({ __esModule: true, default: { getInstance: jest.fn() } }));
jest.mock("../session_storage/passphraseStorageService", () => ({
  __esModule: true,
  default: { get: jest.fn(), set: jest.fn(), flush: jest.fn() },
}));
jest.mock("../resource/getOrFindResourcesService", () => ({ __esModule: true, default: jest.fn() }));
jest.mock("../../model/resourceType/resourceTypeModel", () => ({ __esModule: true, default: jest.fn() }));
jest.mock("../secret/findSecretService", () => ({ __esModule: true, default: jest.fn() }));
jest.mock("../account/getDecryptedUserPrivateKeyService", () => ({ __esModule: true, default: { getKey: jest.fn() } }));
jest.mock("../secret/decryptAndParseResourceSecretService", () => ({
  __esModule: true,
  default: { decryptAndParse: jest.fn() },
}));
jest.mock("../worker/workerService", () => ({ __esModule: true, default: { get: jest.fn() } }));
jest.mock("./automationEditionService", () => ({ __esModule: true, default: { getEdition: jest.fn() } }));
jest.mock("./automationSessionService", () => {
  const session = { id: "sess-test", startedAt: "2026-06-08T00:00:00Z", lastSeenAt: "2026-06-08T00:00:00Z" };
  return {
    __esModule: true,
    default: {
      current: jest.fn().mockResolvedValue(session),
      touch: jest.fn().mockResolvedValue(session),
      clear: jest.fn().mockResolvedValue(undefined),
    },
  };
});
jest.mock("./automationSignatureService", () => ({ __esModule: true, default: { verify: jest.fn() } }));

import AutomationHandlerService from "./automationHandlerService";
import GetActiveAccountService from "../account/getActiveAccountService";
import User from "../../model/user";
import PassphraseStorageService from "../session_storage/passphraseStorageService";
import AutomationEditionService from "./automationEditionService";
import GetOrFindResourcesService from "../resource/getOrFindResourcesService";
import WorkerService from "../worker/workerService";
import FindSecretService from "../secret/findSecretService";
import ResourceTypeModel from "../../model/resourceType/resourceTypeModel";
import GetDecryptedUserPrivateKeyService from "../account/getDecryptedUserPrivateKeyService";
import DecryptAndParseResourceSecretService from "../secret/decryptAndParseResourceSecretService";
import AutomationSignatureService from "./automationSignatureService";
import AutomationAuditService from "./automationAuditService";

function relayContext(overrides = {}) {
  return {
    transport: "relay",
    senderTabId: 42,
    senderOrigin: "https://login.example.com",
    senderExtensionId: "ext",
    signatureEnvelope: {
      action: "autofill_by_uuid",
      resource_id: "r",
      key_id: "k",
      nonce: "n",
      timestamp: 1,
      signature: "s",
    },
    ...overrides,
  };
}

describe("AutomationHandlerService (relay auth + opacity)", () => {
  beforeEach(async () => {
    await browser.storage.local.clear();
    GetActiveAccountService.get.mockReset().mockResolvedValue({ userId: "user-1" });
    User.getInstance.mockReset().mockReturnValue({ getApiClientOptions: jest.fn().mockResolvedValue({}) });
    AutomationEditionService.getEdition.mockReset().mockResolvedValue("pro");
    PassphraseStorageService.get.mockReset().mockResolvedValue("passphrase"); // unlocked
    AutomationSignatureService.verify.mockReset();
    // Default: resolve finds nothing (empty collection). Tests reaching the resolve step
    // override getFirstById as needed.
    GetOrFindResourcesService.mockReset().mockImplementation(() => ({
      getOrFindByIds: jest.fn().mockResolvedValue({ getFirstById: () => undefined }),
    }));
  });

  it("ignores tab_id on the relay transport (fills the sender tab)", () => {
    expect(AutomationHandlerService._resolveTabId({ tab_id: 999 }, { transport: "relay", senderTabId: 42 })).toBe(42);
    expect(AutomationHandlerService._resolveTabId({ tab_id: 999 }, { transport: "external", senderTabId: 7 })).toBe(999);
  });

  it("rejects a relay autofill with a bad signature and keeps the reason OUT of the reply", async () => {
    AutomationSignatureService.verify.mockResolvedValue({ ok: false, reason: "signature_failed" });
    const message = { type: "autofill_by_uuid", uuid: "r", request_id: "n" };
    const response = await AutomationHandlerService.handle(message, relayContext());
    expect(response.status).toBe("unauthorized");
    expect(response.ok).toBe(false);
    expect(JSON.stringify(response)).not.toContain("signature_failed");
    expect("authReason" in response).toBe(false);
    // but the audit log DID capture the granular reason
    const audit = await AutomationAuditService.list();
    expect(audit[audit.length - 1].authReason).toBe("signature_failed");
  });

  it("collapses every signature reason to unauthorized (no enumeration)", async () => {
    for (const reason of [
      "key_not_enrolled",
      "key_revoked",
      "nonce_replayed",
      "timestamp_expired",
      "malformed_request",
    ]) {
      AutomationSignatureService.verify.mockResolvedValue({ ok: false, reason });
      const response = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
      expect(response.status).toBe("unauthorized");
    }
  });

  it("passes a valid relay signature through to the locked gate", async () => {
    AutomationSignatureService.verify.mockResolvedValue({ ok: true, keyRecord: { id: "k" } });
    PassphraseStorageService.get.mockResolvedValue(null); // locked → gate stops here, proving auth passed
    const response = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(AutomationSignatureService.verify).toHaveBeenCalled();
    expect(response.status).toBe("locked");
  });

  it("signature-gates extension_status over the relay", async () => {
    AutomationSignatureService.verify.mockResolvedValue({ ok: false, reason: "signature_failed" });
    const env = { action: "extension_status", resource_id: "", key_id: "k", nonce: "n", timestamp: 1, signature: "s" };
    const response = await AutomationHandlerService.handle(
      { type: "extension_status" },
      relayContext({ signatureEnvelope: env }),
    );
    expect(response.status).toBe("unauthorized");
    expect(response.principal).toBeUndefined();
    expect(response.version).toBeUndefined();
  });

  it("returns discovery fields for a valid extension_status (clock-sync + version negotiation)", async () => {
    AutomationSignatureService.verify.mockResolvedValue({ ok: true, keyRecord: { id: "k" } });
    const env = { action: "extension_status", resource_id: "", key_id: "k", nonce: "n", timestamp: 1, signature: "s" };
    const response = await AutomationHandlerService.handle(
      { type: "extension_status" },
      relayContext({ signatureEnvelope: env }),
    );
    expect(response.edition).toBe("pro");
    expect(response.supported_envelope_versions).toEqual([1]);
    expect(typeof response.server_time_ms).toBe("number");
  });

  it("attributes an audited event to the verified source key and the current session", async () => {
    AutomationSignatureService.verify.mockResolvedValue({ ok: true, keyRecord: { id: "k", label: "Automation prod" } });
    const env = { action: "extension_status", resource_id: "", key_id: "k", nonce: "n", timestamp: 1, signature: "s" };
    await AutomationHandlerService.handle({ type: "extension_status" }, relayContext({ signatureEnvelope: env }));
    const audit = await AutomationAuditService.list();
    const last = audit[audit.length - 1];
    expect(last.keyId).toBe("k"); // verified enrolled key (automation source)
    expect(last.keyLabel).toBe("Automation prod");
    expect(last.sessionId).toBe("sess-test"); // stamped from AutomationSessionService.current()
  });

  it("fails closed on the inert external transport (no signature arm in v1)", async () => {
    const response = await AutomationHandlerService.handle(
      { type: "autofill_by_uuid", uuid: "r" },
      { transport: "external", senderOrigin: "https://x.example", senderExtensionId: null },
    );
    expect(response.status).toBe("unauthorized");
    const audit = await AutomationAuditService.list();
    expect(audit[audit.length - 1].authReason).toBe("transport_disabled");
  });

  it("requires the signed action to match the message", async () => {
    // envelope claims extension_status, but the message is an autofill → reject pre-verify
    const response = await AutomationHandlerService.handle(
      { type: "autofill_by_uuid", uuid: "r" },
      relayContext({
        signatureEnvelope: {
          action: "extension_status",
          resource_id: "",
          key_id: "k",
          nonce: "n",
          timestamp: 1,
          signature: "s",
        },
      }),
    );
    expect(response.status).toBe("unauthorized");
    expect(AutomationSignatureService.verify).not.toHaveBeenCalled();
  });

  it("enforces per-key action scope: a key not scoped for autofill -> unauthorized (reason audited only)", async () => {
    // The verified key is scoped to status-only; an autofill call must be refused AFTER verify,
    // collapsing to unauthorized with an audit-only reason (no scope enumeration to the caller).
    AutomationSignatureService.verify.mockResolvedValue({
      ok: true,
      keyRecord: { id: "k", label: "status-only", actions: ["extension_status"] },
    });
    const response = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(response.status).toBe("unauthorized");
    expect("authReason" in response).toBe(false);
    const audit = await AutomationAuditService.list();
    expect(audit[audit.length - 1].authReason).toBe("action_not_permitted");
    expect(audit[audit.length - 1].keyId).toBe("k"); // denial still attributed to the key
  });

  it("allows an action a key IS scoped for (scope check passes through to the next gate)", async () => {
    AutomationSignatureService.verify.mockResolvedValue({
      ok: true,
      keyRecord: { id: "k", actions: ["autofill_by_uuid"] },
    });
    PassphraseStorageService.get.mockResolvedValue(null); // locked → gate stops here, proving scope passed
    const response = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(response.status).toBe("locked");
  });

  it("resolves by UUID via the API-backed GetOrFindResourcesService, not the local-only cache", async () => {
    // Regression guard for the headless cold-cache bug: ResourceModel.getById read the
    // local cache only (warmed by the UI, never by login), so a headless autofill always
    // missed. Resolution must route through getOrFindByIds (API fallback + decrypt).
    AutomationSignatureService.verify.mockResolvedValue({ ok: true, keyRecord: { id: "k" } });
    const getOrFindByIds = jest.fn().mockResolvedValue({ getFirstById: () => undefined });
    GetOrFindResourcesService.mockImplementation(() => ({ getOrFindByIds }));
    const response = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(getOrFindByIds).toHaveBeenCalledWith(["r"]);
    expect(response.status).toBe("not_found"); // resolver miss → not_found
  });

  it("collapses a resolver error to not_found (invalid uuid / API error / undecryptable metadata)", async () => {
    AutomationSignatureService.verify.mockResolvedValue({ ok: true, keyRecord: { id: "k" } });
    GetOrFindResourcesService.mockImplementation(() => ({
      getOrFindByIds: jest.fn().mockRejectedValue(new Error("invalid uuid")),
    }));
    const response = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(response.status).toBe("not_found");
  });

  it("advances past resource-resolve when the UUID resolves (reaches the URI-match gate)", async () => {
    // A resolvable resource must NOT return not_found; with a non-matching URI it falls through
    // to origin_uri_mismatch, proving getFirstById's hit is consumed and resolve was passed.
    AutomationSignatureService.verify.mockResolvedValue({ ok: true, keyRecord: { id: "k" } });
    const resource = { isSuggestion: () => false, resourceTypeId: "rt", metadata: { username: "u" } };
    GetOrFindResourcesService.mockImplementation(() => ({
      getOrFindByIds: jest.fn().mockResolvedValue({ getFirstById: () => resource }),
    }));
    browser.tabs.get = jest.fn().mockResolvedValue({ id: 42, url: "https://other.example/login" });
    const response = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(response.status).toBe("origin_uri_mismatch");
    expect(response.status).not.toBe("not_found");
  });

  it("extension_status carries NO account/user identifier (PII-free invariant)", async () => {
    // Pin the opacity invariant the docstring promises: even with a populated account, the
    // discovery response must leak no user/account id (a wide replay window is only safe
    // because this response is PII-free).
    AutomationSignatureService.verify.mockResolvedValue({ ok: true, keyRecord: { id: "k" } });
    GetActiveAccountService.get.mockResolvedValue({ userId: "user-secret-123", accountId: "acct-secret-456" });
    const env = { action: "extension_status", resource_id: "", key_id: "k", nonce: "n", timestamp: 1, signature: "s" };
    const res = await AutomationHandlerService.handle(
      { type: "extension_status" },
      relayContext({ signatureEnvelope: env }),
    );
    expect(res.status).toBe("ok");
    const serialized = JSON.stringify(res);
    expect(serialized).not.toContain("user-secret-123");
    expect(serialized).not.toContain("acct-secret-456");
    expect(res.user_id).toBeUndefined();
    expect(res.account_id).toBeUndefined();
    expect(res.principal).toBeUndefined();
  });
});

describe("AutomationHandlerService autofill act-path (fill confirmation + honest status)", () => {
  let requestFill;

  beforeEach(async () => {
    await browser.storage.local.clear();
    GetActiveAccountService.get.mockReset().mockResolvedValue({ userId: "user-1" });
    User.getInstance.mockReset().mockReturnValue({ getApiClientOptions: jest.fn().mockResolvedValue({}) });
    AutomationEditionService.getEdition.mockReset().mockResolvedValue("pro");
    PassphraseStorageService.get.mockReset().mockResolvedValue("passphrase"); // unlocked
    AutomationSignatureService.verify.mockReset().mockResolvedValue({ ok: true, keyRecord: { id: "k" } });
    // A resolvable resource whose stored URI MATCHES the target tab → passes the URI-match gate
    // (the gate that, before this, was the deepest assertion, the entire act block was untested).
    const resource = { isSuggestion: () => true, resourceTypeId: "rt", metadata: { username: "user@example.com" } };
    GetOrFindResourcesService.mockReset().mockImplementation(() => ({
      getOrFindByIds: jest.fn().mockResolvedValue({ getFirstById: () => resource }),
    }));
    browser.tabs.get = jest.fn().mockResolvedValue({ id: 42, url: "https://app.example.com/login" });
    // Decrypt chain.
    FindSecretService.mockReset().mockImplementation(() => ({ findByResourceId: jest.fn().mockResolvedValue({}) }));
    ResourceTypeModel.mockReset().mockImplementation(() => ({ getSecretSchemaById: jest.fn().mockResolvedValue({}) }));
    GetDecryptedUserPrivateKeyService.getKey.mockReset().mockResolvedValue("privkey");
    DecryptAndParseResourceSecretService.decryptAndParse
      .mockReset()
      .mockResolvedValue({ password: "s3cret-pw", totp: null });
    // WebIntegration worker whose SW-side port answers the fill request with a field count.
    requestFill = jest.fn().mockResolvedValue({ filledCount: 2 });
    WorkerService.get.mockReset().mockResolvedValue({ port: { request: requestFill } });
  });

  const lastAuditStatus = async () => {
    const a = await AutomationAuditService.list();
    return a[a.length - 1]?.status;
  };

  it("(a) a confirmed fill (filledCount>0) -> ok/filled with filled_count; emits the decrypted credentials only to the worker", async () => {
    const res = await AutomationHandlerService.handle(
      { type: "autofill_by_uuid", uuid: "r", request_id: "n" },
      relayContext(),
    );
    expect(requestFill).toHaveBeenCalledWith("passbolt.web-integration.autofill-credentials", {
      username: "user@example.com",
      password: "s3cret-pw",
      totp: null,
    });
    expect(res).toMatchObject({ ok: true, status: "ok", method_used: "dom_fill", submitted: false, filled_count: 2 });
    // opacity: the credential never crosses back to the caller
    expect(JSON.stringify(res)).not.toContain("s3cret-pw");
    expect(await lastAuditStatus()).toBe("ok");
  });

  it("(b) a matched tab with no fillable form (filledCount===0) -> filled_none, NOT a false 'filled'", async () => {
    requestFill.mockResolvedValue({ filledCount: 0 });
    const res = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(res.ok).toBe(false);
    expect(res.status).toBe("filled_none"); // canonical page-facing token a calling client can map
    expect(res.filled_count).toBeUndefined();
    expect("authReason" in res).toBe(false); // audit-only reason never reaches the response (opacity)
    const audit = await AutomationAuditService.list();
    expect(audit[audit.length - 1].status).toBe("filled_none"); // honest audit, not "ok"
    expect(audit[audit.length - 1].authReason).toBe("no_fillable_fields"); // audit reason
  });

  it("(b2) a missing/garbage fill reply is treated as zero fields -> filled_none", async () => {
    requestFill.mockResolvedValue(undefined);
    const res = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(res.status).toBe("filled_none");
  });

  it("(c) WorkerService.get throws (no WebIntegration worker) -> method_unsupported, never decrypts", async () => {
    WorkerService.get.mockRejectedValue(new Error("no worker"));
    const res = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(res.status).toBe("method_unsupported");
    expect(DecryptAndParseResourceSecretService.decryptAndParse).not.toHaveBeenCalled();
  });

  it("(d) a decrypt failure -> internal_error, no fill emitted", async () => {
    DecryptAndParseResourceSecretService.decryptAndParse.mockRejectedValue(new Error("decrypt failed"));
    const res = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(res.status).toBe("internal_error");
    expect(requestFill).not.toHaveBeenCalled();
    expect(await lastAuditStatus()).toBe("internal_error"); // failed fill is audited as such, never "ok"
  });

  it("(e) a torn-down port (navigation between the gate and the fill) -> internal_error, no false 'filled'", async () => {
    // The disconnected-port case: port.request rejects → we must NOT report a fill we cannot confirm.
    requestFill.mockRejectedValue(new Error("Attempting to use a disconnected port object"));
    const res = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(res.status).toBe("internal_error");
    expect(await lastAuditStatus()).toBe("internal_error");
  });

  it("(f) _requestFill rejects with a timeout when the worker never replies", async () => {
    jest.useFakeTimers();
    try {
      const never = { request: jest.fn(() => new Promise(() => {})) };
      const p = AutomationHandlerService._requestFill(never, { username: "u", password: "p", totp: null });
      const assertion = expect(p).rejects.toThrow("fill_confirm_timeout");
      await jest.advanceTimersByTimeAsync(4000);
      await assertion;
    } finally {
      jest.useRealTimers();
    }
  });

  it("(g) tab navigates away after the URI-match gate -> origin_uri_mismatch, credential never dispatched", async () => {
    // TOCTOU: the resource matches the tab at the step-7 gate, then the tab navigates to a
    // non-matching origin before the fill. The post-decrypt re-check must refuse.
    const resource = {
      isSuggestion: (url) => url === "https://app.example.com/login",
      resourceTypeId: "rt",
      metadata: { username: "u" },
    };
    GetOrFindResourcesService.mockImplementation(() => ({
      getOrFindByIds: jest.fn().mockResolvedValue({ getFirstById: () => resource }),
    }));
    browser.tabs.get = jest
      .fn()
      .mockResolvedValueOnce({ id: 42, url: "https://app.example.com/login" }) // step 6: matches
      .mockResolvedValueOnce({ id: 42, url: "https://evil.example/login" }); // re-check: navigated away
    const res = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(res.status).toBe("origin_uri_mismatch");
    expect(requestFill).not.toHaveBeenCalled(); // the credential was decrypted but never dispatched
  });

  // Exercise the REAL request/response seam between the SW Port.request and the
  // content-script responder (requestId generation + SUCCESS/ERROR arg order), instead of mocking
  // requestFill. This is the cross-module contract (sdk/port.js <-> InFormManager).
  function makeFakePort(responder) {
    const listeners = {};
    const port = {
      emit(name, ...args) {
        (listeners[name] || []).forEach((cb) => cb(...args));
      },
      once(name, cb) {
        (listeners[name] = listeners[name] || []).push(cb);
      },
      request(name, ...args) {
        const requestId = `req-${name}`;
        return new Promise((resolve, reject) => {
          port.once(requestId, (status, ...cbArgs) => {
            if (status === "SUCCESS") {
              resolve(cbArgs[0]);
            } else {
              reject(cbArgs[0]);
            }
          });
          responder(port, requestId, name, ...args);
        });
      },
    };
    return port;
  }

  it("(TQ-2) drives the real Port.request seam: responder replies SUCCESS {filledCount} -> filled", async () => {
    const port = makeFakePort((p, requestId, name, credentials) => {
      // The responder mirrors InFormManager.handleAutofillCredentials's (requestId, payload) signature.
      expect(name).toBe("passbolt.web-integration.autofill-credentials");
      expect(credentials).toEqual({ username: "user@example.com", password: "s3cret-pw", totp: null });
      p.emit(requestId, "SUCCESS", { filledCount: 2 });
    });
    WorkerService.get.mockResolvedValue({ port });
    const res = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(res).toMatchObject({ status: "ok", filled_count: 2 });
  });

  it("(TQ-2b) the seam maps an ERROR reply to internal_error", async () => {
    const port = makeFakePort((p, requestId) => p.emit(requestId, "ERROR", { name: "fill_error" }));
    WorkerService.get.mockResolvedValue({ port });
    const res = await AutomationHandlerService.handle({ type: "autofill_by_uuid", uuid: "r" }, relayContext());
    expect(res.status).toBe("internal_error");
  });
});
