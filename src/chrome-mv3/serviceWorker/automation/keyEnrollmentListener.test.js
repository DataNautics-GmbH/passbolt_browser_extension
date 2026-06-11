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

jest.mock("../../../all/background_page/service/automation/automationKeyRegistryService", () => ({
  __esModule: true,
  default: { enroll: jest.fn(), list: jest.fn(), revoke: jest.fn(), remove: jest.fn() },
}));
jest.mock("../../../all/background_page/service/automation/automationAuditService", () => ({
  __esModule: true,
  default: { list: jest.fn(), export: jest.fn(), clear: jest.fn(), clearSession: jest.fn(), clearExcept: jest.fn() },
}));
jest.mock("../../../all/background_page/service/automation/automationSessionService", () => ({
  __esModule: true,
  default: { current: jest.fn() },
}));
jest.mock("../../../all/background_page/service/session_storage/passphraseStorageService", () => ({
  __esModule: true,
  default: { get: jest.fn() },
}));

import AutomationKeyRegistryService from "../../../all/background_page/service/automation/automationKeyRegistryService";
import AutomationAuditService from "../../../all/background_page/service/automation/automationAuditService";
import AutomationSessionService from "../../../all/background_page/service/automation/automationSessionService";
import PassphraseStorageService from "../../../all/background_page/service/session_storage/passphraseStorageService";

const EXT_ID = "abcdefghijklmnopabcdefghijklmnop";
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

function loadListener() {
  const addListener = jest.fn();
  chrome.runtime.onMessage.addListener = addListener;
  jest.isolateModules(() => {
    require("./keyEnrollmentListener");
  });
  return addListener.mock.calls[0][0];
}

function optionsSender(overrides = {}) {
  return { id: EXT_ID, url: `chrome-extension://${EXT_ID}/options/options.html`, ...overrides };
}

async function call(listener, message, sender) {
  const sendResponse = jest.fn();
  const ret = listener(message, sender, sendResponse);
  await flush();
  return { ret, response: sendResponse.mock.calls[0]?.[0], sendResponse };
}

describe("keyEnrollmentListener", () => {
  let listener;

  beforeEach(() => {
    chrome.runtime.id = EXT_ID;
    AutomationKeyRegistryService.enroll.mockReset().mockResolvedValue({
      id: "kid",
      record: {
        id: "kid",
        label: "L",
        fingerprint: "f".repeat(64),
        actions: ["extension_status", "autofill_by_uuid"],
        createdAt: "2026-06-02T00:00:00Z",
        lastUsedAt: null,
        revoked: false,
      },
    });
    AutomationKeyRegistryService.list.mockReset().mockResolvedValue([]);
    AutomationKeyRegistryService.revoke.mockReset().mockResolvedValue(true);
    AutomationKeyRegistryService.remove.mockReset().mockResolvedValue(true);
    AutomationAuditService.list.mockReset().mockResolvedValue([]);
    AutomationAuditService.export.mockReset().mockResolvedValue({ exportedAt: "t", records: [] });
    AutomationAuditService.clear.mockReset().mockResolvedValue(undefined);
    AutomationAuditService.clearSession.mockReset().mockResolvedValue(true);
    AutomationAuditService.clearExcept.mockReset().mockResolvedValue(0);
    AutomationSessionService.current.mockReset().mockResolvedValue(null);
    PassphraseStorageService.get.mockReset().mockResolvedValue("the-passphrase"); // unlocked
    listener = loadListener();
  });

  it("enrolls when unlocked and returns a sanitized record", async () => {
    const { response } = await call(
      listener,
      { type: "passbolt.automation.enroll-key", label: "L", publicKey: "spki" },
      optionsSender(),
    );
    // No actions in the message → registry receives undefined and defaults to all.
    expect(AutomationKeyRegistryService.enroll).toHaveBeenCalledWith({
      label: "L",
      publicKey: "spki",
      actions: undefined,
    });
    expect(response).toEqual({
      ok: true,
      status: "enrolled",
      key: {
        keyId: "kid",
        label: "L",
        fingerprint: "f".repeat(64),
        actions: ["extension_status", "autofill_by_uuid"],
        created: "2026-06-02T00:00:00Z",
        lastUsedAt: null,
        revoked: false,
      },
    });
    // sanitized: no raw publicKeySpki / id field leaks
    expect(Object.keys(response.key).sort()).toEqual([
      "actions",
      "created",
      "fingerprint",
      "keyId",
      "label",
      "lastUsedAt",
      "revoked",
    ]);
  });

  it("threads a requested action scope through to enroll (least privilege)", async () => {
    await call(
      listener,
      {
        type: "passbolt.automation.enroll-key",
        label: "fill-only",
        publicKey: "spki",
        actions: ["extension_status", "autofill_by_uuid"],
      },
      optionsSender(),
    );
    expect(AutomationKeyRegistryService.enroll).toHaveBeenCalledWith({
      label: "fill-only",
      publicKey: "spki",
      actions: ["extension_status", "autofill_by_uuid"],
    });
  });

  it("sanitizes a legacy record with no actions field to actions:null (all-allowed)", async () => {
    AutomationKeyRegistryService.list.mockResolvedValue([
      { id: "a", label: "L", fingerprint: "f", createdAt: "t", lastUsedAt: null, revoked: false }, // no actions
    ]);
    const { response } = await call(listener, { type: "passbolt.automation.list-keys" }, optionsSender());
    expect(response.keys[0].actions).toBeNull();
  });

  it("refuses enrollment when locked", async () => {
    PassphraseStorageService.get.mockResolvedValue(null);
    const { response } = await call(
      listener,
      { type: "passbolt.automation.enroll-key", label: "L", publicKey: "spki" },
      optionsSender(),
    );
    expect(response).toEqual({ ok: false, status: "locked" });
    expect(AutomationKeyRegistryService.enroll).not.toHaveBeenCalled();
  });

  it("surfaces a coarse validation reason on a bad key", async () => {
    AutomationKeyRegistryService.enroll.mockRejectedValue(new Error("invalid_public_key"));
    const { response } = await call(
      listener,
      { type: "passbolt.automation.enroll-key", label: "L", publicKey: "junk" },
      optionsSender(),
    );
    expect(response).toEqual({ ok: false, status: "invalid_public_key" });
  });

  it("does not leak an unexpected internal error message", async () => {
    AutomationKeyRegistryService.enroll.mockRejectedValue(new Error("ENOENT secret path /home/u/.key"));
    const { response } = await call(
      listener,
      { type: "passbolt.automation.enroll-key", label: "L", publicKey: "x" },
      optionsSender(),
    );
    expect(response).toEqual({ ok: false, status: "error" });
  });

  it("lists sanitized keys", async () => {
    AutomationKeyRegistryService.list.mockResolvedValue([
      {
        id: "a",
        label: "L",
        fingerprint: "f",
        createdAt: "t",
        lastUsedAt: null,
        revoked: false,
        publicKeySpki: "SHOULD-NOT-LEAK",
      },
    ]);
    const { response } = await call(listener, { type: "passbolt.automation.list-keys" }, optionsSender());
    expect(response.ok).toBe(true);
    expect(response.keys[0].keyId).toBe("a");
    expect(JSON.stringify(response.keys)).not.toContain("SHOULD-NOT-LEAK");
  });

  it("revokes a key even when locked (revoke is a failsafe, no vault-unlocked requirement)", async () => {
    PassphraseStorageService.get.mockResolvedValue(null); // locked
    const { response } = await call(listener, { type: "passbolt.automation.revoke-key", keyId: "a" }, optionsSender());
    expect(AutomationKeyRegistryService.revoke).toHaveBeenCalledWith("a");
    expect(response).toEqual({ ok: true, status: "revoked" });
  });

  it("deletes a key even when locked", async () => {
    PassphraseStorageService.get.mockResolvedValue(null); // locked
    const { response } = await call(listener, { type: "passbolt.automation.delete-key", keyId: "a" }, optionsSender());
    expect(AutomationKeyRegistryService.remove).toHaveBeenCalledWith("a");
    expect(response).toEqual({ ok: true, status: "deleted" });
  });

  it("returns the audit log", async () => {
    AutomationAuditService.list.mockResolvedValue([{ seq: 1, status: "ok", authReason: null }]);
    const { response } = await call(listener, { type: "passbolt.automation.list-audit" }, optionsSender());
    expect(response.ok).toBe(true);
    expect(response.audit).toHaveLength(1);
  });

  it("exports the full audit log for download", async () => {
    const data = { exportedAt: "2026-06-08T00:00:00Z", records: [{ seq: 1 }, { seq: 2 }] };
    AutomationAuditService.export.mockResolvedValue(data);
    const { response } = await call(listener, { type: "passbolt.automation.export-audit" }, optionsSender());
    expect(response.ok).toBe(true);
    expect(response.export).toEqual(data);
  });

  it("clears the audit log", async () => {
    AutomationAuditService.clear.mockResolvedValue(undefined);
    const { response } = await call(listener, { type: "passbolt.automation.clear-audit" }, optionsSender());
    expect(AutomationAuditService.clear).toHaveBeenCalled();
    expect(response).toEqual({ ok: true, status: "cleared" });
  });

  it("bulk clear-past-sessions preserves the active session (resolved server-side, not trusted from caller)", async () => {
    AutomationSessionService.current.mockResolvedValue({ id: "S-active", startedAt: "t", lastSeenAt: "t" });
    const { response } = await call(listener, { type: "passbolt.automation.clear-past-sessions" }, optionsSender());
    expect(AutomationAuditService.clearExcept).toHaveBeenCalledWith("S-active");
    expect(AutomationAuditService.clear).not.toHaveBeenCalled();
    expect(response).toEqual({ ok: true, status: "cleared" });
  });

  it("bulk clear-past-sessions clears the whole log when no session is active", async () => {
    AutomationSessionService.current.mockResolvedValue(null);
    await call(listener, { type: "passbolt.automation.clear-past-sessions" }, optionsSender());
    expect(AutomationAuditService.clearExcept).toHaveBeenCalledWith(null);
  });

  it("bulk clear-past-sessions still clears (keep=null) if the session lookup throws", async () => {
    AutomationSessionService.current.mockRejectedValue(new Error("boom"));
    const { response } = await call(listener, { type: "passbolt.automation.clear-past-sessions" }, optionsSender());
    expect(AutomationAuditService.clearExcept).toHaveBeenCalledWith(null);
    expect(response).toEqual({ ok: true, status: "cleared" });
  });

  it("refuses clear-past-sessions from a non-options sender (fail closed)", async () => {
    const { response } = await call(
      listener,
      { type: "passbolt.automation.clear-past-sessions" },
      optionsSender({ url: "https://evil.example/x" }),
    );
    expect(response).toEqual({ ok: false, status: "forbidden_sender" });
    expect(AutomationAuditService.clearExcept).not.toHaveBeenCalled();
  });

  it("returns the active session id alongside the audit log (for the active/past split)", async () => {
    AutomationAuditService.list.mockResolvedValue([{ seq: 1, status: "ok", sessionId: "S1" }]);
    AutomationSessionService.current.mockResolvedValue({ id: "S1", startedAt: "t", lastSeenAt: "t" });
    const { response } = await call(listener, { type: "passbolt.automation.list-audit" }, optionsSender());
    expect(response.ok).toBe(true);
    expect(response.activeSessionId).toBe("S1");
  });

  it("reports a null active session id when no session is active", async () => {
    AutomationSessionService.current.mockResolvedValue(null);
    const { response } = await call(listener, { type: "passbolt.automation.list-audit" }, optionsSender());
    expect(response.activeSessionId).toBeNull();
  });

  it("does not fail the listing if the session lookup throws", async () => {
    AutomationSessionService.current.mockRejectedValue(new Error("boom"));
    const { response } = await call(listener, { type: "passbolt.automation.list-audit" }, optionsSender());
    expect(response.ok).toBe(true);
    expect(response.activeSessionId).toBeNull();
  });

  it("clears a single session's records", async () => {
    const { response } = await call(
      listener,
      { type: "passbolt.automation.clear-session", sessionId: "S1" },
      optionsSender(),
    );
    expect(AutomationAuditService.clearSession).toHaveBeenCalledWith("S1");
    expect(response).toEqual({ ok: true, status: "cleared" });
  });

  it("reports not_found (still ok) when a session delete matches nothing", async () => {
    AutomationAuditService.clearSession.mockResolvedValue(false);
    const { response } = await call(
      listener,
      { type: "passbolt.automation.clear-session", sessionId: "gone" },
      optionsSender(),
    );
    expect(response).toEqual({ ok: true, status: "not_found" });
  });

  it("targets the no-session records when clear-session is sent an explicit null sessionId", async () => {
    const { response } = await call(
      listener,
      { type: "passbolt.automation.clear-session", sessionId: null },
      optionsSender(),
    );
    expect(AutomationAuditService.clearSession).toHaveBeenCalledWith(null);
    expect(response.ok).toBe(true);
  });

  it("rejects clear-session with an absent or non-string/non-null sessionId (no silent null wipe)", async () => {
    for (const message of [
      { type: "passbolt.automation.clear-session" }, // field absent
      { type: "passbolt.automation.clear-session", sessionId: 42 }, // wrong type
      { type: "passbolt.automation.clear-session", sessionId: { id: "x" } },
    ]) {
      const { response } = await call(listener, message, optionsSender());
      expect(response).toEqual({ ok: false, status: "bad_request" });
    }
    expect(AutomationAuditService.clearSession).not.toHaveBeenCalled();
  });

  it("refuses export/clear/clear-session from a non-options sender (fail closed)", async () => {
    for (const type of [
      "passbolt.automation.export-audit",
      "passbolt.automation.clear-audit",
      "passbolt.automation.clear-session",
    ]) {
      const { response } = await call(listener, { type }, optionsSender({ url: "https://evil.example/x" }));
      expect(response).toEqual({ ok: false, status: "forbidden_sender" });
    }
    expect(AutomationAuditService.clear).not.toHaveBeenCalled();
    expect(AutomationAuditService.clearSession).not.toHaveBeenCalled();
  });

  it("rejects a content-script sender (sender.url is the web page, not the options page)", async () => {
    const { ret, response } = await call(
      listener,
      { type: "passbolt.automation.enroll-key", label: "L", publicKey: "x" },
      optionsSender({ url: "https://evil.example/login", tab: { id: 7 } }),
    );
    expect(ret).toBe(false);
    expect(response).toEqual({ ok: false, status: "forbidden_sender" });
    expect(AutomationKeyRegistryService.enroll).not.toHaveBeenCalled();
  });

  it("accepts the options page even though open_in_tab gives it a sender.tab (regression)", async () => {
    const { response } = await call(
      listener,
      { type: "passbolt.automation.list-keys" },
      optionsSender({ tab: { id: 5 } }), // options_ui open_in_tab → has a tab, but URL is /options/
    );
    expect(response.ok).toBe(true);
    expect(AutomationKeyRegistryService.list).toHaveBeenCalled();
  });

  it("rejects a foreign extension id", async () => {
    const { response } = await call(
      listener,
      { type: "passbolt.automation.list-keys" },
      optionsSender({
        id: "someone-else",
        url: "chrome-extension://someoneelseaaaaaaaaaaaaaaaaaaaaaa/options/options.html",
      }),
    );
    expect(response).toEqual({ ok: false, status: "forbidden_sender" });
    expect(AutomationKeyRegistryService.list).not.toHaveBeenCalled();
  });

  it("rejects a non-/options/ extension page", async () => {
    const { response } = await call(
      listener,
      { type: "passbolt.automation.list-keys" },
      optionsSender({ url: `chrome-extension://${EXT_ID}/webAccessibleResources/quickaccess.html` }),
    );
    expect(response).toEqual({ ok: false, status: "forbidden_sender" });
  });

  it("rejects a /options/ substring smuggled in the query (parsed pathname guards it)", async () => {
    const { response } = await call(
      listener,
      { type: "passbolt.automation.list-keys" },
      optionsSender({ url: `chrome-extension://${EXT_ID}/webAccessibleResources/x.html?next=/options/` }),
    );
    expect(response).toEqual({ ok: false, status: "forbidden_sender" });
  });

  it("ignores unknown message types", () => {
    const sendResponse = jest.fn();
    expect(listener({ type: "passbolt.something-else" }, optionsSender(), sendResponse)).toBe(false);
    expect(sendResponse).not.toHaveBeenCalled();
    expect(AutomationKeyRegistryService.list).not.toHaveBeenCalled();
  });
});
