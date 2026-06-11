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

const ORIGIN = "https://app.example.com";

function setupWindow() {
  // global.window is a non-configurable mock object in this env, mutate its props.
  const win = global.window;
  win.location.origin = ORIGIN;
  win.top = win;
  win.postMessage = jest.fn();
  win.addEventListener = jest.fn();
  return win;
}

function loadRelay() {
  let mod;
  jest.isolateModules(() => {
    mod = require("./AutomationRelay");
  });
  return mod;
}

function validEnvelope(overrides = {}) {
  return {
    channel: "passbolt-automation",
    v: 1,
    action: "autofill_by_uuid",
    resource_id: "a1b2c3d4-e5f6-4a7b-8c9d-0123456789ab",
    key_id: "11111111-2222-4333-8444-555555555555",
    nonce: "22222222-3333-4444-8555-666666666666",
    timestamp: Date.now(),
    signature: "AAAA",
    ...overrides,
  };
}

describe("AutomationRelay", () => {
  let win;

  beforeEach(() => {
    win = setupWindow();
    chrome.runtime.lastError = undefined;
    chrome.runtime.sendMessage = jest.fn((msg, cb) => cb({ ok: true, status: "ok" }));
  });

  describe("isValidEnvelope", () => {
    it("accepts a well-formed autofill envelope", () => {
      const { __test__ } = loadRelay();
      expect(__test__.isValidEnvelope(validEnvelope())).toBe(true);
    });

    it("accepts extension_status with no resource_id", () => {
      const { __test__ } = loadRelay();
      const env = validEnvelope({ action: "extension_status" });
      delete env.resource_id;
      expect(__test__.isValidEnvelope(env)).toBe(true);
    });

    it.each([
      ["wrong channel", { channel: "x" }],
      ["wrong version", { v: 2 }],
      ["unknown action", { action: "delete_everything" }],
      ["missing signature", { signature: undefined }],
      ["oversized signature", { signature: "A".repeat(513) }],
      ["non-numeric timestamp", { timestamp: "123" }],
      ["autofill without resource_id", { resource_id: undefined }],
      ["non-string nonce", { nonce: 123 }],
    ])("rejects %s", (_label, overrides) => {
      const { __test__ } = loadRelay();
      expect(__test__.isValidEnvelope(validEnvelope(overrides))).toBe(false);
    });
  });

  describe("handleWindowMessage", () => {
    it("drops messages whose source is not window", () => {
      const { __test__ } = loadRelay();
      __test__.handleWindowMessage({ source: {}, origin: ORIGIN, data: validEnvelope() });
      expect(chrome.runtime.sendMessage).not.toHaveBeenCalled();
    });

    it("drops cross-origin messages", () => {
      const { __test__ } = loadRelay();
      __test__.handleWindowMessage({ source: win, origin: "https://evil.example", data: validEnvelope() });
      expect(chrome.runtime.sendMessage).not.toHaveBeenCalled();
    });

    it("forwards a valid envelope with the relay marker (explicit fields, no tab_id)", () => {
      const { __test__ } = loadRelay();
      const env = validEnvelope();
      __test__.handleWindowMessage({ source: win, origin: ORIGIN, data: env });
      expect(chrome.runtime.sendMessage).toHaveBeenCalledTimes(1);
      const [msg] = chrome.runtime.sendMessage.mock.calls[0];
      expect(msg.type).toBe("autofill_by_uuid");
      expect(msg._relay).toBe(true);
      expect(msg._relayChannel).toBe("passbolt.automation.relay");
      expect(msg.uuid).toBe(env.resource_id);
      expect(msg.tab_id).toBeUndefined();
      expect(msg.envelope.signature).toBe(env.signature);
      expect(msg.envelope.key_id).toBe(env.key_id);
    });

    it("maps a confirmed fill to 'filled' and forwards the non-secret outcome fields", () => {
      const { __test__ } = loadRelay();
      const env = validEnvelope();
      chrome.runtime.sendMessage = jest.fn((m, cb) =>
        cb({ ok: true, status: "ok", method_used: "dom_fill", submitted: false, filled_count: 2, transport: "relay" }),
      );
      __test__.handleWindowMessage({ source: win, origin: ORIGIN, data: env });
      expect(win.postMessage).toHaveBeenCalledWith(
        {
          channel: "passbolt-automation",
          v: 1,
          nonce: env.nonce,
          status: "filled",
          method_used: "dom_fill",
          submitted: false,
          filled_count: 2,
        },
        ORIGIN,
      );
    });

    it("maps filled_none (matched tab, nothing filled) to a distinct catchable status, not 'filled'", () => {
      const { __test__ } = loadRelay();
      const env = validEnvelope();
      // Send outcome fields alongside filled_none to prove the forward-guard drops them (the guard
      // is gated on status==='filled', so a non-fill must never leak method_used/filled_count).
      chrome.runtime.sendMessage = jest.fn((m, cb) =>
        cb({ ok: false, status: "filled_none", method_used: "dom_fill", filled_count: 0, transport: "relay" }),
      );
      __test__.handleWindowMessage({ source: win, origin: ORIGIN, data: env });
      const reply = win.postMessage.mock.calls[0][0];
      expect(reply.status).toBe("filled_none");
      // status-only: no outcome fields are forwarded for a non-fill
      expect(reply.method_used).toBeUndefined();
      expect(reply.filled_count).toBeUndefined();
    });

    it("does not forward outcome fields on a non-filled status", () => {
      const { __test__ } = loadRelay();
      const env = validEnvelope();
      // A handler that (defensively) sent outcome fields alongside a non-ok status must not
      // leak them through the page-facing reply.
      chrome.runtime.sendMessage = jest.fn((m, cb) =>
        cb({ ok: false, status: "locked", method_used: "dom_fill", filled_count: 9, transport: "relay" }),
      );
      __test__.handleWindowMessage({ source: win, origin: ORIGIN, data: env });
      const reply = win.postMessage.mock.calls[0][0];
      expect(reply.status).toBe("locked");
      expect(reply.method_used).toBeUndefined();
      expect(reply.filled_count).toBeUndefined();
    });

    it("collapses origin_uri_mismatch to not_found", () => {
      const { __test__ } = loadRelay();
      const env = validEnvelope();
      chrome.runtime.sendMessage = jest.fn((m, cb) => cb({ ok: false, status: "origin_uri_mismatch" }));
      __test__.handleWindowMessage({ source: win, origin: ORIGIN, data: env });
      expect(win.postMessage.mock.calls[0][0].status).toBe("not_found");
    });

    it("maps a dropped SW response (lastError) to status 'error'", () => {
      const { __test__ } = loadRelay();
      const env = validEnvelope();
      chrome.runtime.sendMessage = jest.fn((m, cb) => {
        chrome.runtime.lastError = { message: "no SW" };
        cb(undefined);
      });
      __test__.handleWindowMessage({ source: win, origin: ORIGIN, data: env });
      expect(win.postMessage.mock.calls[0][0].status).toBe("error");
    });

    it("never forwards internal/secret response fields to the page", () => {
      const { __test__ } = loadRelay();
      const env = validEnvelope({ action: "extension_status" });
      delete env.resource_id;
      chrome.runtime.sendMessage = jest.fn((m, cb) =>
        cb({
          ok: true,
          status: "ok",
          edition: "pro",
          version: "5.13.0",
          supported_methods: ["auto"],
          supported_envelope_versions: [1],
          server_time_ms: 123,
          principal: { user_id: "secret-user-id" },
          transport: "relay",
        }),
      );
      __test__.handleWindowMessage({ source: win, origin: ORIGIN, data: env });
      const reply = win.postMessage.mock.calls[0][0];
      expect(reply.edition).toBe("pro");
      expect(reply.version).toBe("5.13.0");
      expect(reply.server_time_ms).toBe(123);
      expect(reply.principal).toBeUndefined();
      expect(JSON.stringify(reply)).not.toContain("secret-user-id");
    });

    it("throttles a flood (drops once the bucket is empty)", () => {
      const { __test__ } = loadRelay();
      let forwarded = 0;
      chrome.runtime.sendMessage = jest.fn(() => {
        forwarded += 1;
      });
      for (let i = 0; i < 50; i++) {
        __test__.handleWindowMessage({
          source: win,
          origin: ORIGIN,
          data: validEnvelope({ nonce: "22222222-3333-4444-8555-66666666666" + (i % 10) }),
        });
      }
      expect(forwarded).toBeLessThanOrEqual(31); // capacity 30 (+ at most one refill within the loop)
    });
  });

  describe("initAutomationRelay", () => {
    it("registers the window listener when a key is enrolled", async () => {
      await browser.storage.local.set({ automationKeys: { version: 1, records: [{ id: "k", revoked: false }] } });
      const { initAutomationRelay } = loadRelay();
      await initAutomationRelay();
      expect(win.addEventListener).toHaveBeenCalledWith("message", expect.any(Function), false);
    });

    it("stays inert when no key is enrolled", async () => {
      await browser.storage.local.set({ automationKeys: { version: 1, records: [] } });
      const { initAutomationRelay } = loadRelay();
      await initAutomationRelay();
      expect(win.addEventListener).not.toHaveBeenCalled();
    });
  });
});
