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

jest.mock("../../../all/background_page/service/automation/automationHandlerService", () => ({
  __esModule: true,
  default: { handle: jest.fn() },
}));

import AutomationHandlerService from "../../../all/background_page/service/automation/automationHandlerService";

const EXT_ID = chrome.runtime.id; // "test id" per the jest setup
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

function loadListener() {
  const addListener = jest.fn();
  chrome.runtime.onMessage.addListener = addListener;
  jest.isolateModules(() => {
    require("./relayListener");
  });
  return addListener.mock.calls[0][0];
}

function relayMessage(overrides = {}) {
  return {
    type: "autofill_by_uuid",
    _relay: true,
    _relayChannel: "passbolt.automation.relay",
    request_id: "nonce-1",
    uuid: "a1b2c3d4-e5f6-4a7b-8c9d-0123456789ab",
    method: "auto",
    envelope: {
      action: "autofill_by_uuid",
      resource_id: "a1b2c3d4-e5f6-4a7b-8c9d-0123456789ab",
      key_id: "k",
      nonce: "nonce-1",
      timestamp: 1,
      signature: "s",
    },
    ...overrides,
  };
}

function relaySender(overrides = {}) {
  return { id: EXT_ID, origin: "https://login.example.com", tab: { id: 42 }, ...overrides };
}

describe("relayListener", () => {
  beforeEach(() => {
    AutomationHandlerService.handle.mockReset();
  });

  it("claims a relay message and forwards it to the handler with a relay context", async () => {
    AutomationHandlerService.handle.mockResolvedValue({ ok: true, status: "ok", transport: "relay" });
    const listener = loadListener();
    const sendResponse = jest.fn();
    const ret = listener(relayMessage(), relaySender(), sendResponse);
    expect(ret).toBe(true); // keeps the channel open
    await flush();
    expect(AutomationHandlerService.handle).toHaveBeenCalledTimes(1);
    const [, context] = AutomationHandlerService.handle.mock.calls[0];
    expect(context).toMatchObject({ transport: "relay", senderTabId: 42, senderOrigin: "https://login.example.com" });
    expect(context.signatureEnvelope.key_id).toBe("k");
    expect(sendResponse).toHaveBeenCalledWith({ ok: true, status: "ok", transport: "relay" });
  });

  it("ignores non-relay messages (lets other listeners handle them)", () => {
    const listener = loadListener();
    const sendResponse = jest.fn();
    expect(listener({ type: "autofill_by_uuid" }, relaySender(), sendResponse)).toBe(false);
    expect(AutomationHandlerService.handle).not.toHaveBeenCalled();
    expect(sendResponse).not.toHaveBeenCalled();
  });

  it("rejects a relay message from a foreign sender id", () => {
    const listener = loadListener();
    const sendResponse = jest.fn();
    const ret = listener(relayMessage(), relaySender({ id: "someone-else" }), sendResponse);
    expect(ret).toBe(false);
    expect(AutomationHandlerService.handle).not.toHaveBeenCalled();
    expect(sendResponse).toHaveBeenCalledWith(expect.objectContaining({ ok: false, status: "unauthorized" }));
  });

  it("rejects a relay message without a sender tab/origin", () => {
    const listener = loadListener();
    const sendResponse = jest.fn();
    listener(relayMessage(), relaySender({ tab: undefined }), sendResponse);
    expect(AutomationHandlerService.handle).not.toHaveBeenCalled();
    expect(sendResponse).toHaveBeenCalledWith(expect.objectContaining({ ok: false, status: "origin_mismatch" }));
  });

  it("returns internal_error if the handler rejects", async () => {
    AutomationHandlerService.handle.mockRejectedValue(new Error("boom"));
    const consoleError = jest.spyOn(console, "error").mockImplementation(() => {});
    const listener = loadListener();
    const sendResponse = jest.fn();
    listener(relayMessage(), relaySender(), sendResponse);
    await flush();
    expect(sendResponse).toHaveBeenCalledWith(expect.objectContaining({ ok: false, status: "internal_error" }));
    consoleError.mockRestore();
  });
});
