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

import AutomationHandlerService from "../../../all/background_page/service/automation/automationHandlerService";

/**
 * externally_connectable transport for the automation API, the durable,
 * upstream-targeted listener.
 *
 * Listens on `chrome.runtime.onMessageExternal` for `autofill_by_uuid` and
 * `extension_status` from web pages whose origin is in the manifest's
 * `externally_connectable.matches` list.
 *
 * INERT in v1: the default manifest ships `externally_connectable:
 * { ids: [] }` (no `matches`), so the listener registers but no web origin can
 * reach it, and even if `matches` were populated, the handler's auth gate has
 * no signed-envelope arm for the `external` transport, so it fails closed
 * (`unauthorized`). The listener is retained as the durable, upstream-targeted
 * transport for a future two-tab/RPA caller; the relay is what the automation client
 * one-tab node uses. The manifest is the gate; the CI invariant test
 * (`automationExternallyConnectable.test.js`) pins `matches` empty.
 *
 * @since 5.13.0
 */

const AUTOMATION_MESSAGE_TYPES = new Set(["extension_status", "autofill_by_uuid"]);

// Registered via the NATIVE chrome.runtime.onMessageExternal (not the polyfill):
// external web-page callers use native chrome.runtime.sendMessage(EXT_ID, msg), and
// a polyfill-wrapped listener does not deliver responses reliably to a native
// sender. Raw-Chrome idiom: return `true` to keep the channel open, sendResponse
// when the async handler resolves.
chrome.runtime.onMessageExternal.addListener((message, sender, sendResponse) => {
  // Filter: only the automation surface; never accept anything else from external origins.
  if (!message || typeof message !== "object" || !AUTOMATION_MESSAGE_TYPES.has(message.type)) {
    sendResponse({
      ok: false,
      status: "unknown_message_type",
      transport: "external",
      request_id: message?.request_id ?? null,
    });
    return false;
  }
  if (!sender?.origin) {
    // No origin to bind against, refuse fail-closed.
    sendResponse({
      ok: false,
      status: "origin_mismatch",
      transport: "external",
      request_id: message.request_id ?? null,
    });
    return false;
  }

  const context = {
    transport: "external",
    senderTabId: typeof sender.tab?.id === "number" ? sender.tab.id : null,
    senderOrigin: sender.origin,
    senderExtensionId: sender.id ?? null,
  };

  AutomationHandlerService.handle(message, context)
    .then((response) => sendResponse(response))
    .catch((err) => {
      console.error("externalListener: handler rejected:", err);
      sendResponse({
        ok: false,
        status: "internal_error",
        transport: "external",
        request_id: message.request_id ?? null,
      });
    });
  return true; // keep the channel open for the async sendResponse
});
