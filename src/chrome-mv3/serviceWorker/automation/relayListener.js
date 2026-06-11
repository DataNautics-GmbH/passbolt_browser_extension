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
import { SW_RELAY_MARKER } from "../../../all/background_page/service/automation/relayConstants";

/**
 * Relay transport for the automation API, the shipping transport.
 *
 * Receives messages forwarded by AutomationRelay (the content script) over native
 * chrome.runtime.onMessage. It claims a message ONLY if it carries the relay marker
 * AND comes from this extension's own content script (sender.id === chrome.runtime.id);
 * a web page cannot reach chrome.runtime.onMessage (externally_connectable is
 * {"ids":[]}), so it cannot forge the marker. The login tab IS the sender, so the
 * handler fills sender.tab, a caller-supplied tab_id is ignored.
 *
 * Authentication is the per-request ECDSA P-256 signature carried in
 * `message.envelope`, verified inside the handler's auth gate. No build flag: the
 * relay is the real, always-registered transport (it is merely inert until a key is
 * enrolled, that gate lives in the content script, and edition-gated in the handler).
 *
 * Native chrome.runtime idiom (not the webextension-polyfill): return
 * `true` to keep the channel open, then sendResponse when the async handler resolves.
 *
 * @since 5.13.0
 */

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Claim only relay-marked messages; let other listeners handle everything else.
  if (!message || message._relay !== true || message._relayChannel !== SW_RELAY_MARKER) {
    return false;
  }
  // Must originate from this extension's own content script.
  if (sender?.id !== chrome.runtime.id) {
    sendResponse({ ok: false, status: "unauthorized", transport: "relay", request_id: message.request_id ?? null });
    return false;
  }
  // The relay requires the login tab as the sender (origin + tab id present).
  if (typeof sender.tab?.id !== "number" || !sender.origin) {
    sendResponse({ ok: false, status: "origin_mismatch", transport: "relay", request_id: message.request_id ?? null });
    return false;
  }

  const context = {
    transport: "relay",
    senderTabId: sender.tab.id, // the login tab is the fill target
    senderOrigin: sender.origin, // login-page origin → recorded in the audit log
    senderExtensionId: sender.id,
    signatureEnvelope: message.envelope,
  };

  AutomationHandlerService.handle(message, context)
    .then((response) => sendResponse(response))
    .catch((err) => {
      console.error("relayListener: handler rejected:", err);
      sendResponse({ ok: false, status: "internal_error", transport: "relay", request_id: message.request_id ?? null });
    });
  return true; // keep the channel open for the async sendResponse
});
