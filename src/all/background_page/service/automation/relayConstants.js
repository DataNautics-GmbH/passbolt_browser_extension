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
 * Shared constants for the automation relay. Pure literals (no browser
 * API) so they can be imported by BOTH the content-script bundle (AutomationRelay)
 * and the service-worker bundle (relayListener) without single-string drift.
 *
 * @since 5.13.0
 */

// Page-facing channel tag on the window.postMessage envelope the automation client posts.
export const PAGE_CHANNEL = "passbolt-automation";

// Envelope protocol version (clients pin one; the server keeps old ones).
export const PROTOCOL_VERSION = 1;

// Internal discriminator the content script sets on the chrome.runtime message it
// forwards to the SW. A web page cannot reach chrome.runtime.onMessage (the
// extension ships externally_connectable:{"ids":[]}), so it cannot forge this, it
// is what lets the relay listener claim the message.
export const SW_RELAY_MARKER = "passbolt.automation.relay";

// Actions the relay accepts. extension_status is the signed discovery/preflight call;
// autofill_by_uuid fills a credential into the active tab by its resource UUID.
export const RELAY_ACTIONS = ["autofill_by_uuid", "extension_status"];
