/**
 * Passbolt ~ Open source password manager for teams
 * Copyright (c) 2023 Passbolt SA (https://www.passbolt.com)
 *
 * Licensed under GNU Affero General Public License version 3 of the or any later version.
 * For full copyright and license information, please see the LICENSE.txt
 * Redistributions of files must retain the above copyright notice.
 *
 * @copyright     Copyright (c) 2023 Passbolt SA (https://www.passbolt.com)
 * @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
 * @link          https://www.passbolt.com Passbolt(tm)
 * @since         4.0.0
 */
import PortManager from "../all/background_page/sdk/port/portManager";
import SystemRequirementService from "../all/background_page/service/systemRequirementService/systemRequirementService";
import OnExtensionInstalledController from "../all/background_page/controller/extension/onExtensionInstalledController";
import TabService from "../all/background_page/service/tab/tabService";
import OnExtensionUpdateAvailableService from "../all/background_page/service/extension/onExtensionUpdateAvailableService";
import GlobalAlarmService from "../all/background_page/service/alarm/globalAlarmService";
import OnStartUpService from "../all/background_page/service/extension/onStartUpService";
import ToolbarService from "../all/background_page/service/toolbar/toolbarService";
// Registers the keyboard-shortcut command listener (e.g. passbolt-lock) on import.
import "../all/background_page/service/toolbar/keyboardShortcutsService";
// Automation API transports:
//   - relayListener:     the shipping transport. Content-script window
//                        relay to chrome.runtime.onMessage; per-request ECDSA P-256
//                        signature; inert until a key is enrolled and edition is Pro.
//   - externalListener:  durable, upstream-targeted (chrome.runtime.onMessageExternal).
//                        Inert until externally_connectable.matches is populated.
//   - keyEnrollmentListener: options-page-only key registry control surface.
import "./serviceWorker/automation/relayListener";
import "./serviceWorker/automation/externalListener";
import "./serviceWorker/automation/keyEnrollmentListener";
import HandleOffscreenResponseService from "./serviceWorker/service/offscreen/handleOffscreenResponseService";

/**
 * Restrict session storage to trusted contexts (extension pages + service worker) so a
 * content script can never read the passphrase or the automation nonce cache held in
 * chrome.storage.session. This is already the Chrome default; re-asserted here as
 * defence in depth. Best-effort (older browsers / Firefox may lack setAccessLevel).
 */
chrome.storage?.session?.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" })?.catch(() => {});

/**
 * Load all system requirement
 */
SystemRequirementService.get();

/**
 * Add listener on startup
 */
browser.runtime.onStartup.addListener(OnStartUpService.exec);

/**
 * On installed the extension, add first install in the url tab of setup or recover
 */
browser.runtime.onInstalled.addListener(OnExtensionInstalledController.exec);

/**
 * On update available of the extension, update it when the user is logout
 */
browser.runtime.onUpdateAvailable.addListener(OnExtensionUpdateAvailableService.exec);

/**
 * Add listener on any tab update
 */
browser.tabs.onUpdated.addListener(TabService.exec);

/**
 * Add listener on connect port
 */
browser.runtime.onConnect.addListener(PortManager.onPortConnect);

/**
 * Add listener on tabs on removed
 */
browser.tabs.onRemoved.addListener(PortManager.onTabRemoved);

/**
 * Ensures the top-level alarm handler is not triggered twice
 */
browser.alarms.onAlarm.removeListener(GlobalAlarmService.exec);

/**
 * Add a top-level alarm handler.
 */
browser.alarms.onAlarm.addListener(GlobalAlarmService.exec);

/**
 * Handle offscreen responses.
 */
chrome.runtime.onMessage.addListener(HandleOffscreenResponseService.handleOffscreenResponse);

/**
 * Handle suggested resources on toolbar icon
 */
browser.tabs.onUpdated.addListener(ToolbarService.handleSuggestedResourcesOnUpdatedTab);

/**
 * Handle suggested resources on toolbar icon
 */
browser.tabs.onActivated.addListener(ToolbarService.handleSuggestedResourcesOnActivatedTab);

/**
 * Handle suggested resources on toolbar icon
 */
browser.windows.onFocusChanged.addListener(ToolbarService.handleSuggestedResourcesOnFocusedWindow);
