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

import chromeMv3Manifest from "./manifest.json";
import chromeMv2Manifest from "../chrome/manifest.json";
import firefoxManifest from "../firefox/manifest.json";
import safariManifest from "../safari/manifest.json";

/**
 * Load-bearing invariant: externally_connectable MUST stay inert (no
 * `matches`). The relay + key-enrollment listeners are reachable only from this
 * extension's own content script / options page (sender.id === chrome.runtime.id).
 * Populating `externally_connectable.matches` would expose chrome.runtime messaging
 * to web origins and let a page forge the relay marker / reach the enrollment surface.
 * This is the CI guard that the invariant can't regress unnoticed (JSON manifests
 * can't carry an inline comment).
 */
describe("externally_connectable invariant", () => {
  it("chrome-mv3 stays inert, empty ids, no matches", () => {
    const ec = chromeMv3Manifest.externally_connectable;
    expect(ec).toBeDefined();
    expect(ec.matches).toBeUndefined();
    expect(ec.ids).toEqual([]);
  });

  it("chrome (mv2) declares no matches", () => {
    expect(chromeMv2Manifest.externally_connectable?.matches).toBeUndefined();
  });

  it("firefox and safari do not expose externally_connectable at all", () => {
    expect(firefoxManifest.externally_connectable).toBeUndefined();
    expect(safariManifest.externally_connectable).toBeUndefined();
  });
});
