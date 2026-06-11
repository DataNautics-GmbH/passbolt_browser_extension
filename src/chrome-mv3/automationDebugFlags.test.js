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

import fs from "fs";
import path from "path";

/**
 * Load-bearing invariant: the automation edition override MUST be derived from a
 * build-time env var (inlined by webpack EnvironmentPlugin) whose DEFAULT is the safe
 * value, NOT a hand-flippable source literal. A release build therefore folds it to the
 * safe value and tree-shakes the guarded dev-only path out of the bundle; there is no
 * constant a single edit could flip to ship a Pro-bypass. This source-text guard is the
 * secondary belt (the primary control is the build-time fold). Mirrors the
 * externally_connectable invariant test.
 *
 *   FORCE_EDITION, non-null forces the edition probe, unlocking Pro-gated
 *                  autofill_by_uuid on a community server (local development only).
 */
describe("automation debug-flag invariant", () => {
  it("FORCE_EDITION is env-derived (not a hardcoded pro/community literal)", () => {
    const src = fs.readFileSync(
      path.resolve(__dirname, "../all/background_page/service/automation/automationEditionService.js"),
      "utf8",
    );
    // Derived from the build-time env var, defaulting to null.
    expect(src).toMatch(/process\.env\.PASSBOLT_AUTOMATION_FORCE_EDITION/);
    // No hand-edited hardcoded enable.
    expect(src).not.toMatch(/const FORCE_EDITION = ['"](pro|community)['"]/);
  });

  it("the EnvironmentPlugin defaults the override to its SAFE value", () => {
    // The build-time fold relies on this default; if it is changed to an unsafe value, a
    // release build would inline the bypass. Pin it here.
    const src = fs.readFileSync(path.resolve(__dirname, "../../webpack/passboltEnvPlugin.js"), "utf8");
    expect(src).toMatch(/PASSBOLT_AUTOMATION_FORCE_EDITION:\s*""/);
  });
});
