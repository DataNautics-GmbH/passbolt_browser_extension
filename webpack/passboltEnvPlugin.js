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
 * @since         5.12.0
 */
const path = require("path");
const webpack = require("webpack");

const PASSBOLT_ENV_KEYS = ["PASSBOLT_DEBUG", "PASSBOLT_LOG_LEVEL", "PASSBOLT_LOG_CONSOLE"];

// Defaults applied when the corresponding process.env entry is unset. They mirror
// the legacy config.json.debug values so `NODE_ENV=development` builds get the
// dev-friendly configuration without any host configuration.
const DEBUG_DEFAULTS = {
  PASSBOLT_DEBUG: "true",
  PASSBOLT_LOG_LEVEL: "4",
  PASSBOLT_LOG_CONSOLE: "true",
  // Automation edition override, for local development only. Defaulted to the safe (empty)
  // value so a release build inlines it as a constant and webpack tree-shakes the guarded
  // dev-only path out of the bundle entirely (structurally absent, not merely runtime-gated).
  // A developer who needs to exercise the Pro path against a community server sets the env
  // var explicitly:
  //   PASSBOLT_AUTOMATION_FORCE_EDITION = "pro"|"community" forces the edition probe
  PASSBOLT_AUTOMATION_FORCE_EDITION: "",
};

module.exports = function buildPassboltEnvPlugin() {
  const isDevelopment = process.env.NODE_ENV === "development";

  if (isDevelopment) {
    // Strip any inherited shell value so EnvironmentPlugin falls back to defaults.
    for (const key of PASSBOLT_ENV_KEYS) {
      delete process.env[key];
    }
  } else {
    require("dotenv").config({ path: path.resolve(__dirname, "..", ".env") });
  }

  return new webpack.EnvironmentPlugin(DEBUG_DEFAULTS);
};
