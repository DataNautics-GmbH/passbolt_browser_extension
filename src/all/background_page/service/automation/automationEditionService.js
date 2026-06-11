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

import FindSubscriptionKeyService from "../subscription/findSubscriptionKeyService";

/**
 * Edition probe for the automation API.
 *
 * Passbolt's open-core model surfaces edition as the availability of Pro-only
 * server endpoints, not as a boolean flag on any entity. The probe attempts a
 * Pro-only call (the subscription-key lookup) and treats success as `pro`, any
 * error (typically PassboltSubscriptionError 4xx) as `community`.
 *
 * The result is memoised per session because the bound server's edition does not
 * change mid-session. Memory storage is in-memory only; on SW eviction the cache
 * is rebuilt on first call, which is cheap.
 *
 * @since 5.13.0
 */

/**
 * Debug override for the edition probe. Default null means the probe runs normally.
 * Inlined by webpack EnvironmentPlugin from PASSBOLT_AUTOMATION_FORCE_EDITION
 * (see webpack/passboltEnvPlugin.js, default ""), so a release build folds this to
 * `null` and the force path tree-shakes away; there is no source literal to flip.
 * When the env var is "pro" or "community", forces the edition without contacting
 * the server (local development only).
 *
 * @type {"pro"|"community"|null}
 */
const FORCE_EDITION =
  process.env.PASSBOLT_AUTOMATION_FORCE_EDITION === "pro"
    ? "pro"
    : process.env.PASSBOLT_AUTOMATION_FORCE_EDITION === "community"
      ? "community"
      : null;

class AutomationEditionService {
  /**
   * Get the current edition. Returns "pro" or "community".
   *
   * @param {ApiClientOptions} apiClientOptions
   * @returns {Promise<"pro"|"community">}
   */
  static async getEdition(apiClientOptions) {
    if (FORCE_EDITION === "pro" || FORCE_EDITION === "community") {
      return FORCE_EDITION;
    }
    if (AutomationEditionService._cached !== null) {
      return AutomationEditionService._cached;
    }
    try {
      // NB: the service constructor takes ONLY apiClientOptions, and the method is
      // find() (not findSubscription()). Getting these wrong throws a TypeError that
      // is NOT a PassboltSubscriptionError, which would misclassify Pro as community.
      const service = new FindSubscriptionKeyService(apiClientOptions);
      const result = await service.find();
      // A non-throwing response means a valid subscription → Pro. Cache it.
      AutomationEditionService._cached = result ? "pro" : "community";
      return AutomationEditionService._cached;
    } catch (error) {
      // A PassboltSubscriptionError means the subscription endpoint RESPONDED with
      // subscription data but flagged a status issue (expired, over-seat-limit,
      // payment required, HTTP 402). That endpoint only exists on Pro editions;
      // community servers don't expose it and fail differently. So this error
      // CONFIRMS Pro, an over-limit or expired Pro server is still Pro (Passbolt's
      // own UI keeps Pro features active with a warning). Cache it.
      if (error?.name === "PassboltSubscriptionError") {
        AutomationEditionService._cached = "pro";
        return AutomationEditionService._cached;
      }
      // Any other error (404 / 403 / network / not-yet-signed-in) is ambiguous.
      // Return community for THIS call but DO NOT cache it, so a later call (once the
      // session is fully established) can re-probe instead of being stuck on a
      // transient pre-login failure.
      return "community";
    }
  }

  /**
   * Invalidate the cache. Call when account/server binding changes
   * (sign-out, sign-in, account switch).
   */
  static invalidate() {
    AutomationEditionService._cached = null;
  }
}

AutomationEditionService._cached = null;

export default AutomationEditionService;
