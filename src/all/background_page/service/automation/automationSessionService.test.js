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

import AutomationSessionService from "./automationSessionService";

const KEY = "automationSession";

describe("AutomationSessionService", () => {
  beforeEach(async () => {
    await browser.storage.session.clear();
  });

  it("touch() mints a session with a UUID id and timestamps when none is active", async () => {
    const session = await AutomationSessionService.touch();
    expect(session.id).toMatch(/^[0-9a-f-]{36}$/);
    expect(typeof session.startedAt).toBe("string");
    expect(typeof session.lastSeenAt).toBe("string");
  });

  it("touch() continues the active session (one run = one id) and refreshes last-seen", async () => {
    const first = await AutomationSessionService.touch();
    const second = await AutomationSessionService.touch();
    expect(second.id).toBe(first.id);
    expect(second.startedAt).toBe(first.startedAt);
  });

  it("treats a session idle beyond the timeout as ended; the next touch() starts a fresh one", async () => {
    const stale = await AutomationSessionService.touch();
    // Backdate last-seen well beyond the idle timeout (>10 min).
    await browser.storage.session.set({
      [KEY]: { ...stale, lastSeenAt: new Date(Date.now() - 11 * 60 * 1000).toISOString() },
    });
    expect(await AutomationSessionService.current()).toBeNull(); // read-only: gone idle
    const fresh = await AutomationSessionService.touch();
    expect(fresh.id).not.toBe(stale.id);
  });

  it("clear() ends the session", async () => {
    await AutomationSessionService.touch();
    await AutomationSessionService.clear();
    expect(await AutomationSessionService.current()).toBeNull();
  });
});
