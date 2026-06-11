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

import AutomationRateLimitService, { GLOBAL_CAPACITY, KEY_CAPACITY } from "./automationRateLimitService";

describe("AutomationRateLimitService", () => {
  beforeEach(async () => {
    await browser.storage.local.clear();
    await browser.storage.session.clear();
    jest.restoreAllMocks();
  });

  describe("checkGlobal", () => {
    it("allows up to the burst capacity then denies", async () => {
      // Pin time so the bucket cannot refill between consumes.
      jest.spyOn(Date, "now").mockReturnValue(1_000_000);
      for (let i = 0; i < GLOBAL_CAPACITY; i++) {
        const r = await AutomationRateLimitService.checkGlobal();
        expect(r.ok).toBe(true);
      }
      const denied = await AutomationRateLimitService.checkGlobal();
      expect(denied).toEqual({ ok: false, scope: "global" });
    });

    it("refills over time", async () => {
      const t0 = 2_000_000;
      const spy = jest.spyOn(Date, "now").mockReturnValue(t0);
      for (let i = 0; i < GLOBAL_CAPACITY; i++) {
        await AutomationRateLimitService.checkGlobal();
      }
      expect((await AutomationRateLimitService.checkGlobal()).ok).toBe(false);
      // Advance 1s, refill adds GLOBAL_REFILL_PER_SEC tokens, so the next call passes.
      spy.mockReturnValue(t0 + 1000);
      expect((await AutomationRateLimitService.checkGlobal()).ok).toBe(true);
    });
  });

  describe("checkKey", () => {
    it("is a no-op success for a null/empty key id", async () => {
      expect(await AutomationRateLimitService.checkKey(null)).toEqual({ ok: true });
      expect(await AutomationRateLimitService.checkKey("")).toEqual({ ok: true });
    });

    it("buckets per key independently and denies past capacity", async () => {
      jest.spyOn(Date, "now").mockReturnValue(3_000_000);
      for (let i = 0; i < KEY_CAPACITY; i++) {
        expect((await AutomationRateLimitService.checkKey("key-A")).ok).toBe(true);
      }
      // key-A is now exhausted...
      expect(await AutomationRateLimitService.checkKey("key-A")).toEqual({ ok: false, scope: "key" });
      // ...but a different key has its own full bucket.
      expect((await AutomationRateLimitService.checkKey("key-B")).ok).toBe(true);
    });

    it("does not consume the global bucket", async () => {
      jest.spyOn(Date, "now").mockReturnValue(4_000_000);
      for (let i = 0; i < KEY_CAPACITY + 5; i++) {
        await AutomationRateLimitService.checkKey("key-C");
      }
      // Global was never touched by checkKey.
      expect((await AutomationRateLimitService.checkGlobal()).ok).toBe(true);
    });
  });

  describe("noteDenial (aggregated audit)", () => {
    it("audits the first denial then suppresses within the window, carrying a running count", async () => {
      const t0 = 5_000_000;
      const spy = jest.spyOn(Date, "now").mockReturnValue(t0);
      expect(await AutomationRateLimitService.noteDenial("global")).toEqual({ audit: true, count: 1 });
      expect(await AutomationRateLimitService.noteDenial("global")).toEqual({ audit: false, count: 1 });
      expect(await AutomationRateLimitService.noteDenial("global")).toEqual({ audit: false, count: 2 });
      // After the window elapses, the next denial audits again with the accumulated count.
      spy.mockReturnValue(t0 + 31_000);
      expect(await AutomationRateLimitService.noteDenial("global")).toEqual({ audit: true, count: 3 });
    });

    it("tracks global and key scopes independently", async () => {
      jest.spyOn(Date, "now").mockReturnValue(6_000_000);
      expect((await AutomationRateLimitService.noteDenial("global")).audit).toBe(true);
      // a different scope is on its own window, so its first denial also audits
      expect((await AutomationRateLimitService.noteDenial("key")).audit).toBe(true);
    });
  });
});
