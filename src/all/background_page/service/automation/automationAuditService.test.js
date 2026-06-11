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

import AutomationAuditService from "./automationAuditService";

// Append a record with an explicit sessionId (passing it avoids the live-session lookup).
async function add(event, sessionId) {
  return AutomationAuditService.append({ event, transport: "relay", status: "ok", sessionId });
}

describe("AutomationAuditService.clearSession", () => {
  beforeEach(async () => {
    await browser.storage.local.clear();
  });

  it("removes only the targeted session's records, leaving the others (and their seq)", async () => {
    await add("a", "S1");
    const b = await add("b", "S2");
    await add("c", "S1");

    const removed = await AutomationAuditService.clearSession("S1");
    expect(removed).toBe(true);

    const left = await AutomationAuditService.list();
    expect(left.map((r) => r.sessionId)).toEqual(["S2"]);
    expect(left[0].seq).toBe(b.seq); // surviving record keeps its monotonic seq
  });

  it("returns false and writes nothing when no record matches", async () => {
    await add("a", "S1");
    const removed = await AutomationAuditService.clearSession("does-not-exist");
    expect(removed).toBe(false);
    expect(await AutomationAuditService.list()).toHaveLength(1);
  });

  it("targets the no-session records (locked polls / pre-auth) when passed null", async () => {
    await add("locked-poll", null);
    await add("run", "S1");

    const removed = await AutomationAuditService.clearSession(null);
    expect(removed).toBe(true);

    const left = await AutomationAuditService.list();
    expect(left.map((r) => r.sessionId)).toEqual(["S1"]);
  });

  it("does not touch records that merely lack a session when a real id is targeted", async () => {
    await add("locked-poll", null);
    await add("run", "S1");

    const removed = await AutomationAuditService.clearSession("S1");
    expect(removed).toBe(true);

    const left = await AutomationAuditService.list();
    expect(left.map((r) => r.sessionId ?? null)).toEqual([null]);
  });
});

describe("AutomationAuditService.clearExcept", () => {
  beforeEach(async () => {
    await browser.storage.local.clear();
  });

  it("keeps only the active session's records, removing all the rest", async () => {
    await add("past-a", "S1");
    const keep = await add("active", "S-active");
    await add("past-poll", null);

    const removed = await AutomationAuditService.clearExcept("S-active");
    expect(removed).toBe(2);

    const left = await AutomationAuditService.list();
    expect(left.map((r) => r.sessionId)).toEqual(["S-active"]);
    expect(left[0].seq).toBe(keep.seq);
  });

  it("clears the whole log when keepSessionId is null (no active session to protect)", async () => {
    await add("a", "S1");
    await add("b", "S2");

    const removed = await AutomationAuditService.clearExcept(null);
    expect(removed).toBe(2);
    expect(await AutomationAuditService.list()).toHaveLength(0);
  });

  it("returns 0 and writes nothing when only the kept session is present", async () => {
    await add("only", "S-active");
    const removed = await AutomationAuditService.clearExcept("S-active");
    expect(removed).toBe(0);
    expect(await AutomationAuditService.list()).toHaveLength(1);
  });
});
