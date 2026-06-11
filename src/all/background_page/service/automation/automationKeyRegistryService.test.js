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

import AutomationKeyRegistryService from "./automationKeyRegistryService";

async function generateSpkiB64(curve = "P-256") {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: curve }, true, ["sign", "verify"]);
  const spki = await crypto.subtle.exportKey("spki", kp.publicKey);
  return { kp, b64: Buffer.from(spki).toString("base64") };
}

function toPem(b64) {
  return `-----BEGIN PUBLIC KEY-----\n${b64.match(/.{1,64}/g).join("\n")}\n-----END PUBLIC KEY-----\n`;
}

describe("AutomationKeyRegistryService", () => {
  beforeEach(async () => {
    await browser.storage.local.clear();
  });

  it("enrolls a valid SPKI P-256 key", async () => {
    const { b64 } = await generateSpkiB64();
    const { id, record } = await AutomationKeyRegistryService.enroll({ label: "Automation prod", publicKey: b64 });
    expect(typeof id).toBe("string");
    expect(record.id).toBe(id);
    expect(record.label).toBe("Automation prod");
    expect(record.alg).toBe("ECDSA_P256");
    expect(record.revoked).toBe(false);
    expect(record.revokedAt).toBeNull();
    expect(record.lastUsedAt).toBeNull();
    expect(typeof record.publicKeySpki).toBe("string");
    expect(record.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    const fetched = await AutomationKeyRegistryService.getByKeyId(id);
    expect(fetched.id).toBe(id);
  });

  it("accepts a PEM-armored key (tolerant decode)", async () => {
    const { b64 } = await generateSpkiB64();
    const { id } = await AutomationKeyRegistryService.enroll({ label: "pem", publicKey: toPem(b64) });
    expect(await AutomationKeyRegistryService.getByKeyId(id)).not.toBeNull();
  });

  it("accepts base64url alphabet", async () => {
    const { b64 } = await generateSpkiB64();
    const b64url = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const { id } = await AutomationKeyRegistryService.enroll({ label: "b64url", publicKey: b64url });
    expect(await AutomationKeyRegistryService.getByKeyId(id)).not.toBeNull();
  });

  it("rejects a malformed public key", async () => {
    await expect(AutomationKeyRegistryService.enroll({ label: "x", publicKey: "not-a-key!!!" })).rejects.toThrow(
      "invalid_public_key",
    );
    expect(await AutomationKeyRegistryService.list()).toHaveLength(0);
  });

  it("rejects a wrong-curve (P-384) key", async () => {
    const { b64 } = await generateSpkiB64("P-384");
    await expect(AutomationKeyRegistryService.enroll({ label: "p384", publicKey: b64 })).rejects.toThrow(
      "invalid_public_key",
    );
  });

  it("rejects an empty or oversized label", async () => {
    const { b64 } = await generateSpkiB64();
    await expect(AutomationKeyRegistryService.enroll({ label: "", publicKey: b64 })).rejects.toThrow("invalid_label");
    await expect(AutomationKeyRegistryService.enroll({ label: "x".repeat(121), publicKey: b64 })).rejects.toThrow(
      "invalid_label",
    );
  });

  it("rejects an empty public key", async () => {
    await expect(AutomationKeyRegistryService.enroll({ label: "x", publicKey: "   " })).rejects.toThrow(
      "invalid_public_key",
    );
  });

  it("rejects a duplicate key", async () => {
    const { b64 } = await generateSpkiB64();
    await AutomationKeyRegistryService.enroll({ label: "one", publicKey: b64 });
    await expect(AutomationKeyRegistryService.enroll({ label: "two", publicKey: b64 })).rejects.toThrow(
      "duplicate_key",
    );
  });

  it("getByKeyId returns null for an unknown id", async () => {
    expect(await AutomationKeyRegistryService.getByKeyId("nope")).toBeNull();
    expect(await AutomationKeyRegistryService.getByKeyId("")).toBeNull();
  });

  it("revokes idempotently and reports unknown ids", async () => {
    const { b64 } = await generateSpkiB64();
    const { id } = await AutomationKeyRegistryService.enroll({ label: "rev", publicKey: b64 });
    expect(await AutomationKeyRegistryService.revoke(id)).toBe(true);
    const rec = await AutomationKeyRegistryService.getByKeyId(id);
    expect(rec.revoked).toBe(true);
    expect(typeof rec.revokedAt).toBe("string");
    expect(await AutomationKeyRegistryService.revoke(id)).toBe(true); // idempotent
    expect(await AutomationKeyRegistryService.revoke("unknown")).toBe(false);
  });

  it("allows re-enrolling key material once the prior record is revoked", async () => {
    const { b64 } = await generateSpkiB64();
    const { id } = await AutomationKeyRegistryService.enroll({ label: "one", publicKey: b64 });
    await AutomationKeyRegistryService.revoke(id);
    await expect(AutomationKeyRegistryService.enroll({ label: "again", publicKey: b64 })).resolves.toBeDefined();
  });

  it("remove() permanently deletes the record; unknown id → false", async () => {
    const { b64 } = await generateSpkiB64();
    const { id } = await AutomationKeyRegistryService.enroll({ label: "del", publicKey: b64 });
    expect(await AutomationKeyRegistryService.remove("unknown")).toBe(false);
    expect(await AutomationKeyRegistryService.remove(id)).toBe(true);
    expect(await AutomationKeyRegistryService.getByKeyId(id)).toBeNull();
    expect(await AutomationKeyRegistryService.list()).toHaveLength(0);
  });

  it("markUsed sets lastUsedAt", async () => {
    const { b64 } = await generateSpkiB64();
    const { id } = await AutomationKeyRegistryService.enroll({ label: "use", publicKey: b64 });
    await AutomationKeyRegistryService.markUsed(id);
    expect(typeof (await AutomationKeyRegistryService.getByKeyId(id)).lastUsedAt).toBe("string");
  });

  it("importVerifyKey round-trips against a real signature", async () => {
    const { kp, b64 } = await generateSpkiB64();
    const { record } = await AutomationKeyRegistryService.enroll({ label: "rt", publicKey: b64 });
    const data = new TextEncoder().encode("hello");
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, data);
    const key = await AutomationKeyRegistryService.importVerifyKey(record);
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, data)).toBe(true);
  });

  it("persists across store reloads and defaults to an empty store", async () => {
    expect(await AutomationKeyRegistryService.list()).toHaveLength(0);
    const { b64 } = await generateSpkiB64();
    await AutomationKeyRegistryService.enroll({ label: "persist", publicKey: b64 });
    expect(await AutomationKeyRegistryService.list()).toHaveLength(1);
  });

  describe("action scoping (least privilege)", () => {
    it("defaults an omitted scope to ALL actions", async () => {
      const { b64 } = await generateSpkiB64();
      const { record } = await AutomationKeyRegistryService.enroll({ label: "all", publicKey: b64 });
      expect(record.actions).toEqual(["extension_status", "autofill_by_uuid"]);
    });

    it("stores a requested subset in canonical order, dropping unknown values", async () => {
      const { b64 } = await generateSpkiB64();
      const { record } = await AutomationKeyRegistryService.enroll({
        label: "fill-only",
        publicKey: b64,
        actions: ["autofill_by_uuid", "bogus"], // a real subset + an unknown value to drop
      });
      expect(record.actions).toEqual(["autofill_by_uuid"]);
    });

    it("falls back to ALL when the requested scope is empty or all-unknown", async () => {
      const { b64: a } = await generateSpkiB64();
      const { record: r1 } = await AutomationKeyRegistryService.enroll({ label: "empty", publicKey: a, actions: [] });
      expect(r1.actions).toHaveLength(2);
      const { b64: b } = await generateSpkiB64();
      const { record: r2 } = await AutomationKeyRegistryService.enroll({
        label: "junk",
        publicKey: b,
        actions: ["nope"],
      });
      expect(r2.actions).toHaveLength(2);
    });

    it("recordAllowsAction: scoped key allows only its actions", () => {
      const record = { actions: ["extension_status"] };
      expect(AutomationKeyRegistryService.recordAllowsAction(record, "extension_status")).toBe(true);
      expect(AutomationKeyRegistryService.recordAllowsAction(record, "autofill_by_uuid")).toBe(false);
    });

    it("recordAllowsAction: a legacy record with no actions field is all-allowed (backward compatible)", () => {
      const legacy = { id: "k", label: "old" }; // enrolled before scoping → no actions field
      expect(AutomationKeyRegistryService.recordAllowsAction(legacy, "extension_status")).toBe(true);
      expect(AutomationKeyRegistryService.recordAllowsAction(legacy, "autofill_by_uuid")).toBe(true);
    });

    it("recordAllowsAction: a null record is denied (fail-closed)", () => {
      expect(AutomationKeyRegistryService.recordAllowsAction(null, "extension_status")).toBe(false);
    });
  });
});
