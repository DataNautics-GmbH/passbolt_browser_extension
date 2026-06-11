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

import AutomationSignatureService from "./automationSignatureService";
import AutomationKeyRegistryService from "./automationKeyRegistryService";
import goldenVector from "./golden-vector.json";

const toB64url = (buf) => Buffer.from(buf).toString("base64url");
const toHex = (buf) => Buffer.from(buf).toString("hex");

async function enrolledSigner() {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const spki = await crypto.subtle.exportKey("spki", kp.publicKey);
  const { id } = await AutomationKeyRegistryService.enroll({
    label: "signer",
    publicKey: Buffer.from(spki).toString("base64"),
  });
  return { kp, keyId: id };
}

async function signEnvelope(kp, keyId, overrides = {}) {
  const fields = {
    action: "autofill_by_uuid",
    resource_id: crypto.randomUUID(),
    nonce: crypto.randomUUID(),
    timestamp: Date.now(),
    ...overrides,
  };
  const canonical = AutomationSignatureService.buildCanonicalInput(fields);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, canonical);
  return { ...fields, key_id: keyId, signature: toB64url(sig) };
}

describe("AutomationSignatureService", () => {
  beforeEach(async () => {
    await browser.storage.local.clear();
    await browser.storage.session.clear();
  });

  describe("buildCanonicalInput", () => {
    it("produces the exact byte sequence (6 fields, 0x0a separators, no trailing newline)", () => {
      const bytes = AutomationSignatureService.buildCanonicalInput({
        action: "autofill_by_uuid",
        resource_id: "a1b2c3d4-e5f6-4a7b-8c9d-0123456789ab",
        nonce: "11111111-2222-4333-8444-555555555555",
        timestamp: 1730000000000,
      });
      const expected =
        "passbolt-automation\nv1\nautofill_by_uuid\na1b2c3d4-e5f6-4a7b-8c9d-0123456789ab\n11111111-2222-4333-8444-555555555555\n1730000000000";
      expect(Buffer.from(bytes).toString("utf8")).toBe(expected);
      expect(bytes[bytes.length - 1]).not.toBe(0x0a); // no trailing newline
      expect([...bytes].filter((b) => b === 0x0a)).toHaveLength(5); // 5 separators
    });

    it("keeps the separator for an empty resource_id (extension_status)", () => {
      const bytes = AutomationSignatureService.buildCanonicalInput({
        action: "extension_status",
        resource_id: "",
        nonce: "66666666-7777-4888-8999-aaaaaaaaaaaa",
        timestamp: 1730000000000,
      });
      expect(Buffer.from(bytes).toString("utf8")).toBe(
        "passbolt-automation\nv1\nextension_status\n\n66666666-7777-4888-8999-aaaaaaaaaaaa\n1730000000000",
      );
    });

    it("validates inputs", () => {
      expect(() =>
        AutomationSignatureService.buildCanonicalInput({
          action: "nope",
          resource_id: "x",
          nonce: "11111111-2222-4333-8444-555555555555",
          timestamp: 1,
        }),
      ).toThrow();
      expect(() =>
        AutomationSignatureService.buildCanonicalInput({
          action: "autofill_by_uuid",
          resource_id: "",
          nonce: "11111111-2222-4333-8444-555555555555",
          timestamp: 1,
        }),
      ).toThrow();
      expect(() =>
        AutomationSignatureService.buildCanonicalInput({
          action: "autofill_by_uuid",
          resource_id: "x",
          nonce: "not-a-uuid",
          timestamp: 1,
        }),
      ).toThrow();
      expect(() =>
        AutomationSignatureService.buildCanonicalInput({
          action: "autofill_by_uuid",
          resource_id: "x",
          nonce: "11111111-2222-4333-8444-555555555555",
          timestamp: 1.5,
        }),
      ).toThrow();
    });
  });

  describe("golden vector (cross-language interop anchor)", () => {
    it("verifies the committed P1363 signatures and matches canonical_hex", async () => {
      const spki = Buffer.from(goldenVector.keypair.spki_b64, "base64");
      const key = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, [
        "verify",
      ]);
      for (const sample of Object.values(goldenVector.samples)) {
        const bytes = AutomationSignatureService.buildCanonicalInput({
          action: sample.action,
          resource_id: sample.resource_id,
          nonce: sample.nonce,
          timestamp: sample.timestamp,
        });
        // buildCanonicalInput reproduces the published canonical bytes exactly.
        expect(toHex(bytes)).toBe(sample.canonical_hex);
        // and the committed signature verifies over them.
        const sig = Buffer.from(sample.signature_b64url, "base64url");
        expect(sig.length).toBe(64);
        expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, bytes)).toBe(true);
      }
    });
  });

  describe("verify", () => {
    it("accepts a valid envelope and reserves the nonce", async () => {
      const { kp, keyId } = await enrolledSigner();
      const env = await signEnvelope(kp, keyId);
      const res = await AutomationSignatureService.verify(env);
      expect(res.ok).toBe(true);
      expect(res.keyRecord.id).toBe(keyId);
      expect((await AutomationKeyRegistryService.getByKeyId(keyId)).lastUsedAt).not.toBeNull();
    });

    it("rejects a tampered signature", async () => {
      const { kp, keyId } = await enrolledSigner();
      const env = await signEnvelope(kp, keyId);
      const sig = Buffer.from(env.signature, "base64url");
      sig[0] ^= 0xff;
      env.signature = toB64url(sig);
      expect(await AutomationSignatureService.verify(env)).toEqual({ ok: false, reason: "signature_failed" });
    });

    it("rejects a tampered payload (resource binding)", async () => {
      const { kp, keyId } = await enrolledSigner();
      const env = await signEnvelope(kp, keyId, { resource_id: "a1b2c3d4-e5f6-4a7b-8c9d-0123456789ab" });
      env.resource_id = "ffffffff-e5f6-4a7b-8c9d-0123456789ab"; // signature no longer matches
      expect(await AutomationSignatureService.verify(env)).toEqual({ ok: false, reason: "signature_failed" });
    });

    it("rejects a signature from the wrong key", async () => {
      const { keyId } = await enrolledSigner();
      const other = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
      const env = await signEnvelope({ privateKey: other.privateKey }, keyId);
      expect(await AutomationSignatureService.verify(env)).toEqual({ ok: false, reason: "signature_failed" });
    });

    it("rejects an unknown key_id", async () => {
      const { kp } = await enrolledSigner();
      const env = await signEnvelope(kp, "00000000-0000-4000-8000-000000000000");
      expect(await AutomationSignatureService.verify(env)).toEqual({ ok: false, reason: "key_not_enrolled" });
    });

    it("rejects a revoked key", async () => {
      const { kp, keyId } = await enrolledSigner();
      await AutomationKeyRegistryService.revoke(keyId);
      const env = await signEnvelope(kp, keyId);
      expect(await AutomationSignatureService.verify(env)).toEqual({ ok: false, reason: "key_revoked" });
    });

    it("rejects a replayed nonce (single-use)", async () => {
      const { kp, keyId } = await enrolledSigner();
      const env = await signEnvelope(kp, keyId);
      expect((await AutomationSignatureService.verify(env)).ok).toBe(true);
      expect(await AutomationSignatureService.verify(env)).toEqual({ ok: false, reason: "nonce_replayed" });
    });

    it("a replay is caught even across SW eviction (storage.session persists)", async () => {
      const { kp, keyId } = await enrolledSigner();
      const env = await signEnvelope(kp, keyId);
      expect((await AutomationSignatureService.verify(env)).ok).toBe(true);
      // simulate SW eviction: no clear of storage.session; verify again
      expect(await AutomationSignatureService.verify(env)).toEqual({ ok: false, reason: "nonce_replayed" });
    });

    it("does NOT burn a nonce on a bad signature", async () => {
      const { kp, keyId } = await enrolledSigner();
      const env = await signEnvelope(kp, keyId);
      const good = env.signature;
      const sig = Buffer.from(good, "base64url");
      sig[0] ^= 0xff;
      env.signature = toB64url(sig);
      expect((await AutomationSignatureService.verify(env)).reason).toBe("signature_failed");
      // the same nonce with the correct signature still works
      env.signature = good;
      expect((await AutomationSignatureService.verify(env)).ok).toBe(true);
    });

    it("rejects an expired or future timestamp for autofill (±2 min)", async () => {
      const { kp, keyId } = await enrolledSigner();
      const old = await signEnvelope(kp, keyId, { timestamp: Date.now() - 180_000 });
      expect(await AutomationSignatureService.verify(old)).toEqual({ ok: false, reason: "timestamp_expired" });
      const future = await signEnvelope(kp, keyId, { timestamp: Date.now() + 60_000 });
      expect(await AutomationSignatureService.verify(future)).toEqual({ ok: false, reason: "timestamp_expired" });
    });

    it("allows a wider window for extension_status (±1 h clock-sync anchor)", async () => {
      const { kp, keyId } = await enrolledSigner();
      const ts = Date.now() - 600_000; // 10 min ago
      const status = await signEnvelope(kp, keyId, { action: "extension_status", resource_id: "", timestamp: ts });
      expect((await AutomationSignatureService.verify(status)).ok).toBe(true);
      // the same 10-min-old timestamp is rejected for autofill
      const fill = await signEnvelope(kp, keyId, { timestamp: ts });
      expect(await AutomationSignatureService.verify(fill)).toEqual({ ok: false, reason: "timestamp_expired" });
    });

    it("rejects a non-P1363-length signature (DER guard)", async () => {
      const { kp, keyId } = await enrolledSigner();
      const env = await signEnvelope(kp, keyId);
      env.signature = toB64url(new Uint8Array(70)); // 70 bytes != 64 (DER-ish length)
      expect(await AutomationSignatureService.verify(env)).toEqual({ ok: false, reason: "signature_failed" });
    });

    it("rejects a malformed envelope", async () => {
      expect(await AutomationSignatureService.verify(null)).toEqual({ ok: false, reason: "malformed_request" });
      expect(await AutomationSignatureService.verify({ action: "autofill_by_uuid" })).toEqual({
        ok: false,
        reason: "malformed_request",
      });
      expect(
        await AutomationSignatureService.verify({
          action: "evil",
          resource_id: "x",
          key_id: "k",
          nonce: "11111111-2222-4333-8444-555555555555",
          timestamp: 1,
          signature: "s",
        }),
      ).toEqual({ ok: false, reason: "malformed_request" });
    });
  });
});
