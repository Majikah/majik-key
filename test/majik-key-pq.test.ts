import { describe, it, expect } from "vitest";
import { hash } from "@stablelib/sha256";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as ed25519 from "@stablelib/ed25519";
import { p256 } from "@noble/curves/nist.js";
import { MajikKey, MajikKeypair, KeyId, CORE_KEYS } from "../src/majik-key";
import H from "../vectors/hkdf-v1.vectors.json";

const PASS = "Vector-Test-Passphrase-123!";
const sha = (u: Uint8Array) => Buffer.from(hash(u)).toString("base64");
const EXTRA = [
  KeyId.ML_KEM_1024,
  KeyId.ML_DSA_65,
  KeyId.SLH_DSA_SHAKE_128F,
  KeyId.FALCON_512,
];

function assertPq(k: MajikKey, ids: KeyId[]) {
  for (const id of ids) {
    const v = (H as any)[id];
    expect(sha(k.getPublicKey(id))).toBe(v.publicKeySha256);
    expect(sha(k.getPrivateKey(id))).toBe(v.secretKeySha256);
  }
}

describe("new algorithms on MajikKey", () => {
  it("create({keys}) → pinned keys, canonical order, usable, JSON round-trip", async () => {
    const k = await MajikKey.create(H.mnemonic, PASS, "pq", { keys: EXTRA });
    expect(k.availableKeys({ family: "pq" })).toEqual([
      KeyId.ML_KEM_768,
      KeyId.ML_KEM_1024,
      KeyId.ML_DSA_65,
      KeyId.ML_DSA_87,
      KeyId.SLH_DSA_SHAKE_128F,
      KeyId.FALCON_512,
    ]);
    expect(k.hasKeys([...CORE_KEYS, ...EXTRA])).toBe(true);
    assertPq(k, EXTRA);

    const kem = k.getKeypair(KeyId.ML_KEM_1024);
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(kem.public);
    expect(ml_kem1024.decapsulate(cipherText, kem.private)).toEqual(
      sharedSecret,
    );
    const dsa = k.getKeypair(KeyId.ML_DSA_65),
      msg = new TextEncoder().encode("hi");
    expect(
      ml_dsa65.verify(ml_dsa65.sign(msg, dsa.private), msg, dsa.public),
    ).toBe(true);
    expect(k.getKeypair(KeyId.FALCON_512).status).toBe("experimental");

    const json: any = k.toJSON({ legacy: false });
    expect(
      json.keys.find((e: any) => e.id === KeyId.ML_KEM_1024).derivation,
    ).toMatchObject({
      scheme: "hkdf-sha512-v1",
      info: "majik/v1/pq:ml-kem-1024",
    });
    const re = MajikKey.fromJSON(json);
    await re.unlock(PASS);
    assertPq(re, EXTRA);
    // the legacy flat fields never contain the new algorithms
    expect(Object.keys(k.toJSON() as any)).not.toContain("mlKemPublicKey1024");
  });

  it("addKeys adds new algorithms to an existing account and they persist", async () => {
    const k = await MajikKey.create(H.mnemonic, PASS);
    const added = await k.addKeys(
      [KeyId.ML_KEM_512, KeyId.ML_DSA_44, KeyId.ML_KEM_512],
      H.mnemonic,
      PASS,
    );
    expect(added).toEqual([KeyId.ML_KEM_512, KeyId.ML_DSA_44]);
    assertPq(k, added);
    k.lock();
    expect(() => k.getPrivateKey(KeyId.ML_KEM_512)).toThrow(/locked/);
    const re = MajikKey.fromJSON(k.toJSON());
    await re.unlock(PASS);
    assertPq(re, added);
    await re.updatePassphrase(PASS, "Another-Passphrase-789!");
    const re2 = MajikKey.fromJSON(re.toJSON({ legacy: false }));
    await re2.unlock("Another-Passphrase-789!");
    assertPq(re2, added);
  });

  it("creates an independent RFC 10073 ML-DSA-65 + ECDSA P-256 composite keypair", async () => {
    const k = await MajikKey.create(H.mnemonic, PASS, "composite-p256", {
      keys: [KeyId.ML_DSA_65, KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256],
    });
    const composite = k.getKeypair(KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256);
    const ml = ml_dsa65.keygen(composite.private.subarray(0, 32));

    try {
      expect(composite.public).toHaveLength(2017);
      expect(composite.private).toHaveLength(64);
      expect(composite.public.subarray(0, 1952)).toEqual(ml.publicKey);
      expect(composite.public.subarray(0, 1952)).not.toEqual(
        k.getPublicKey(KeyId.ML_DSA_65),
      );
      expect(composite.public[1952]).toBe(0x04);
      expect(
        p256.utils.isValidSecretKey(composite.private.subarray(32, 64)),
      ).toBe(true);
      expect(composite.public.subarray(1952)).toEqual(
        p256.getPublicKey(composite.private.subarray(32, 64), false),
      );
    } finally {
      ml.secretKey.fill(0);
      ml.publicKey.fill(0);
    }

    const exported = k.toJSON({ legacy: false });
    const restored = MajikKey.fromJSON(exported);
    await restored.unlock(PASS);
    expect(restored.getPublicKey(KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256)).toEqual(
      composite.public,
    );
    expect(
      restored.getPrivateKey(KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256),
    ).toEqual(composite.private);
    restored.lock();
    k.lock();
  });

  it("creates an independent RFC 10073 ML-DSA-65 + Ed25519 composite keypair", async () => {
    const k = await MajikKey.create(H.mnemonic, PASS, "composite", {
      keys: [KeyId.ML_DSA_65, KeyId.COMPOSITE_ML_DSA_65_ED25519],
    });
    const composite = k.getKeypair(KeyId.COMPOSITE_ML_DSA_65_ED25519);
    expect(composite.public).toHaveLength(1984);
    expect(composite.private).toHaveLength(64);

    const mlSeed = composite.private.subarray(0, 32);
    const edSeed = composite.private.subarray(32, 64);
    const ml = ml_dsa65.keygen(mlSeed);
    const ed = ed25519.generateKeyPairFromSeed(edSeed);
    try {
      expect(composite.public.subarray(0, 1952)).toEqual(ml.publicKey);
      expect(composite.public.subarray(1952)).toEqual(ed.publicKey);
      expect(composite.public.subarray(0, 1952)).not.toEqual(
        k.getPublicKey(KeyId.ML_DSA_65),
      );
      expect(composite.public.subarray(1952)).not.toEqual(
        k.getPublicKey(KeyId.ED25519),
      );
    } finally {
      ml.secretKey.fill(0);
      ed.secretKey.fill(0);
      ed.publicKey.fill(0);
    }

    const exported = k.toJSON({ legacy: false });
    const restored = MajikKey.fromJSON(exported);
    await restored.unlock(PASS);
    expect(restored.getPublicKey(KeyId.COMPOSITE_ML_DSA_65_ED25519)).toEqual(
      composite.public,
    );
    expect(restored.getPrivateKey(KeyId.COMPOSITE_ML_DSA_65_ED25519)).toEqual(
      composite.private,
    );
    restored.lock();
    k.lock();
  });

  it("creates an independent RFC 10073 ML-DSA-44 + Ed25519 composite keypair", async () => {
    const k = await MajikKey.create(H.mnemonic, PASS, "composite-44", {
      keys: [KeyId.ML_DSA_44, KeyId.COMPOSITE_ML_DSA_44_ED25519],
    });
    const composite = k.getKeypair(KeyId.COMPOSITE_ML_DSA_44_ED25519);
    expect(composite.public).toHaveLength(1344);
    expect(composite.private).toHaveLength(64);

    const mlSeed = composite.private.subarray(0, 32);
    const edSeed = composite.private.subarray(32, 64);
    const ml = ml_dsa44.keygen(mlSeed);
    const ed = ed25519.generateKeyPairFromSeed(edSeed);
    try {
      expect(composite.public.subarray(0, 1312)).toEqual(ml.publicKey);
      expect(composite.public.subarray(1312)).toEqual(ed.publicKey);
      expect(composite.public.subarray(0, 1312)).not.toEqual(
        k.getPublicKey(KeyId.ML_DSA_44),
      );
      expect(composite.public.subarray(1312)).not.toEqual(
        k.getPublicKey(KeyId.ED25519),
      );
    } finally {
      ml.secretKey.fill(0);
      ed.secretKey.fill(0);
      ed.publicKey.fill(0);
    }

    const exported = k.toJSON({ legacy: false });
    const restored = MajikKey.fromJSON(exported);
    await restored.unlock(PASS);
    expect(restored.getPublicKey(KeyId.COMPOSITE_ML_DSA_44_ED25519)).toEqual(
      composite.public,
    );
    expect(restored.getPrivateKey(KeyId.COMPOSITE_ML_DSA_44_ED25519)).toEqual(
      composite.private,
    );
    restored.lock();
    k.lock();
  });

  it("keeps all RFC 10073 composite profiles distinct across components and standalone key slots", async () => {
    const ids = [
      KeyId.COMPOSITE_ML_DSA_44_ED25519,
      KeyId.COMPOSITE_ML_DSA_65_ED25519,
      KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
    ] as const;
    const account = await MajikKey.create(
      H.mnemonic,
      PASS,
      "composite-component-isolation",
    );
    const expectedPrivate = new Map<KeyId, Uint8Array>();
    let liveSecrets: Uint8Array[] = [];
    let restored: MajikKey | undefined;
    let restoredSecrets: Uint8Array[] = [];

    try {
      const added = await account.addKeys(ids, H.mnemonic, PASS);
      expect(added).toEqual(ids);
      expect(account.hasKeys(ids)).toBe(true);

      // A composite identifier stores one dedicated composite keypair. It
      // does not silently add its components as standalone registry entries.
      expect(account.hasKey(KeyId.ML_DSA_44)).toBe(false);
      expect(account.hasKey(KeyId.ML_DSA_65)).toBe(false);

      const c44 = account.getKeypair(KeyId.COMPOSITE_ML_DSA_44_ED25519);
      const c65Ed = account.getKeypair(KeyId.COMPOSITE_ML_DSA_65_ED25519);
      const c65P256 = account.getKeypair(KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256);

      expect(c44.public).toHaveLength(1344);
      expect(c44.private).toHaveLength(64);
      expect(c65Ed.public).toHaveLength(1984);
      expect(c65Ed.private).toHaveLength(64);
      expect(c65P256.public).toHaveLength(2017);
      expect(c65P256.private).toHaveLength(64);

      // The shared algorithm components are independently derived for each
      // composite identity; equal component algorithms do not imply key reuse.
      expect(c44.private.subarray(32, 64)).not.toEqual(
        c65Ed.private.subarray(32, 64),
      );
      expect(c65Ed.private.subarray(0, 32)).not.toEqual(
        c65P256.private.subarray(0, 32),
      );
      expect(c65Ed.public.subarray(0, 1952)).not.toEqual(
        c65P256.public.subarray(0, 1952),
      );
      expect(c44.public.subarray(1312, 1344)).not.toEqual(
        account.getPublicKey(KeyId.ED25519),
      );
      expect(c65Ed.public.subarray(1952, 1984)).not.toEqual(
        account.getPublicKey(KeyId.ED25519),
      );

      // Composite component bytes cannot be relabelled as a standalone
      // Ed25519 or ML-DSA-65 keypair.
      expect(() => MajikKeypair.fromJSON({
        id: KeyId.ED25519,
        public: c65Ed.public.subarray(1952, 1984),
        private: c65Ed.private.subarray(32, 64),
      })).toThrow();
      expect(() => MajikKeypair.fromJSON({
        id: KeyId.ML_DSA_65,
        public: c65Ed.public.subarray(0, 1952),
        private: c65Ed.private.subarray(0, 32),
      })).toThrow();

      liveSecrets = ids.map((id) => account.getPrivateKey(id));
      for (const id of ids) {
        expectedPrivate.set(id, Uint8Array.from(account.getPrivateKey(id)));
      }

      // lock() zeroizes the account-owned composite material and invalidates
      // handles that were obtained before the lock.
      account.lock();
      expect(liveSecrets.every((value) => value.every((byte) => byte === 0))).toBe(true);
      expect(() => c44.private).toThrow(/locked/i);
      expect(() => account.getPrivateKey(KeyId.COMPOSITE_ML_DSA_65_ED25519)).toThrow(/locked/i);

      // Encrypted account serialization preserves every composite key while
      // requiring a fresh unlock before private material becomes available.
      restored = MajikKey.fromJSON(account.toJSON({ legacy: false }));
      expect(restored.isLocked).toBe(true);
      expect(restored.hasKeys(ids)).toBe(true);
      expect(restored.getPublicKey(KeyId.COMPOSITE_ML_DSA_44_ED25519)).toEqual(
        c44.public,
      );
      expect(() => restored!.getPrivateKey(KeyId.COMPOSITE_ML_DSA_44_ED25519)).toThrow(/locked/i);

      await restored.unlock(PASS);
      for (const id of ids) {
        expect(restored.getPrivateKey(id)).toEqual(expectedPrivate.get(id));
      }

      restoredSecrets = ids.map((id) => restored!.getPrivateKey(id));
      restored.lock();
      expect(restoredSecrets.every((value) => value.every((byte) => byte === 0))).toBe(true);
    } finally {
      account.lock();
      restored?.lock();
      for (const value of expectedPrivate.values()) value.fill(0);
    }
  });
});
