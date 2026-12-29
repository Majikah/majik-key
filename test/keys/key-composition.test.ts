import { beforeAll, describe, expect, it } from "vitest";
import { MajikKey, KeyId } from "../../src/majik-key.js";
import V from "../../vectors/legacy-v1.vectors.json";

const PASSPHRASE = "CompositeKeyBundlePassphrase123!";
const TIMEOUT = 360_000;

describe("MajikKey.composeKeypair()", () => {
  let account: MajikKey;

  beforeAll(async () => {
    account = await MajikKey.create(
      V.mnemonic,
      PASSPHRASE,
      "Composite key bundle test",
      {
        keys: [
          KeyId.ML_DSA_44,
          KeyId.ML_KEM_512,
          KeyId.SLH_DSA_SHA2_128S,
          KeyId.COMPOSITE_ML_DSA_65_ED25519,
        ],
      },
    );
  }, TIMEOUT);

  it("deduplicates while preserving first input order and emits a versioned MJKC bundle", () => {
    const bundle = account.composeKeypair([
      KeyId.ML_DSA_44,
      KeyId.SLH_DSA_SHA2_128S,
      KeyId.ML_DSA_44,
    ]);

    expect(bundle.id).toBe("cmp:pq-ml-dsa-44+pq-slh-dsa-sha2-128s");
    expect(bundle.algorithms).toEqual([
      KeyId.ML_DSA_44,
      KeyId.SLH_DSA_SHA2_128S,
    ]);
    expect(bundle.purpose).toBe("signature");
    expect(Array.from(bundle.public.subarray(0, 8))).toEqual([
      0x4d, 0x4a, 0x4b, 0x43, 1, 1, 0, 2,
    ]);
    expect(Array.from(bundle.private.subarray(0, 8))).toEqual([
      0x4d, 0x4a, 0x4b, 0x43, 1, 2, 0, 2,
    ]);

    const component = bundle.getComponent(KeyId.ML_DSA_44);
    expect(component.publicKey).toEqual(account.getPublicKey(KeyId.ML_DSA_44));
    expect(component.privateKey).toEqual(account.getPrivateKey(KeyId.ML_DSA_44));
    component.privateKey.fill(0);

    const exportedPrivate = bundle.private;
    expect(exportedPrivate.byteLength).toBeGreaterThan(8);
    exportedPrivate.fill(0);
    bundle.destroy();

    expect(() => bundle.public).toThrow(/destroyed/i);
    expect(() => bundle.private).toThrow(/destroyed/i);
    expect(() => bundle.getComponent(KeyId.ML_DSA_44)).toThrow(/destroyed/i);
  });

  it("requires every requested component to exist on the account", () => {
    expect(() =>
      account.composeKeypair([KeyId.ML_DSA_44, KeyId.X448]),
    ).toThrow(/not available/i);
  });

  it("rejects nested native RFC 10073 composite key identifiers", () => {
    expect(() =>
      account.composeKeypair([
        KeyId.COMPOSITE_ML_DSA_65_ED25519,
        KeyId.ML_DSA_44,
      ]),
    ).toThrow(/cannot be nested/i);

    expect(account.getKeypair(KeyId.COMPOSITE_ML_DSA_65_ED25519).id).toBe(
      KeyId.COMPOSITE_ML_DSA_65_ED25519,
    );
  });

  it("supports mixed non-wallet purposes and reports each purpose", () => {
    const bundle = account.composeKeypair([
      KeyId.ML_DSA_44,
      KeyId.ML_KEM_512,
      KeyId.SLH_DSA_SHA2_128S,
    ]);
    expect(bundle.purpose).toBe("mixed");
    expect(bundle.purposes).toEqual(["signature", "kem"]);
    expect(bundle.algorithms).toEqual([
      KeyId.ML_DSA_44,
      KeyId.ML_KEM_512,
      KeyId.SLH_DSA_SHA2_128S,
    ]);
    bundle.destroy();
  });

  it("requires the source account to be unlocked", async () => {
    account.lock();
    expect(() =>
      account.composeKeypair([KeyId.ML_DSA_44, KeyId.SLH_DSA_SHA2_128S]),
    ).toThrow(/locked/i);
    await account.unlock(PASSPHRASE);
    expect(account.isUnlocked).toBe(true);
  });
});
