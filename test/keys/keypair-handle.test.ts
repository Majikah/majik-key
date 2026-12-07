import { describe, expect, it } from "vitest";
import { mnemonicToSeedSync } from "@scure/bip39";
import { KeyId } from "../../src/core/keys/key-id";
import { deriveKeys } from "../../src/core/keys/key-impls";
import { MajikKeypair } from "../../src/core/keys/keypair-handle";
import V from "../../vectors/legacy-v1.vectors.json";

const source = deriveKeys(
  new Uint8Array(mnemonicToSeedSync(V.mnemonic)),
  [KeyId.ML_DSA_87],
).get(KeyId.ML_DSA_87)!;

const unlockedHandle = () =>
  new MajikKeypair(
    KeyId.ML_DSA_87,
    () => source.publicKey,
    () => source.secretKey,
    () => true,
  );

describe("MajikKeypair standalone serialization", () => {
  it("exports byte-array JSON and restores it without an explicit namespace", () => {
    const original = unlockedHandle();
    const json = original.toJSON();

    expect(json.id).toBe(KeyId.ML_DSA_87);
    expect(Array.isArray(json.public)).toBe(true);
    expect(Array.isArray(json.private)).toBe(true);

    const restored = MajikKeypair.fromJSON({
      public: json.public,
      private: json.private,
    });

    expect(restored.id).toBe(KeyId.ML_DSA_87);
    expect(restored.public).toEqual(source.publicKey);
    expect(restored.private).toEqual(source.secretKey);
  });

  it("exports and restores base64 JSON", () => {
    const json = unlockedHandle().toJSONBase64();
    const restored = MajikKeypair.fromJSON(json);

    expect(json.id).toBe(KeyId.ML_DSA_87);
    expect(typeof json.public).toBe("string");
    expect(typeof json.private).toBe("string");
    expect(restored.id).toBe(KeyId.ML_DSA_87);
    expect(restored.public).toEqual(source.publicKey);
    expect(restored.private).toEqual(source.secretKey);
  });

  it("accepts JSON strings and preserves byte material", () => {
    const serialized = JSON.stringify(unlockedHandle().toJSON());
    const restored = MajikKeypair.fromJSON(serialized);

    expect(restored.id).toBe(KeyId.ML_DSA_87);
    expect(restored.public).toEqual(source.publicKey);
    expect(restored.private).toEqual(source.secretKey);
  });

  it("round-trips deterministic CBOR", () => {
    const original = unlockedHandle();
    const first = original.toCBOR();
    const second = original.toCBOR();
    const restored = MajikKeypair.fromCBOR(first);

    expect(first).toEqual(second);
    expect(restored.id).toBe(KeyId.ML_DSA_87);
    expect(restored.public).toEqual(source.publicKey);
    expect(restored.private).toEqual(source.secretKey);
  });

  it("rejects an explicit namespace that does not match the key material", () => {
    const json = unlockedHandle().toJSON();

    expect(() =>
      MajikKeypair.fromJSON({
        id: KeyId.ED25519,
        public: json.public,
        private: json.private,
      }),
    ).toThrow(/does not match namespace/i);
  });

  it("rejects mismatched public/private material", () => {
    const json = unlockedHandle().toJSON();
    json.public[0] ^= 0xff;

    expect(() => MajikKeypair.fromJSON(json)).toThrow(/does not match/i);
  });

  it("requires an explicit namespace when secp256k1 material is ambiguous", () => {
    const bitcoin = deriveKeys(
      new Uint8Array(mnemonicToSeedSync(V.mnemonic)),
      [KeyId.BTC],
    ).get(KeyId.BTC)!;

    expect(() =>
      MajikKeypair.fromJSON({
        public: bitcoin.publicKey,
        private: bitcoin.secretKey,
      }),
    ).toThrow(/ambiguous/i);

    const restored = MajikKeypair.fromJSON({
      id: KeyId.BTC,
      public: bitcoin.publicKey,
      private: bitcoin.secretKey,
    });
    expect(restored.id).toBe(KeyId.BTC);
  });

  it("rejects oversized JSON and CBOR before decoding/copying", () => {
    expect(() =>
      MajikKeypair.fromJSON(" ".repeat(1024 * 1024 + 1)),
    ).toThrow(/1 MiB/i);

    expect(() =>
      MajikKeypair.fromCBOR(new Uint8Array(256 * 1024 + 1)),
    ).toThrow(/256 KiB|262144/i);
  });

  it("rejects accessor-backed and non-plain keypair objects without invoking getters", () => {
    let getterCalled = false;
    const accessorInput = {
      id: KeyId.ML_DSA_87,
      private: source.secretKey,
    };
    Object.defineProperty(accessorInput, "public", {
      enumerable: true,
      get() {
        getterCalled = true;
        throw new Error("getter should not run");
      },
    });

    expect(() => MajikKeypair.fromJSON(accessorInput as any)).toThrow(/data property|accessor/i);
    expect(getterCalled).toBe(false);
    expect(() => MajikKeypair.fromJSON(Object.create({ public: source.publicKey, private: source.secretKey }))).toThrow(/plain data object/i);
  });

  it("rejects malformed byte arrays and base64", () => {
    expect(() =>
      MajikKeypair.fromJSON({
        id: KeyId.ML_DSA_87,
        public: [0, -1, 256],
        private: [1, 2, 3],
      }),
    ).toThrow(/byte array/i);

    expect(() =>
      MajikKeypair.fromJSON({
        id: KeyId.ML_DSA_87,
        public: "%%%not-base64%%%",
        private: "AQID",
      }),
    ).toThrow(/base64/i);
  });

  it("rejects malformed CBOR and trailing data", () => {
    expect(() => MajikKeypair.fromCBOR(new Uint8Array([0xa0]))).toThrow();

    const encoded = unlockedHandle().toCBOR();
    const trailing = new Uint8Array(encoded.length + 1);
    trailing.set(encoded);
    trailing[trailing.length - 1] = 0;
    expect(() => MajikKeypair.fromCBOR(trailing)).toThrow(/Trailing data/i);
  });

  it("refuses every private-material export while locked", () => {
    const locked = new MajikKeypair(
      KeyId.ML_DSA_87,
      () => source.publicKey,
      () => {
        throw new Error("private accessor should not be called");
      },
      () => false,
    );

    expect(() => locked.toJSON()).toThrow(/locked/i);
    expect(() => locked.toJSONBase64()).toThrow(/locked/i);
    expect(() => locked.toCBOR()).toThrow(/locked/i);
  });
});
