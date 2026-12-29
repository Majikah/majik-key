import { describe, expect, it } from "vitest";
import { mnemonicToSeedSync } from "@scure/bip39";
import {
  constants,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
} from "node:crypto";
import { KeyId } from "../../src/core/keys/key-id.js";
import { deriveKeys } from "../../src/core/keys/key-impls.js";
import { deriveDeterministicRsaKeypair } from "../../src/core/keys/rsa-keygen.js";
import { deriveNistEcdsaKeypairFromSeed } from "../../src/core/keys/classical-key-impls.js";
import ECDSA_VECTORS from "../../vectors/classical-ecdsa-c2sp.vectors.json";
import RSA_VECTOR from "../../vectors/classical-rsa-c2sp.vectors.json";
import { validateKeypairInput } from "../../src/core/keys/keypair-validator.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { ed448 } from "@noble/curves/ed448.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  brainpoolP256r1,
  brainpoolP384r1,
  brainpoolP512r1,
} from "@noble/curves/misc.js";
import V from "../../vectors/legacy-v1.vectors.json";

const seed = (): Uint8Array => new Uint8Array(mnemonicToSeedSync(V.mnemonic));

describe("C2SP deterministic ECDSA interoperability vectors", () => {
  it.each(ECDSA_VECTORS.vectors)("$curve matches the published PKCS#8 test vector", (vector) => {
    const seed = Buffer.from(vector.seed, "base64");
    const pair = deriveNistEcdsaKeypairFromSeed(vector.keyId as KeyId, seed);
    const expectedPrivate = createPrivateKey({
      key: Buffer.from(vector.privateKeyPkcs8, "base64"),
      format: "der",
      type: "pkcs8",
    }).export({ format: "jwk" });

    const expectedSecret = Buffer.from(expectedPrivate.d!, "base64url");
    const expectedPublic = Buffer.concat([
      Buffer.from([0x04]),
      Buffer.from(expectedPrivate.x!, "base64url"),
      Buffer.from(expectedPrivate.y!, "base64url"),
    ]);

    expect(Buffer.from(pair.secretKey)).toEqual(expectedSecret);
    expect(Buffer.from(pair.publicKey)).toEqual(expectedPublic);
    pair.secretKey.fill(0);
    seed.fill(0);
    expectedSecret.fill(0);
    expectedPublic.fill(0);
  });
});

describe("C2SP deterministic RSA interoperability vectors", () => {
  it("matches the published RSA-2048 PKCS#8 test vector exactly", () => {
    const seed = Buffer.from(RSA_VECTOR.seed, "base64");
    const pair = deriveDeterministicRsaKeypair(seed, 2048);
    const privateKey = createPrivateKey({
      key: Buffer.from(pair.secretKey),
      format: "der",
      type: "pkcs1",
    });
    const expected = Buffer.from(RSA_VECTOR.privateKeyPkcs8, "base64");
    const actual = privateKey.export({ format: "der", type: "pkcs8" });
    const publicKey = createPublicKey(privateKey).export({
      format: "der",
      type: "pkcs1",
    });

    expect(actual).toEqual(expected);
    expect(publicKey).toEqual(Buffer.from(pair.publicKey));

    pair.secretKey.fill(0);
    seed.fill(0);
    expected.fill(0);
    actual.fill(0);
    publicKey.fill(0);
  });
});

describe("classical deterministic key implementations", () => {
  const cases = [
    { id: KeyId.ED448, label: "Ed448" },
    { id: KeyId.X448, label: "X448" },
    { id: KeyId.ECDSA_P256, label: "ECDSA P-256" },
    { id: KeyId.ECDSA_P384, label: "ECDSA P-384" },
    { id: KeyId.ECDSA_P521, label: "ECDSA P-521" },
    { id: KeyId.ECDSA_SECP256K1, label: "ECDSA secp256k1" },
    { id: KeyId.ECDSA_BRAINPOOL_P256R1, label: "ECDSA brainpoolP256r1" },
    { id: KeyId.ECDSA_BRAINPOOL_P384R1, label: "ECDSA brainpoolP384r1" },
    { id: KeyId.ECDSA_BRAINPOOL_P512R1, label: "ECDSA brainpoolP512r1" },
  ] as const;

  it.each(cases)("$label derives stable, non-empty public/private material", ({ id }) => {
    const input = seed();
    const original = input.slice();
    const first = deriveKeys(input, [id]).get(id);
    const second = deriveKeys(input, [id]).get(id);

    expect(first).toBeDefined();
    expect(second).toBeDefined();
    expect(first!.publicKey.length).toBeGreaterThan(0);
    expect(first!.secretKey.length).toBeGreaterThan(0);
    expect(first!.publicKey).toEqual(second!.publicKey);
    expect(first!.secretKey).toEqual(second!.secretKey);
    expect(input).toEqual(original);

    first!.secretKey.fill(0);
    second!.secretKey.fill(0);
    input.fill(0);
    original.fill(0);
  });

  it("derives NIST ECDSA public keys in uncompressed SEC1 form", () => {
    const pairs = deriveKeys(seed(), [
      KeyId.ECDSA_P256,
      KeyId.ECDSA_P384,
      KeyId.ECDSA_P521,
    ]);

    expect(pairs.get(KeyId.ECDSA_P256)!.publicKey).toHaveLength(65);
    expect(pairs.get(KeyId.ECDSA_P384)!.publicKey).toHaveLength(97);
    expect(pairs.get(KeyId.ECDSA_P521)!.publicKey).toHaveLength(133);

    for (const id of [KeyId.ECDSA_P256, KeyId.ECDSA_P384, KeyId.ECDSA_P521]) {
      pairs.get(id)!.secretKey.fill(0);
    }
  });

  it("produces ECDSA and Ed448 signatures that verify with their derived public keys", () => {
    const message = new TextEncoder().encode("Majik Key classical algorithm interoperability");
    const pairs = deriveKeys(seed(), [
      KeyId.ED448,
      KeyId.ECDSA_P256,
      KeyId.ECDSA_P384,
      KeyId.ECDSA_P521,
      KeyId.ECDSA_SECP256K1,
      KeyId.ECDSA_BRAINPOOL_P256R1,
      KeyId.ECDSA_BRAINPOOL_P384R1,
      KeyId.ECDSA_BRAINPOOL_P512R1,
    ]);

    const p256Pair = pairs.get(KeyId.ECDSA_P256)!;
    const validatedP256 = validateKeypairInput({
      id: KeyId.ECDSA_P256,
      public: p256Pair.publicKey,
      private: p256Pair.secretKey,
    });
    expect(validatedP256.id).toBe(KeyId.ECDSA_P256);
    validatedP256.privateKey.fill(0);

    const ed = pairs.get(KeyId.ED448)!;
    const edSignature = ed448.sign(message, ed.secretKey);
    expect(ed448.verify(edSignature, message, ed.publicKey)).toBe(true);

    const ecdsaCases = [
      [KeyId.ECDSA_P256, p256],
      [KeyId.ECDSA_P384, p384],
      [KeyId.ECDSA_P521, p521],
      [KeyId.ECDSA_SECP256K1, secp256k1],
      [KeyId.ECDSA_BRAINPOOL_P256R1, brainpoolP256r1],
      [KeyId.ECDSA_BRAINPOOL_P384R1, brainpoolP384r1],
      [KeyId.ECDSA_BRAINPOOL_P512R1, brainpoolP512r1],
    ] as const;

    for (const [id, algorithm] of ecdsaCases) {
      const pair = pairs.get(id)!;
      const signature = algorithm.sign(message, pair.secretKey);
      expect(algorithm.verify(signature, message, pair.publicKey)).toBe(true);
      pair.secretKey.fill(0);
    }
    ed.secretKey.fill(0);
  });

  it("creates deterministic RSA-2048 PKCS#1 key material usable by Node's RSA-PSS implementation", () => {
    const input = seed();
    const first = deriveKeys(input, [KeyId.RSA_2048]).get(KeyId.RSA_2048)!;
    const second = deriveKeys(input, [KeyId.RSA_2048]).get(KeyId.RSA_2048)!;

    expect(first.publicKey).toEqual(second.publicKey);
    expect(first.secretKey).toEqual(second.secretKey);

    const validatedRsa = validateKeypairInput({
      id: KeyId.RSA_2048,
      public: first.publicKey,
      private: first.secretKey,
    });
    expect(validatedRsa.id).toBe(KeyId.RSA_2048);
    validatedRsa.privateKey.fill(0);

    const privateKey = createPrivateKey({
      key: Buffer.from(first.secretKey),
      format: "der",
      type: "pkcs1",
    });
    const publicKey = createPublicKey({
      key: Buffer.from(first.publicKey),
      format: "der",
      type: "pkcs1",
    });
    const message = Buffer.from("Majik Key RSA-PSS interoperability");
    const signature = sign("sha256", message, {
      key: privateKey,
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength: 32,
    });

    expect(
      verify("sha256", message, {
        key: publicKey,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: 32,
      }, signature),
    ).toBe(true);

    first.secretKey.fill(0);
    second.secretKey.fill(0);
    input.fill(0);
  }, 360_000);
});
