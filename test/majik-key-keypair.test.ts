import { beforeAll, describe, expect, it } from "vitest";
import { MajikKey, KeyId } from "../src/majik-key";
import V from "../vectors/legacy-v1.vectors.json";

const PASSPHRASE = "StandaloneKeypairPassphrase123!";
const DESTINATION_PASSPHRASE = "DifferentDestinationVaultPassphrase123!";
const CRYPTO_TIMEOUT = 360_000;

describe("MajikKey.addKeypair()", () => {
  let source: MajikKey;
  let foreignSource: MajikKey;
  let foreignMnemonic: string;
  let destinationJSON: ReturnType<MajikKey["toJSON"]>;

  beforeAll(async () => {
    source = await MajikKey.create(
      V.mnemonic,
      PASSPHRASE,
      "Standalone keypair source",
      {
        keys: [
          KeyId.ML_DSA_44,
          KeyId.ML_DSA_65,
          KeyId.ML_KEM_512,
          KeyId.ML_KEM_1024,
        ],
      },
    );

    // A separate account created from the SAME phrase is a valid destination:
    // account identity is seed-derived, not passphrase- or file-derived.
    const destination = await MajikKey.create(
      V.mnemonic,
      DESTINATION_PASSPHRASE,
      "Standalone keypair destination",
    );
    destinationJSON = destination.toJSON({ legacy: false });

    foreignMnemonic = await MajikKey.generateMnemonic();
    foreignSource = await MajikKey.create(
      foreignMnemonic,
      PASSPHRASE,
      "Foreign standalone keypair source",
      { keys: [KeyId.ML_DSA_65] },
    );
  }, CRYPTO_TIMEOUT);

  const newDestination = (): MajikKey => MajikKey.fromJSON(destinationJSON);

  it(
    "imports an existing same-seed MajikKeypair instance into an unlocked account",
    async () => {
      const target = newDestination();
      await target.unlock(DESTINATION_PASSPHRASE);

      const sourcePair = source.getKeypair(KeyId.ML_DSA_65);
      const expectedPrivate = sourcePair.private.slice();
      const expectedPublic = sourcePair.public.slice();

      const added = await target.addKeypair(sourcePair, V.mnemonic, DESTINATION_PASSPHRASE);

      expect(added).toBe(KeyId.ML_DSA_65);
      expect(target.isUnlocked).toBe(true);
      expect(target.getPublicKey(KeyId.ML_DSA_65)).toEqual(expectedPublic);
      expect(target.getPrivateKey(KeyId.ML_DSA_65)).toEqual(expectedPrivate);

      await expect(
        target.addKeypair(sourcePair, V.mnemonic, DESTINATION_PASSPHRASE),
      ).rejects.toThrow(/already exists/i);
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "imports byte-array JSON and keeps the destination unlocked",
    async () => {
      const target = newDestination();
      await target.unlock(DESTINATION_PASSPHRASE);

      const json = source.getKeypair(KeyId.ML_DSA_44).toJSON();
      await target.addKeypair(json, V.mnemonic, DESTINATION_PASSPHRASE);

      expect(target.isUnlocked).toBe(true);
      expect(target.getPrivateKey(KeyId.ML_DSA_44)).toEqual(
        source.getPrivateKey(KeyId.ML_DSA_44),
      );
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "imports base64 JSON into a locked destination without unlocking it",
    async () => {
      const target = newDestination();
      const base64JSON = source.getKeypair(KeyId.ML_KEM_1024).toJSONBase64();

      await target.addKeypair(
        JSON.stringify(base64JSON),
        V.mnemonic,
        DESTINATION_PASSPHRASE,
      );

      expect(target.isLocked).toBe(true);
      await target.unlock(DESTINATION_PASSPHRASE);
      expect(target.getPrivateKey(KeyId.ML_KEM_1024)).toEqual(
        source.getPrivateKey(KeyId.ML_KEM_1024),
      );
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "imports CBOR bytes into an unlocked destination",
    async () => {
      const target = newDestination();
      await target.unlock(DESTINATION_PASSPHRASE);

      const pair = source.getKeypair(KeyId.ML_KEM_512);
      await target.addKeypair(pair.toCBOR(), V.mnemonic, DESTINATION_PASSPHRASE);

      expect(target.getPrivateKey(KeyId.ML_KEM_512)).toEqual(pair.private);
      expect(target.isUnlocked).toBe(true);
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "rejects a valid keypair from another mnemonic even when the destination passphrase is correct",
    async () => {
      const target = newDestination();
      await target.unlock(DESTINATION_PASSPHRASE);
      const before = JSON.stringify(target.toJSON({ legacy: false }));
      const foreignPair = foreignSource.getKeypair(KeyId.ML_DSA_65).toJSON();

      await expect(
        target.addKeypair(foreignPair, V.mnemonic, DESTINATION_PASSPHRASE),
      ).rejects.toThrow(/not derived from this account/i);

      expect(JSON.stringify(target.toJSON({ legacy: false }))).toBe(before);
      expect(target.hasKey(KeyId.ML_DSA_65)).toBe(false);
      expect(target.isUnlocked).toBe(true);
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "rejects a foreign recovery phrase before accepting an otherwise matching imported keypair",
    async () => {
      const target = newDestination();
      const before = JSON.stringify(target.toJSON({ legacy: false }));
      const sameSeedPair = source.getKeypair(KeyId.ML_DSA_65).toJSON();

      await expect(
        target.addKeypair(sameSeedPair, foreignMnemonic, DESTINATION_PASSPHRASE),
      ).rejects.toThrow(/does not belong to this account/i);

      expect(JSON.stringify(target.toJSON({ legacy: false }))).toBe(before);
      expect(target.isLocked).toBe(true);
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "does not mutate the registry when the destination passphrase is wrong",
    async () => {
      const target = newDestination();
      await target.unlock(DESTINATION_PASSPHRASE);
      const before = JSON.stringify(target.toJSON({ legacy: false }));
      const pair = source.getKeypair(KeyId.ML_DSA_65).toJSON();

      await expect(
        target.addKeypair(
          pair,
          V.mnemonic,
          "IncorrectStandalonePassphrase123!",
        ),
      ).rejects.toThrow(/decrypt|passphrase/i);

      expect(JSON.stringify(target.toJSON({ legacy: false }))).toBe(before);
      expect(target.isUnlocked).toBe(true);
    },
    CRYPTO_TIMEOUT,
  );

  it("rejects oversized mnemonic and passphrase inputs before derivation", async () => {
    const target = newDestination();
    const pair = source.getKeypair(KeyId.ML_DSA_65).toJSON();

    await expect(
      target.addKeypair(pair, "abandon ".repeat(600), DESTINATION_PASSPHRASE),
    ).rejects.toThrow(/maximum input length/i);

    await expect(
      target.addKeypair(pair, V.mnemonic, "p".repeat(4097)),
    ).rejects.toThrow(/maximum input length/i);

    expect(target.hasKey(KeyId.ML_DSA_65)).toBe(false);
    expect(target.isLocked).toBe(true);
  });

  it("rejects an invalid recovery phrase", async () => {
    const target = newDestination();
    const pair = source.getKeypair(KeyId.ML_DSA_65).toJSON();

    await expect(
      target.addKeypair(pair, "not a valid mnemonic", DESTINATION_PASSPHRASE),
    ).rejects.toThrow(/mnemonic/i);
    expect(target.hasKey(KeyId.ML_DSA_65)).toBe(false);
    expect(target.isLocked).toBe(true);
  });

  it("accepts only a stored registry key, not a derived view", async () => {
    const target = newDestination();
    const pair = {
      id: KeyId.SOL,
      public: source.getSolanaKeypairMaterial().publicKey,
      private: source.getSolanaKeypairMaterial().secretKey,
    };

    await expect(
      target.addKeypair(pair, V.mnemonic, DESTINATION_PASSPHRASE),
    ).rejects.toThrow(/derived view|stored key/i);
  });
});
