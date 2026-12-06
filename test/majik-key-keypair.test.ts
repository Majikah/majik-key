import { beforeAll, describe, expect, it } from "vitest";
import { MajikKey, KeyId } from "../src/majik-key";
import { arrayToBase64 } from "../src/core/utils";
import V from "../vectors/legacy-v1.vectors.json";

const PASSPHRASE = "StandaloneKeypairPassphrase123!";
const CRYPTO_TIMEOUT = 360_000;

describe("MajikKey.addKeypair()", () => {
  let source: MajikKey;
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

    const destination = await MajikKey.create(
      await MajikKey.generateMnemonic(),
      PASSPHRASE,
      "Standalone keypair destination",
    );
    destinationJSON = destination.toJSON({ legacy: false });
  }, CRYPTO_TIMEOUT);

  const newDestination = (): MajikKey => MajikKey.fromJSON(destinationJSON);

  it(
    "imports an existing MajikKeypair instance into an unlocked account",
    async () => {
      const target = newDestination();
      await target.unlock(PASSPHRASE);

      const sourcePair = source.getKeypair(KeyId.ML_DSA_65);
      const expectedPrivate = sourcePair.private.slice();

      const added = await target.addKeypair(sourcePair, PASSPHRASE);

      expect(added).toBe(KeyId.ML_DSA_65);
      expect(target.isUnlocked).toBe(true);
      expect(target.getPublicKey(KeyId.ML_DSA_65)).toEqual(sourcePair.public);
      expect(target.getPrivateKey(KeyId.ML_DSA_65)).toEqual(expectedPrivate);

      await expect(
        target.addKeypair(sourcePair, PASSPHRASE),
      ).rejects.toThrow(/already exists/i);
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "imports byte-array JSON and keeps the destination unlocked",
    async () => {
      const target = newDestination();
      await target.unlock(PASSPHRASE);

      const json = source.getKeypair(KeyId.ML_DSA_44).toJSON();
      await target.addKeypair(json, PASSPHRASE);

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

      await target.addKeypair(JSON.stringify(base64JSON), PASSPHRASE);

      expect(target.isLocked).toBe(true);
      await target.unlock(PASSPHRASE);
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
      await target.unlock(PASSPHRASE);

      const pair = source.getKeypair(KeyId.ML_KEM_512);
      await target.addKeypair(pair.toCBOR(), PASSPHRASE);

      expect(target.getPrivateKey(KeyId.ML_KEM_512)).toEqual(pair.private);
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "does not mutate the registry when the destination passphrase is wrong",
    async () => {
      const target = newDestination();
      await target.unlock(PASSPHRASE);
      const before = JSON.stringify(target.toJSON({ legacy: false }));
      const pair = source.getKeypair(KeyId.ML_DSA_65).toJSON();

      await expect(
        target.addKeypair(pair, "IncorrectStandalonePassphrase123!"),
      ).rejects.toThrow(/decrypt|passphrase/i);

      expect(JSON.stringify(target.toJSON({ legacy: false }))).toBe(before);
      expect(target.isUnlocked).toBe(true);
    },
    CRYPTO_TIMEOUT,
  );

  it("accepts only a stored registry key, not a derived view", async () => {
    const target = newDestination();
    await target.unlock(PASSPHRASE);

    const pair = {
      id: KeyId.SOL,
      public: source.getSolanaKeypairMaterial().publicKey,
      private: source.getSolanaKeypairMaterial().secretKey,
    };

    await expect(target.addKeypair(pair, PASSPHRASE)).rejects.toThrow(
      /derived view|stored key/i,
    );
  });
});
