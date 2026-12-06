import { beforeAll, describe, expect, it } from "vitest";
import { MajikKey, KeyId, CORE_KEYS } from "../src/majik-key.js";
import { MJKKEY_HEADER_LENGTH, MJKKEY_MAGIC } from "../src/core/mjkkey/constants.js";
import { decodeMJKKEYCBOR } from "../src/core/mjkkey/cbor.js";
import { arrayToBase64 } from "../src/core/utils.js";

const PASSPHRASE = "MJKKEY-Test-Passphrase-2026!";
const CRYPTO_TIMEOUT = 360_000;

describe("MJKKEY v1", () => {
  let mnemonic: string;
  let key: MajikKey;
  let expectedSecrets = new Map<KeyId, Uint8Array>();

  beforeAll(async () => {
    mnemonic = await MajikKey.generateMnemonic();
    key = await MajikKey.create(mnemonic, PASSPHRASE, "MJKKEY Test", {
      keys: [KeyId.BTC],
    });
  }, CRYPTO_TIMEOUT);

  it(
    "exports only encrypted material and locks/zeroizes the source account before serialization",
    () => {
      const ids = [...CORE_KEYS, KeyId.BTC];
      const expected = new Map<KeyId, Uint8Array>();
      const liveReferences = new Map<KeyId, Uint8Array>();

      for (const id of ids) {
        if (!key.hasKey(id)) continue;
        const secret = key.getPrivateKey(id);
        expectedSecrets.set(id, Uint8Array.from(secret));
        liveReferences.set(id, secret);
      }

      const bytes = key.toMJKKEYBytes();

      expect(key.isLocked).toBe(true);
      for (const reference of liveReferences.values()) {
        expect(reference.every((byte) => byte === 0)).toBe(true);
      }

      expect(bytes.slice(0, MJKKEY_MAGIC.length)).toEqual(
        Uint8Array.from(MJKKEY_MAGIC),
      );
      expect(bytes[MJKKEY_MAGIC.length]).toBe(1);
      expect(bytes[MJKKEY_MAGIC.length + 1]).toBe(0);

      const payload = decodeMJKKEYCBOR(bytes.subarray(MJKKEY_HEADER_LENGTH)) as {
        version: number;
        id: Uint8Array;
        fingerprint: Uint8Array;
        salt: Uint8Array;
        backup: { iv: Uint8Array; ciphertext: Uint8Array; publicKey: Uint8Array };
        keys: Array<{
          id: string;
          publicKey: Uint8Array;
          encryptedSecretKey?: Uint8Array;
        }>;
      };
      expect(payload.version).toBe(1);
      expect(payload.id).toBeInstanceOf(Uint8Array);
      expect(payload.fingerprint).toBeInstanceOf(Uint8Array);
      expect(payload.salt).toBeInstanceOf(Uint8Array);
      expect(payload.backup.iv).toBeInstanceOf(Uint8Array);
      expect(payload.backup.ciphertext).toBeInstanceOf(Uint8Array);
      expect(payload.backup.publicKey).toBeInstanceOf(Uint8Array);

      for (const entry of payload.keys) {
        expect(entry.publicKey).toBeInstanceOf(Uint8Array);
        if (entry.encryptedSecretKey) {
          expect(entry.encryptedSecretKey).toBeInstanceOf(Uint8Array);
        }
      }
      expect(payload.keys.some((entry) => entry.id === KeyId.BTC)).toBe(true);

      // The new artifact is smaller than the compact JSON-compatible snapshot.
      const jsonBytes = new TextEncoder().encode(
        JSON.stringify(key.toJSON({ legacy: false })),
      );
      expect(bytes.byteLength).toBeLessThan(jsonBytes.byteLength);

      expect([...expectedSecrets.keys()]).toContain(KeyId.X25519);
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "round-trips identity and all stored keys, and always imports locked",
    async () => {
      const artifact = key.toMJKKEY();
      expect(artifact.type).toBe("application/vnd.majikah.mjkkey");
      expect(key.isLocked).toBe(true);

      const imported = await MajikKey.fromMJKKEY(artifact);
      expect(imported).toBeInstanceOf(MajikKey);
      expect(imported.isLocked).toBe(true);
      expect(imported.id).toBe(key.id);
      expect(imported.fingerprint).toBe(key.fingerprint);
      expect(imported.label).toBe(key.label);
      expect(imported.timestamp.toISOString()).toBe(key.timestamp.toISOString());
      expect(imported.mnemonicLanguage).toBe(key.mnemonicLanguage);
      expect(imported.kdfVersion).toBe(key.kdfVersion);
      expect(imported.availableKeys()).toEqual(key.availableKeys());
      expect(imported.backup).toBe(key.backup);

      await imported.unlock(PASSPHRASE);
      expect(imported.isUnlocked).toBe(true);
      for (const id of [...CORE_KEYS, KeyId.BTC]) {
        const expected = expectedSecrets.get(id);
        if (!expected) continue;
        expect(arrayToBase64(imported.getPrivateKey(id))).toBe(
          arrayToBase64(expected),
        );
      }
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "rejects a wrong passphrase without ever unlocking the imported account",
    async () => {
      const bytes = key.toMJKKEYBytes();
      const imported = await MajikKey.fromMJKKEY(bytes);

      await expect(imported.unlock("incorrect MJKKEY passphrase")).rejects.toThrow(
        /incorrect passphrase or corrupted data/i,
      );
      expect(imported.isLocked).toBe(true);

      await imported.unlock(PASSPHRASE);
      expect(imported.isUnlocked).toBe(true);
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "preserves the mnemonic recovery backup as a raw-binary nested CBOR map",
    async () => {
      const bytes = key.toMJKKEYBytes();
      const imported = await MajikKey.fromMJKKEY(bytes);
      const restored = await MajikKey.importFromMnemonicBackup(
        imported.backup,
        mnemonic,
        PASSPHRASE,
        "Recovered from MJKKEY",
        { keys: [KeyId.BTC] },
      );

      expect(restored.fingerprint).toBe(key.fingerprint);
      expect(restored.isUnlocked).toBe(true);
      expect(restored.hasKey(KeyId.BTC)).toBe(true);
    },
    CRYPTO_TIMEOUT,
  );

  it(
    "returns a Blob with the registered media type and accepts ArrayBuffer input",
    async () => {
      const source = MajikKey.fromJSON(key.toJSON({ legacy: false }));
      const blob = source.toMJKKEY();
      expect(blob).toBeInstanceOf(Blob);
      expect(blob.type).toBe("application/vnd.majikah.mjkkey");

      const arrayBuffer = await blob.arrayBuffer();
      const imported = await MajikKey.fromMJKKEY(arrayBuffer);
      expect(imported.isLocked).toBe(true);
      expect(imported.fingerprint).toBe(key.fingerprint);
    },
    CRYPTO_TIMEOUT,
  );
});
