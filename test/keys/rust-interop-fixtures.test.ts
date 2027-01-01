import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { KeyId, MajikKey } from "../../src/majik-key.js";

const MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSPHRASE = "CrossLanguageInterop2027Passphrase!";
const OUTPUT_DIR = "interop-fixtures";

const NEW_PROFILES = [
  KeyId.ED448,
  KeyId.X448,
  KeyId.ECDSA_P256,
  KeyId.ECDSA_P384,
  KeyId.ECDSA_P521,
  KeyId.ECDSA_SECP256K1,
  KeyId.ECDSA_BRAINPOOL_P256R1,
  KeyId.ECDSA_BRAINPOOL_P384R1,
  KeyId.ECDSA_BRAINPOOL_P512R1,
  KeyId.RSA_2048,
  KeyId.RSA_3072,
  KeyId.RSA_4096,
  KeyId.COMPOSITE_ML_DSA_44_ED25519,
  KeyId.COMPOSITE_ML_DSA_65_ED25519,
  KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
] as const;


async function assertRustAccount(account: MajikKey): Promise<void> {
  expect(account.isUnlocked).toBe(false);
  await account.unlock(PASSPHRASE);

  for (const id of [
    ...NEW_PROFILES,
    KeyId.ML_DSA_44,
    KeyId.ML_KEM_512,
  ]) {
    expect(account.getPublicKey(id).byteLength).toBeGreaterThan(0);
  }

  const bundle = account.composeKeypair([KeyId.ML_DSA_44, KeyId.ML_KEM_512]);
  const publicFixture = readFileSync(
    new URL("../fixtures/interop/rust-mjkc-public.bin", import.meta.url),
  );
  expect(Buffer.from(bundle.public)).toEqual(publicFixture);

  const privateDigest = createHash("sha256")
    .update(bundle.private)
    .digest("hex");
  const expectedDigest = readFileSync(
    new URL("../fixtures/interop/rust-mjkc-private.sha256", import.meta.url),
    "utf8",
  ).trim();
  expect(privateDigest).toBe(expectedDigest);
  bundle.destroy();
}

describe("Rust 1.6.0 interoperability fixture export", () => {
  it(
    "exports TypeScript account JSON, MJKKEY v1 and an MJKC v1 bundle",
    async () => {
      const account = await MajikKey.create(
        MNEMONIC,
        PASSPHRASE,
        "Rust interoperability fixture",
        {
          keys: [
            ...NEW_PROFILES,
            KeyId.ML_DSA_44,
            KeyId.ML_KEM_512,
          ],
        },
      );

      mkdirSync(OUTPUT_DIR, { recursive: true });

      const bundle = account.composeKeypair([
        KeyId.ML_DSA_44,
        KeyId.ML_KEM_512,
      ]);
      const publicBundle = bundle.public;
      const privateBundle = bundle.private;
      writeFileSync(`${OUTPUT_DIR}/ts-mjkc-public.bin`, publicBundle);
      const privateDigest = createHash("sha256").update(privateBundle).digest("hex");
      writeFileSync(`${OUTPUT_DIR}/ts-mjkc-private.sha256`, `${privateDigest}\n`);
      publicBundle.fill(0);
      privateBundle.fill(0);
      bundle.destroy();

      const json = account.toJSON({ legacy: false });
      writeFileSync(
        `${OUTPUT_DIR}/ts-account.json`,
        JSON.stringify(json),
        "utf8",
      );

      const binary = account.toMJKKEYBytes();
      writeFileSync(`${OUTPUT_DIR}/ts-account.mjkkey`, binary);

      expect(account.isUnlocked).toBe(false);
      expect(NEW_PROFILES).toHaveLength(15);
      expect(binary.byteLength).toBeGreaterThan(64);
    },
    360_000,
  );

  it("imports Rust 1.6.0 account JSON and validates Rust MJKC v1 output", async () => {
    const json = readFileSync(
      new URL("../fixtures/interop/rust-account.json", import.meta.url),
      "utf8",
    );
    const account = MajikKey.fromJSON(json);
    await assertRustAccount(account);
  });

  it("imports Rust 1.6.0 MJKKEY v1 and validates Rust MJKC v1 output", async () => {
    const bytes = readFileSync(
      new URL("../fixtures/interop/rust-account.mjkkey", import.meta.url),
    );
    const account = await MajikKey.fromMJKKEY(new Uint8Array(bytes));
    await assertRustAccount(account);
  });

});
