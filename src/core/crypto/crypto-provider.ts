// crypto-provider.ts from @majikah/majik-key
import * as ed25519 from "@stablelib/ed25519";
import ed2curve from "ed2curve";
import { AES } from "@stablelib/aes";
import { GCM } from "@stablelib/gcm";
import { deriveKey } from "@stablelib/pbkdf2";
import { hash, SHA256 } from "@stablelib/sha256";
import * as x25519 from "@stablelib/x25519";
import { arrayToBase64 } from "../utils.js";
import { argon2id as nobleArgon2id } from "@noble/hashes/argon2.js";
import { KDF_PROFILES } from "./constants.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { argon2id as hashWasmArgon2id } from "hash-wasm";

const secureGetRandomValues = crypto.getRandomValues.bind(crypto);
const secureFill = Uint8Array.prototype.fill;

/** AES-GCM initialization-vector length in bytes. */
export const IV_LENGTH = 12;

/** Generate cryptographically secure random bytes using the active runtime provider.
 * @param len Number of bytes to generate.
 * @returns A newly allocated random byte buffer.
 */
export function generateRandomBytes(len: number): Uint8Array {
  const b = new Uint8Array(len);
  secureGetRandomValues(b);
  return b;
}

/** Generate a random Ed25519 keypair for ephemeral or test-only workflows. */
export function generateEd25519Keypair() {
  const ed = ed25519.generateKeyPair();
  const pkCurve = ed2curve.convertPublicKey(ed.publicKey);
  const skCurve = ed2curve.convertSecretKey(ed.secretKey);
  return {
    edPublic: ed.publicKey,
    edSecret: ed.secretKey,
    xPublic: pkCurve ? new Uint8Array(pkCurve) : null,
    xSecret: skCurve ? new Uint8Array(skCurve) : null,
  };
}

/** Deterministically derive an Ed25519 keypair from a 32-byte seed.
 * @param seed32 Ed25519 seed bytes; callers own and should clear temporary copies.
 */
export function deriveEd25519FromSeed(seed32: Uint8Array) {
  const ed = ed25519.generateKeyPairFromSeed(seed32);
  const pkCurve = ed2curve.convertPublicKey(ed.publicKey);
  const skCurve = ed2curve.convertSecretKey(ed.secretKey);
  return {
    edPublic: ed.publicKey,
    edSecret: ed.secretKey,
    xPublic: pkCurve ? new Uint8Array(pkCurve) : null,
    xSecret: skCurve ? new Uint8Array(skCurve) : null,
  };
}

/** Return the Base64-encoded SHA-256 fingerprint of raw X25519 public-key bytes. */
export function fingerprintFromPublicRaw(rawPublic: Uint8Array): string {
  const digest = hash(rawPublic);
  return arrayToBase64(digest);
}

/** Encrypt bytes with AES-256-GCM using a caller-supplied IV.
 * @param key 32-byte AES key.
 * @param iv 12-byte GCM IV; it must be unique for each encryption under a key.
 * @param plaintext Data to encrypt.
 * @returns Ciphertext with the authentication tag appended.
 */
export function aesGcmEncrypt(
  keyBytes: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  const aes = new AES(keyBytes);
  const gcm = new GCM(aes);
  return gcm.seal(iv, plaintext);
}

/** Authenticate and decrypt AES-256-GCM ciphertext.
 * @param key 32-byte AES key.
 * @param iv 12-byte GCM IV used during encryption.
 * @param ciphertext Ciphertext with its appended authentication tag.
 * @returns Plaintext bytes, or `undefined` when authentication fails.
 */
export function aesGcmDecrypt(
  keyBytes: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array | null {
  const aes = new AES(keyBytes);
  const gcm = new GCM(aes);
  const result = gcm.open(iv, ciphertext);
  if (!result) return null;
  try {
    return new Uint8Array(result);
  } finally {
    secureFill.call(result, 0);
  }
}

// ─── WASM-first Argon2id with @noble/hashes fallback ─────────────────────────

/**
 * null  = not yet probed
 * true  = hash-wasm loaded and verified
 * false = hash-wasm unavailable or broken — use noble fallback
 */
let _wasmAvailable: boolean | null = null;

async function _probeWasm(): Promise<boolean> {
  // Never run WASM probe on server — KDF only runs client-side
  if (typeof window === "undefined") return false;

  try {
    // Cheap smoke-test: tiny params, just proves the WASM module loads & runs
    await hashWasmArgon2id({
      password: new Uint8Array(4),
      salt: new Uint8Array(8),
      memorySize: 8,
      iterations: 1,
      parallelism: 1,
      hashLength: 4,
      outputType: "binary",
    });
    return true;
  } catch {
    return false;
  }
}

async function _argon2idWasm(
  input: Uint8Array,
  salt: Uint8Array,
  params: { m: number; t: number; p: number; dkLen: number },
): Promise<Uint8Array> {
  return hashWasmArgon2id({
    password: input,
    salt,
    memorySize: params.m,
    iterations: params.t,
    parallelism: params.p,
    hashLength: params.dkLen,
    outputType: "binary",
  });
}

function _argon2idNoble(
  input: Uint8Array,
  salt: Uint8Array,
  params: { m: number; t: number; p: number; dkLen: number },
): Uint8Array {
  return nobleArgon2id(input, salt, params);
}

/**
 * Internal: WASM-first argon2id with automatic noble fallback.
 * Probes WASM once per session and caches the result.
 * Falls back silently on any failure — output is always identical.
 */
async function _argon2id(
  input: Uint8Array,
  salt: Uint8Array,
  params: { m: number; t: number; p: number; dkLen: number },
): Promise<Uint8Array> {
  // First call: probe WASM availability
  if (_wasmAvailable === null) {
    _wasmAvailable = await _probeWasm();
    if (!_wasmAvailable) {
      console.warn(
        "[@majikah/majik-key/crypto] hash-wasm unavailable, using @noble/hashes argon2id fallback",
      );
    }
  }

  if (_wasmAvailable) {
    try {
      return await _argon2idWasm(input, salt, params);
    } catch (err) {
      // WASM loaded but failed at runtime (e.g. OOM, corrupted module)
      // Flip flag so we stop trying for the rest of this session
      _wasmAvailable = false;
      console.warn(
        "[@majikah/majik-key/crypto] hash-wasm runtime failure, falling back to @noble/hashes",
        err,
      );
    }
  }

  return _argon2idNoble(input, salt, params);
}

// ─── KDF v2: Argon2id (current) ───────────────────────────────────────────────

/**
 * Derive a 32-byte AES key from a user passphrase using Argon2id.
 * WASM-accelerated via hash-wasm when available, falls back to @noble/hashes.
 *
 * @param passphrase - The user's passphrase (plaintext string)
 * @param salt       - Per-identity random salt (32 bytes recommended)
 * @returns          - 32-byte key suitable for AES-256-GCM
 */
/** Derive the 256-bit account-vault key from a passphrase using the current Argon2id profile. */
export async function deriveKeyFromPassphraseArgon2(
  passphrase: string,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const pw = new TextEncoder().encode(passphrase);
  let result: Uint8Array | undefined;
  try {
    result = await _argon2id(pw, salt, KDF_PROFILES.VAULT_ARGON2ID_V2);
    return new Uint8Array(result);
  } finally {
    secureFill.call(pw, 0);
    if (result) secureFill.call(result, 0);
  }
}
/**
 * Derive a 32-byte AES key from a BIP-39 mnemonic using Argon2id.
 * WASM-accelerated via hash-wasm when available, falls back to @noble/hashes.
 *
 * @param mnemonic - The 12-word BIP-39 mnemonic (plaintext string)
 * @param salt     - Domain-separator salt (can be a fixed constant)
 * @returns        - 32-byte key suitable for AES-256-GCM
 */
/** Derive the 256-bit mnemonic-backup key using the dedicated Argon2id backup profile. */
export async function deriveKeyFromMnemonicArgon2(
  mnemonic: string,
  salt: Uint8Array,
): Promise<Uint8Array> {
  const m = new TextEncoder().encode(mnemonic);
  let result: Uint8Array | undefined;
  try {
    result = await _argon2id(m, salt, KDF_PROFILES.BACKUP_ARGON2ID_V2);
    return new Uint8Array(result); // Detach from the WASM/native result buffer.
  } finally {
    secureFill.call(m, 0);
    if (result) secureFill.call(result, 0);
  }
}

// ─── KDF v1: PBKDF2-SHA256 (legacy — do not use for new operations) ───────────

/**
 * @deprecated KDF v1. Kept for reading existing accounts created before the
 * Argon2id migration. Do NOT use this for new key derivation or re-encryption.
 * When an existing account's passphrase is changed, it will automatically
 * be re-encrypted with Argon2id (kdfVersion: 2).
 */
export function deriveKeyFromPassphrase(
  passphrase: string,
  salt: Uint8Array,
  iterations = KDF_PROFILES.VAULT_PBKDF2_V1.iterations,
  keyLen = KDF_PROFILES.VAULT_PBKDF2_V1.keyLength,
): Uint8Array {
  const pw = new TextEncoder().encode(passphrase);
  try {
    return deriveKey(SHA256, pw, salt, iterations, keyLen);
  } finally {
    secureFill.call(pw, 0);
  }
}

/**
 * @deprecated KDF v1. Kept for importing mnemonic backups created before the
 * Argon2id migration. Do NOT use this for new backup exports.
 */
export function deriveKeyFromMnemonic(
  mnemonic: string,
  salt: Uint8Array,
  iterations = KDF_PROFILES.BACKUP_PBKDF2_V1.iterations,
  keyLen = KDF_PROFILES.BACKUP_PBKDF2_V1.keyLength,
): Uint8Array {
  const m = new TextEncoder().encode(mnemonic);
  try {
    return deriveKey(SHA256, m, salt, iterations, keyLen);
  } finally {
    secureFill.call(m, 0);
  }
}

/**
 * Derive an X25519 shared secret using the strict StableLib API.
 *
 * Inputs are copied and checked for the RFC 7748 32-byte encoding. The
 * implementation rejects an all-zero shared secret, which can result from
 * low-order peer public inputs. Callers MUST feed the result into a
 * protocol-specific KDF with transcript/context binding; this raw primitive
 * does not authenticate the peer or provide a complete secure channel.
 */
export function x25519SharedSecret(
  privRaw: Uint8Array,
  pubRaw: Uint8Array,
): Uint8Array {
  if (!(privRaw instanceof Uint8Array) || privRaw.length !== 32) {
    throw new TypeError("X25519 private key must be exactly 32 bytes");
  }
  if (!(pubRaw instanceof Uint8Array) || pubRaw.length !== 32) {
    throw new TypeError("X25519 public key must be exactly 32 bytes");
  }

  const priv = new Uint8Array(privRaw);
  const pub = new Uint8Array(pubRaw);
  try {
    return x25519.sharedKey(priv, pub, true);
  } finally {
    secureFill.call(priv, 0);
    secureFill.call(pub, 0);
  }
}

/** Compute a SHA-256 digest of UTF-8 text and return the digest as Base64. */
export function sha256(input: string): string {
  const hashed = hash(new TextEncoder().encode(input));
  return arrayToBase64(hashed);
}

// ─── ML-KEM-768: Post-Quantum Key Encapsulation ───────────────────────────────

/**
 * Derive a deterministic ML-KEM-768 keypair from a BIP-39 mnemonic seed.
 *
 * How the seed mapping works (from the noble source):
 *   ml_kem768.keygen(seed) where seed = 64 bytes
 *   └── seed.subarray(0, 32) → KPKE key generation (lattice matrix expansion)
 *   └── seed.subarray(32)    → stored as `z` in secret key (implicit rejection)
 *
 * BIP-39 seed mapping:
 *   mnemonicToSeedSync(mnemonic) → 64 bytes (PBKDF2-SHA512 of mnemonic)
 *   ├── seed[0..32]  → Ed25519 keypair → X25519 via ed2curve  (existing)
 *   └── seed[0..64]  → ML-KEM-768 keypair                     (new, uses full 64 bytes)
 *
 * IMPORTANT: ML-KEM gets the FULL 64-byte BIP-39 seed, not just the first 32.
 * This gives ML-KEM its own 64 bits of additional entropy (seed[32..64]) for
 * the implicit rejection parameter `z`, completely independent of the X25519 key.
 *
 * Both keypairs are deterministically derived from the same mnemonic — so
 * recovering the mnemonic recovers both X25519 and ML-KEM keys automatically.
 *
 * @param bip39Seed - Full 64-byte BIP-39 seed from mnemonicToSeedSync()
 * @returns ML-KEM-768 keypair
 */
export function deriveMlKemKeypairFromSeed(bip39Seed: Uint8Array): {
  publicKey: Uint8Array; // 1184 bytes
  secretKey: Uint8Array; // 2400 bytes
} {
  if (bip39Seed.length !== 64) {
    throw new Error(
      `ML-KEM seed must be 64 bytes (got ${bip39Seed.length}). ` +
        `Pass the full output of mnemonicToSeedSync(), not a truncated slice.`,
    );
  }

  return ml_kem768.keygen(bip39Seed);
}

/**
 * Generate a random ML-KEM-768 keypair.
 * Use this for testing only — production identities should use
 * deriveMlKemKeypairFromSeed() for deterministic derivation from mnemonic.
 */
export function generateMlKemKeypair(): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  return ml_kem768.keygen(); // uses crypto.getRandomValues() internally
}

/**
 * ML-KEM encapsulation: generate a shared secret and ciphertext.
 *
 * The post-quantum replacement for X25519 ephemeral key exchange.
 * The sender calls this with the recipient's ML-KEM public key.
 * Only the holder of the corresponding ML-KEM secret key can decapsulate.
 *
 * @param recipientPublicKey - ML-KEM-768 public key (1184 bytes)
 * @returns { sharedSecret: 32 bytes, cipherText: 1088 bytes }
 *
 * Note: The noble library uses `cipherText` (camelCase T) — not `ciphertext`.
 */
export function mlKemEncapsulate(recipientPublicKey: Uint8Array): {
  sharedSecret: Uint8Array; // 32 bytes → use as AES-256-GCM key after hashing
  cipherText: Uint8Array; // 1088 bytes → send to recipient alongside encrypted message
} {
  return ml_kem768.encapsulate(recipientPublicKey);
}

/**
 * ML-KEM decapsulation: recover the shared secret from ciphertext.
 *
 * IMPORTANT: ML-KEM decapsulation NEVER throws on wrong key — it returns
 * a different (useless) shared secret instead. AES-GCM authentication will
 * catch this: decryption will fail with an auth tag mismatch.
 *
 * @param cipherText         - ML-KEM-768 ciphertext (1088 bytes)
 * @param recipientSecretKey - ML-KEM-768 secret key (2400 bytes)
 * @returns sharedSecret (32 bytes)
 */
export function mlKemDecapsulate(
  cipherText: Uint8Array,
  recipientSecretKey: Uint8Array,
): Uint8Array {
  return ml_kem768.decapsulate(cipherText, recipientSecretKey);
}
