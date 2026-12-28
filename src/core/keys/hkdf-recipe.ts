/**
 * hkdf-recipe.ts — the "hkdf-sha512-v1" derivation recipe for every key
 * added AFTER the registry (phase 4+). Frozen once released: changing any
 * constant here changes every key derived with it. Pinned by
 * vectors/hkdf-v1.vectors.json.
 *
 *   seed_k = HKDF-SHA512( ikm  = 64-byte BIP-39 seed,
 *                         salt = "MajikKey/hkdf-sha512/v1",
 *                         info = "majik/v1/<namespaced key id>",
 *                         L    = the algorithm's seed length )
 *
 * Domain separation is by `info`, so no two algorithms (or parameter sets of
 * the same algorithm) ever receive related seed material, and adding a new
 * algorithm can never change an existing key.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { MajikKeyError } from "../error.js";
import type { KeyId } from "./key-id.js";

/** Frozen salt label for version 1 of the optional-key HKDF recipe. */
export const HKDF_SALT = "MajikKey/hkdf-sha512/v1";
/** Build the versioned, per-key HKDF context string.
 * @param id Permanent key identifier to domain-separate.
 * @returns `majik/v1/<key-id>`.
 */
export const hkdfInfo = (id: KeyId) => `majik/v1/${id}`;

/**
 * Expand the BIP-39 seed into algorithm-specific input using HKDF-SHA512.
 * The salt and `info` format are compatibility-critical; do not change them
 * without introducing a new derivation version and known-answer vectors.
 */
export function deriveSeedHkdfWithInfo(
  seed64: Uint8Array,
  info: string,
  length: number,
): Uint8Array {
  if (seed64.length !== 64)
    throw new MajikKeyError(
      `Expected the 64-byte BIP-39 seed, got ${seed64.length} bytes`,
    );
  if (typeof info !== "string" || info.length === 0 || info.length > 512)
    throw new MajikKeyError("HKDF info must be a non-empty string of at most 512 characters");
  if (!Number.isSafeInteger(length) || length < 1 || length > 1024)
    throw new MajikKeyError("HKDF output length must be an integer from 1 to 1024 bytes");
  const enc = new TextEncoder();
  return hkdf(
    sha512,
    seed64,
    enc.encode(HKDF_SALT),
    enc.encode(info),
    length,
  );
}

/** Expand one registered key using its frozen, namespaced HKDF info value. */
export function deriveSeedHkdf(
  seed64: Uint8Array,
  id: KeyId,
  length: number,
): Uint8Array {
  return deriveSeedHkdfWithInfo(seed64, hkdfInfo(id), length);
}
