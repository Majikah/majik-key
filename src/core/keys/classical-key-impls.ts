/**
 * Deterministic derivation adapters for classical algorithms.
 *
 * The legacy Ed25519/X25519 recipes remain in key-impls.ts and are not changed.
 * NIST ECDSA key generation follows C2SP det-keygen / FIPS 186-5 using
 * HMAC_DRBG-SHA-256. Other curve seeds use the pinned Noble seeded-keygen API.
 */
import { ed448, x448 } from "@noble/curves/ed448.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  brainpoolP256r1,
  brainpoolP384r1,
  brainpoolP512r1,
} from "@noble/curves/misc.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { deriveSeedHkdfWithInfo } from "./hkdf-recipe.js";
import { KeyId } from "./key-id.js";
import { MajikKeyError } from "../error.js";
import type { KeyImpl } from "./key-impls.js";
import { deriveDeterministicRsaKeypair } from "./rsa-keygen.js";

type SeededKeygenAlgorithm = {
  readonly lengths: {
    readonly secretKey?: number;
    readonly seed?: number;
  };
  keygen(seed?: Uint8Array): {
    readonly publicKey: Uint8Array;
    readonly secretKey: Uint8Array;
  };
  getPublicKey?(secretKey: Uint8Array, isCompressed?: boolean): Uint8Array;
};

type EcdsaAlgorithm = {
  readonly lengths: { readonly secretKey?: number };
  getPublicKey(secretKey: Uint8Array, isCompressed?: boolean): Uint8Array;
  utils: { isValidSecretKey(secretKey: Uint8Array): boolean };
};

function assertSeed(seed64: Uint8Array): void {
  if (seed64.length !== 64) {
    throw new MajikKeyError("Expected the 64-byte BIP-39 seed");
  }
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function hmacSha256(key: Uint8Array, input: Uint8Array): Uint8Array {
  return hmac(sha256, key, input);
}

/** C2SP deterministic-keygen HMAC_DRBG-SHA-256 request stream. */
class EcdsaDrbg {
  #key: Uint8Array<ArrayBufferLike> = new Uint8Array(32);
  #value: Uint8Array<ArrayBufferLike> = new Uint8Array(32).fill(1);
  #seed: Uint8Array;
  #personalization: Uint8Array;
  #first = true;

  constructor(seed: Uint8Array, personalization: string) {
    this.#seed = new Uint8Array(seed);
    this.#personalization = new TextEncoder().encode(personalization);
    const initial = concatBytes(
      this.#value,
      new Uint8Array([0]),
      this.#seed,
      this.#personalization,
    );
    this.#key = hmacSha256(this.#key, initial);
    initial.fill(0);
    this.#value = hmacSha256(this.#key, this.#value);
  }

  generate(length: number): Uint8Array {
    const update = this.#first
      ? concatBytes(this.#value, new Uint8Array([1]), this.#seed, this.#personalization)
      : concatBytes(this.#value, new Uint8Array([0]));
    const nextKey = hmacSha256(this.#key, update);
    this.#key.fill(0);
    this.#key = nextKey;
    update.fill(0);
    const nextValue = hmacSha256(this.#key, this.#value);
    this.#value.fill(0);
    this.#value = nextValue;
    this.#first = false;

    const output = new Uint8Array(length);
    let offset = 0;
    while (offset < length) {
      const nextValue = hmacSha256(this.#key, this.#value);
      this.#value.fill(0);
      this.#value = nextValue;
      const count = Math.min(this.#value.length, length - offset);
      output.set(this.#value.subarray(0, count), offset);
      offset += count;
    }
    return output;
  }

  destroy(): void {
    this.#key.fill(0);
    this.#value.fill(0);
    this.#seed.fill(0);
    this.#personalization.fill(0);
  }
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return BigInt("0x" + hex);
}

function bigintToBytes(value: bigint, length: number): Uint8Array {
  if (value < 0n) throw new Error("ECDSA scalar cannot be negative");
  let hex = value.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const raw = new Uint8Array(hex.length / 2);
  for (let i = 0; i < raw.length; i += 1) {
    raw[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  if (raw.length > length) {
    raw.fill(0);
    throw new Error("ECDSA scalar exceeds the curve's secret-key length");
  }
  const output = new Uint8Array(length);
  output.set(raw, length - raw.length);
  raw.fill(0);
  return output;
}

function deterministicEcdsaScalar(
  seed: Uint8Array,
  order: bigint,
  bitLength: number,
  personalization: string,
  retryOverflow: boolean,
): bigint {
  const byteLength = Math.ceil(bitLength / 8);
  const excessBits = byteLength * 8 - bitLength;
  const drbg = new EcdsaDrbg(seed, personalization);
  try {
    const generateCandidate = (): bigint => {
      const bytes = drbg.generate(byteLength);
      try {
        return bytesToBigInt(bytes) >> BigInt(excessBits);
      } finally {
        bytes.fill(0);
      }
    };

    let candidate = generateCandidate();
    if (retryOverflow && candidate >= order) {
      // C2SP specifies one additional DRBG request for an out-of-range
      // P-256 candidate. The DRBG request performs the required 0x00 update.
      candidate = generateCandidate();
    }
    if (candidate === 0n || candidate >= order) {
      throw new MajikKeyError("Deterministic ECDSA key generation produced an invalid scalar");
    }
    return candidate;
  } finally {
    drbg.destroy();
  }
}

interface NistEcdsaProfile {
  readonly id: KeyId;
  readonly curve: EcdsaAlgorithm;
  readonly order: bigint;
  readonly bits: number;
  readonly name: string;
  readonly secretLength: number;
  readonly seedLength: number;
}

const NIST_ECDSA_PROFILES: readonly NistEcdsaProfile[] = [
  {
    id: KeyId.ECDSA_P256,
    curve: p256,
    order: BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
    bits: 256,
    name: "P-256",
    secretLength: 32,
    seedLength: 24,
  },
  {
    id: KeyId.ECDSA_P384,
    curve: p384,
    order: BigInt("0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973"),
    bits: 384,
    name: "P-384",
    secretLength: 48,
    seedLength: 36,
  },
  {
    id: KeyId.ECDSA_P521,
    curve: p521,
    order: BigInt("0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"),
    bits: 521,
    name: "P-521",
    secretLength: 66,
    seedLength: 48,
  },
];

/**
 * Derive one NIST ECDSA keypair from a C2SP deterministic-keygen seed.
 * Exported for independent known-answer testing; account derivation applies
 * its own stable KeyId-specific HKDF context before calling this function.
 */
export function deriveNistEcdsaKeypairFromSeed(
  id: KeyId,
  seed: Uint8Array,
): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const profile = NIST_ECDSA_PROFILES.find((entry) => entry.id === id);
  if (!profile) {
    throw new MajikKeyError("The requested KeyId is not a supported NIST ECDSA curve");
  }
  if (!(seed instanceof Uint8Array) || seed.length !== profile.seedLength) {
    throw new MajikKeyError(
      "The " + profile.name + " C2SP seed must contain exactly " + profile.seedLength + " bytes",
    );
  }
  const scalar = deterministicEcdsaScalar(
    seed,
    profile.order,
    profile.bits,
    "det ECDSA key gen " + profile.name,
    profile.id === KeyId.ECDSA_P256,
  );
  const secretKey = bigintToBytes(scalar, profile.secretLength);
  try {
    if (!profile.curve.utils.isValidSecretKey(secretKey)) {
      throw new MajikKeyError("Generated ECDSA scalar failed curve validation");
    }
    const publicKey = profile.curve.getPublicKey(secretKey, false);
    return {
      publicKey: new Uint8Array(publicKey),
      secretKey: new Uint8Array(secretKey),
    };
  } finally {
    secretKey.fill(0);
  }
}

function createNistEcdsaImpl(profile: NistEcdsaProfile): KeyImpl {
  return {
    id: profile.id,
    derive(seed64) {
      assertSeed(seed64);
      const seed = deriveSeedHkdfWithInfo(
        seed64,
        "majik/v1/" + profile.id + "/deterministic-ecdsa-c2sp-v1",
        profile.seedLength,
      );
      try {
        return deriveNistEcdsaKeypairFromSeed(profile.id, seed);
      } finally {
        seed.fill(0);
      }
    },
  };
}

function createSeededCurveImpl(
  id: KeyId,
  algorithm: SeededKeygenAlgorithm,
  options: { readonly uncompressed?: boolean } = {},
): KeyImpl {
  return {
    id,
    derive(seed64) {
      assertSeed(seed64);
      const seedLength = algorithm.lengths.seed ?? algorithm.lengths.secretKey;
      if (!seedLength || !Number.isInteger(seedLength)) {
        throw new MajikKeyError("The curve implementation does not expose a deterministic seed length");
      }
      const seed = deriveSeedHkdfWithInfo(
        seed64,
        "majik/v1/" + id + "/noble-seeded-keygen-v1",
        seedLength,
      );
      let generated: ReturnType<SeededKeygenAlgorithm["keygen"]> | undefined;
      try {
        generated = algorithm.keygen(seed);
        const publicKey =
          options.uncompressed === true && algorithm.getPublicKey
            ? algorithm.getPublicKey(generated.secretKey, false)
            : generated.publicKey;
        return {
          publicKey: new Uint8Array(publicKey),
          secretKey: new Uint8Array(generated.secretKey),
        };
      } finally {
        seed.fill(0);
        generated?.secretKey.fill(0);
      }
    },
  };
}

function createRsaImpl(id: KeyId, bits: 2048 | 3072 | 4096): KeyImpl {
  return {
    id,
    derive(seed64) {
      assertSeed(seed64);
      const seed = deriveSeedHkdfWithInfo(
        seed64,
        "majik/v1/" + id + "/deterministic-rsa-c2sp-v1",
        32,
      );
      try {
        return deriveDeterministicRsaKeypair(seed, bits);
      } finally {
        seed.fill(0);
      }
    },
  };
}

export const CLASSICAL_KEY_IMPLS: readonly KeyImpl[] = Object.freeze([
  createSeededCurveImpl(KeyId.ED448, ed448),
  createSeededCurveImpl(KeyId.X448, x448),
  ...NIST_ECDSA_PROFILES.map(createNistEcdsaImpl),
  createSeededCurveImpl(KeyId.ECDSA_SECP256K1, secp256k1, { uncompressed: true }),
  createSeededCurveImpl(KeyId.ECDSA_BRAINPOOL_P256R1, brainpoolP256r1, { uncompressed: true }),
  createSeededCurveImpl(KeyId.ECDSA_BRAINPOOL_P384R1, brainpoolP384r1, { uncompressed: true }),
  createSeededCurveImpl(KeyId.ECDSA_BRAINPOOL_P512R1, brainpoolP512r1, { uncompressed: true }),
  createRsaImpl(KeyId.RSA_2048, 2048),
  createRsaImpl(KeyId.RSA_3072, 3072),
  createRsaImpl(KeyId.RSA_4096, 4096),
]);
