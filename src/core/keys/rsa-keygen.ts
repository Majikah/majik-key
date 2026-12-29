/**
 * Deterministic RSA key generation using the C2SP deterministic-keygen
 * procedure (HMAC_DRBG-SHA-256) and FIPS 186-5 RSA key-pair constraints.
 *
 * RSA generation is intentionally opt-in: it is CPU-intensive and its
 * JavaScript BigInt prime-generation path is not a constant-time primitive.
 * Do not describe this package as FIPS 140 validated.
 */
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  encodeRsaPrivateKey,
  encodeRsaPublicKey,
  parseRsaPrivateKey,
} from "./rsa-key-material.js";
import type { RsaPrivateKeyComponents } from "./rsa-key-material.js";

const RSA_PUBLIC_EXPONENT = 65537n;
const MAX_DERIVED_SEED_BYTES = 64;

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

function bytesToBigInt(bytes: Uint8Array): bigint {
  if (bytes.length === 0) throw new Error("Cannot parse an empty integer");
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return BigInt("0x" + hex);
}

function bigintToBytes(value: bigint, length?: number): Uint8Array {
  if (value < 0n) throw new Error("Cannot encode a negative integer");
  let hex = value.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  if (hex === "00") hex = "00";
  const raw = new Uint8Array(hex.length / 2);
  for (let i = 0; i < raw.length; i += 1) {
    raw[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  if (length === undefined) return raw;
  if (raw.length > length) throw new Error("Integer does not fit the requested byte length");
  const output = new Uint8Array(length);
  output.set(raw, length - raw.length);
  raw.fill(0);
  return output;
}

function hmacSha256(key: Uint8Array, data: Uint8Array): Uint8Array {
  return hmac(sha256, key, data);
}

/** HMAC_DRBG-SHA-256 with the C2SP per-request update schedule. */
class HmacDrbg {
  #key: Uint8Array<ArrayBufferLike> = new Uint8Array(32);
  #value: Uint8Array<ArrayBufferLike> = new Uint8Array(32).fill(1);
  #seed: Uint8Array;
  #personalization: Uint8Array;
  #first = true;
  #destroyed = false;

  constructor(seed: Uint8Array, personalization: Uint8Array) {
    if (seed.length < 16) throw new Error("Deterministic keygen seed must contain at least 128 bits");
    this.#seed = new Uint8Array(seed);
    this.#personalization = new Uint8Array(personalization);
    const input = concatBytes(this.#value, new Uint8Array([0]), this.#seed, this.#personalization);
    const nextKey = hmacSha256(this.#key, input);
    input.fill(0);
    this.#key.fill(0);
    this.#key = nextKey;
    const nextValue = hmacSha256(this.#key, this.#value);
    this.#value.fill(0);
    this.#value = nextValue;
  }

  generate(length: number): Uint8Array {
    if (this.#destroyed) throw new Error("HMAC_DRBG has been destroyed");
    if (!Number.isSafeInteger(length) || length < 1 || length > 4096) {
      throw new Error("HMAC_DRBG request length is outside the supported bound");
    }

    const marker = this.#first ? 1 : 0;
    const update = this.#first
      ? concatBytes(this.#value, new Uint8Array([marker]), this.#seed, this.#personalization)
      : concatBytes(this.#value, new Uint8Array([marker]));
    const nextKey = hmacSha256(this.#key, update);
    update.fill(0);
    this.#key.fill(0);
    this.#key = nextKey;
    const nextValue = hmacSha256(this.#key, this.#value);
    this.#value.fill(0);
    this.#value = nextValue;
    this.#first = false;

    const output = new Uint8Array(length);
    let offset = 0;
    while (offset < length) {
      const value = hmacSha256(this.#key, this.#value);
      this.#value.fill(0);
      this.#value = value;
      const written = Math.min(value.length, length - offset);
      output.set(value.subarray(0, written), offset);
      offset += written;
    }
    return output;
  }

  destroy(): void {
    if (this.#destroyed) return;
    this.#key.fill(0);
    this.#value.fill(0);
    this.#seed.fill(0);
    this.#personalization.fill(0);
    this.#destroyed = true;
  }
}

function gcd(left: bigint, right: bigint): bigint {
  let a = left < 0n ? -left : left;
  let b = right < 0n ? -right : right;
  while (b !== 0n) {
    const remainder = a % b;
    a = b;
    b = remainder;
  }
  return a;
}

function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus <= 0n || exponent < 0n) throw new Error("Invalid modular exponentiation input");
  let result = 1n;
  let value = base % modulus;
  let power = exponent;
  while (power > 0n) {
    if ((power & 1n) === 1n) result = (result * value) % modulus;
    power >>= 1n;
    if (power > 0n) value = (value * value) % modulus;
  }
  return result;
}

function modInverse(value: bigint, modulus: bigint): bigint | undefined {
  let oldR = modulus;
  let currentR = ((value % modulus) + modulus) % modulus;
  let oldT = 0n;
  let currentT = 1n;
  while (currentR !== 0n) {
    const quotient = oldR / currentR;
    [oldR, currentR] = [currentR, oldR - quotient * currentR];
    [oldT, currentT] = [currentT, oldT - quotient * currentT];
  }
  if (oldR !== 1n) return undefined;
  return ((oldT % modulus) + modulus) % modulus;
}

function generateSmallPrimes(limit: number): readonly number[] {
  const composite = new Uint8Array(limit + 1);
  const primes: number[] = [];
  for (let value = 3; value <= limit; value += 2) {
    if (composite[value] !== 0) continue;
    primes.push(value);
    if (value * value <= limit) {
      for (let multiple = value * value; multiple <= limit; multiple += value * 2) {
        composite[multiple] = 1;
      }
    }
  }
  return primes;
}

const SMALL_PRIMES = generateSmallPrimes(1619);

function millerRabinRounds(candidateBits: number): number {
  if (candidateBits >= 7494) return 3;
  if (candidateBits >= 2690) return 4;
  return 5;
}

function secureRandomBytes(length: number): Uint8Array {
  const output = new Uint8Array(length);
  const provider = globalThis.crypto;
  if (!provider || typeof provider.getRandomValues !== "function") {
    throw new Error("A cryptographically secure runtime random source is required for RSA primality testing");
  }
  provider.getRandomValues(output);
  return output;
}

function probablePrime(candidate: bigint, requestedRounds?: number): boolean {
  if (candidate < 3n || (candidate & 1n) === 0n) return false;
  for (const prime of SMALL_PRIMES) {
    const p = BigInt(prime);
    if (candidate === p) return true;
    if (candidate % p === 0n) return false;
  }

  const candidateBits = candidate.toString(2).length;
  const rounds = requestedRounds ?? millerRabinRounds(candidateBits);
  const candidateMinusOne = candidate - 1n;
  let oddPart = candidateMinusOne;
  let powersOfTwo = 0;
  while ((oddPart & 1n) === 0n) {
    oddPart >>= 1n;
    powersOfTwo += 1;
  }

  for (let round = 0; round < rounds; round += 1) {
      const random = secureRandomBytes(Math.ceil(candidateBits / 8));
      const excessBits = random.length * 8 - candidateBits;
      random[0] = random[0]! & (0xff >>> excessBits);
      const base = bytesToBigInt(random);
      random.fill(0);
      if (base <= 1n || base >= candidateMinusOne) {
        round -= 1;
        continue;
      }

      let value = modPow(base, oddPart, candidate);
      if (value === 1n || value === candidateMinusOne) continue;

      let reachedMinusOne = false;
      for (let power = 1; power < powersOfTwo; power += 1) {
        value = (value * value) % candidate;
        if (value === candidateMinusOne) {
          reachedMinusOne = true;
          break;
        }
        if (value === 1n) break;
      }
      if (!reachedMinusOne) return false;
  }
  return true;
}

/** Stronger validation primality check used when importing or unlocking RSA pairs. */
export function isRsaProbablyPrime(candidate: bigint): boolean {
  if (candidate < 3n || (candidate & 1n) === 0n) return false;
  return probablePrime(candidate, 64);
}

function generatePrime(drbg: HmacDrbg, bits: number, maxCandidates: number): bigint {
  const length = bits / 8;
  if (!Number.isInteger(length)) throw new Error("RSA prime size must be byte-aligned");
  for (let attempt = 0; attempt < maxCandidates; attempt += 1) {
    const bytes = drbg.generate(length);
    try {
      bytes[0] = bytes[0]! | 0xc0;
      bytes[length - 1] = bytes[length - 1]! | 0x07;
      const candidate = bytesToBigInt(bytes);
      if (probablePrime(candidate)) return candidate;
    } finally {
      bytes.fill(0);
    }
  }
  throw new Error("Deterministic RSA prime generation exceeded its candidate limit");
}

function absoluteDifference(left: bigint, right: bigint): bigint {
  return left >= right ? left - right : right - left;
}

function validateGeneratedRsa(
  components: RsaPrivateKeyComponents,
  bits: number,
): void {
  const {
    modulus,
    publicExponent,
    privateExponent,
    prime1,
    prime2,
    exponent1,
    exponent2,
    coefficient,
  } = components;
  if (
    modulus.toString(2).length !== bits ||
    publicExponent !== RSA_PUBLIC_EXPONENT ||
    prime1 * prime2 !== modulus
  ) {
    throw new Error("Generated RSA key failed its structural checks");
  }
  const pMinusOne = prime1 - 1n;
  const qMinusOne = prime2 - 1n;
  const common = gcd(pMinusOne, qMinusOne);
  const lambda = (pMinusOne / common) * qMinusOne;
  if (
    (publicExponent * privateExponent) % lambda !== 1n ||
    exponent1 !== privateExponent % pMinusOne ||
    exponent2 !== privateExponent % qMinusOne ||
    (coefficient * prime2) % prime1 !== 1n ||
    privateExponent <= (1n << BigInt(bits / 2)) ||
    absoluteDifference(prime1, prime2) <= (1n << BigInt(bits / 2 - 100))
  ) {
    throw new Error("Generated RSA key failed its FIPS 186-5 consistency checks");
  }
}

/**
 * Derive deterministic RSA-2048/3072/4096 PKCS#1 key material from a
 * domain-separated seed. The seed must have at least 128 bits of entropy;
 * 192 bits are recommended for multi-key deployments.
 */
export function deriveDeterministicRsaKeypair(
  seed: Uint8Array,
  bits: 2048 | 3072 | 4096,
): { publicKey: Uint8Array; secretKey: Uint8Array } {
  if (!(bits === 2048 || bits === 3072 || bits === 4096)) {
    throw new Error("Only RSA-2048, RSA-3072, and RSA-4096 are supported");
  }
  if (seed.length < 16 || seed.length > MAX_DERIVED_SEED_BYTES) {
    throw new Error("RSA derivation seed must contain 16 to 64 bytes");
  }

  const label = new TextEncoder().encode("det RSA key gen");
  const personalization = new Uint8Array(label.length + 2);
  personalization.set(label, 0);
  personalization[label.length] = (bits >>> 8) & 0xff;
  personalization[label.length + 1] = bits & 0xff;
  label.fill(0);
  const drbg = new HmacDrbg(seed, personalization);

  try {
    for (let attempt = 0; attempt < 32; attempt += 1) {
      const halfBits = bits / 2;
      const prime1 = generatePrime(drbg, halfBits, 5 * bits);
      const prime2 = generatePrime(drbg, halfBits, 10 * bits);
      if (prime1 === prime2) continue;

      const pMinusOne = prime1 - 1n;
      const qMinusOne = prime2 - 1n;
      const common = gcd(pMinusOne, qMinusOne);
      if (common >= (1n << 32n)) continue;

      const lambda = (pMinusOne / common) * qMinusOne;
      const privateExponent = modInverse(RSA_PUBLIC_EXPONENT, lambda);
      if (privateExponent === undefined) continue;

      const coefficient = modInverse(prime2, prime1);
      if (coefficient === undefined) throw new Error("Unable to derive RSA CRT coefficient");

      const components: RsaPrivateKeyComponents = {
        modulus: prime1 * prime2,
        publicExponent: RSA_PUBLIC_EXPONENT,
        privateExponent,
        prime1,
        prime2,
        exponent1: privateExponent % pMinusOne,
        exponent2: privateExponent % qMinusOne,
        coefficient,
      };
      validateGeneratedRsa(components, bits);
      return {
        publicKey: encodeRsaPublicKey(components.modulus, components.publicExponent),
        secretKey: encodeRsaPrivateKey(components),
      };
    }
    throw new Error("Deterministic RSA generation exceeded its restart limit");
  } finally {
    drbg.destroy();
    personalization.fill(0);
  }
}

/** Check that PKCS#1 public/private key material is a valid matching RSA pair. */
export function validateRsaKeypair(
  publicKey: Uint8Array,
  privateKey: Uint8Array,
  expectedBits: number,
): boolean {
  try {
    const components = parseRsaPrivateKey(privateKey);
    const {
      modulus,
      publicExponent,
      privateExponent,
      prime1,
      prime2,
      exponent1,
      exponent2,
      coefficient,
    } = components;
    if (
      modulus.toString(2).length !== expectedBits ||
      publicExponent !== RSA_PUBLIC_EXPONENT ||
      prime1.toString(2).length !== expectedBits / 2 ||
      prime2.toString(2).length !== expectedBits / 2 ||
      prime1 * prime2 !== modulus ||
      privateExponent <= (1n << BigInt(expectedBits / 2)) ||
      absoluteDifference(prime1, prime2) <= (1n << BigInt(expectedBits / 2 - 100))
    ) {
      return false;
    }
    const pMinusOne = prime1 - 1n;
    const qMinusOne = prime2 - 1n;
    const common = gcd(pMinusOne, qMinusOne);
    const lambda = (pMinusOne / common) * qMinusOne;
    if (
      common >= (1n << 32n) ||
      (publicExponent * privateExponent) % lambda !== 1n ||
      exponent1 !== privateExponent % pMinusOne ||
      exponent2 !== privateExponent % qMinusOne ||
      (coefficient * prime2) % prime1 !== 1n ||
      !isRsaProbablyPrime(prime1) ||
      !isRsaProbablyPrime(prime2)
    ) {
      return false;
    }
    const derivedPublic = encodeRsaPublicKey(modulus, publicExponent);
    if (derivedPublic.length !== publicKey.length) return false;
    let difference = 0;
    for (let i = 0; i < derivedPublic.length; i += 1) {
      difference |= derivedPublic[i]! ^ publicKey[i]!;
    }
    return difference === 0;
  } catch {
    return false;
  }
}
