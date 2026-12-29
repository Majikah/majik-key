/**
 * Strict PKCS#1 RSA key-material encoding used by the account key store.
 *
 * Public material is an RSAPublicKey DER SEQUENCE. Private material is an
 * RSAPrivateKey DER SEQUENCE. MajikX509 can wrap these standard PKCS#1 values
 * in SubjectPublicKeyInfo and PrivateKeyInfo when exporting X.509 artifacts.
 */

const MAX_DER_BYTES = 64 * 1024;

export interface RsaPrivateKeyComponents {
  readonly modulus: bigint;
  readonly publicExponent: bigint;
  readonly privateExponent: bigint;
  readonly prime1: bigint;
  readonly prime2: bigint;
  readonly exponent1: bigint;
  readonly exponent2: bigint;
  readonly coefficient: bigint;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function bigintToBytes(value: bigint): Uint8Array {
  if (value < 0n) throw new Error("DER INTEGER must be non-negative");
  if (value === 0n) return new Uint8Array([0]);
  const rawHex = value.toString(16);
  const hex = rawHex.length % 2 === 0 ? rawHex : "0" + rawHex;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bytesToBigint(bytes: Uint8Array): bigint {
  if (bytes.length === 0) throw new Error("DER INTEGER cannot be empty");
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return BigInt("0x" + hex);
}

function encodeLength(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) throw new Error("Invalid DER length");
  if (length < 0x80) return new Uint8Array([length]);
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  if (bytes.length > 4) throw new Error("DER value is too large");
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function encodeTlv(tag: number, value: Uint8Array): Uint8Array {
  return concat(new Uint8Array([tag]), encodeLength(value.length), value);
}

function encodeInteger(value: bigint): Uint8Array {
  let bytes = bigintToBytes(value);
  if ((bytes[0]! & 0x80) !== 0) {
    const signedBytes = concat(new Uint8Array([0]), bytes);
    bytes.fill(0);
    bytes = signedBytes;
  }
  try {
    return encodeTlv(0x02, bytes);
  } finally {
    bytes.fill(0);
  }
}

function encodeSequence(values: readonly bigint[], wipeIntermediates = false): Uint8Array {
  const encoded = values.map(encodeInteger);
  const content = concat(...encoded);
  try {
    return encodeTlv(0x30, content);
  } finally {
    if (wipeIntermediates) {
      for (const element of encoded) element.fill(0);
    }
    content.fill(0);
  }
}

/** Encode the standard PKCS#1 RSAPublicKey DER structure. */
export function encodeRsaPublicKey(
  modulus: bigint,
  publicExponent: bigint,
): Uint8Array {
  if (modulus <= 0n || publicExponent <= 0n) throw new Error("Invalid RSA public parameters");
  return encodeSequence([modulus, publicExponent]);
}

/** Encode the standard PKCS#1 RSAPrivateKey DER structure. */
export function encodeRsaPrivateKey(
  components: RsaPrivateKeyComponents,
): Uint8Array {
  return encodeSequence([
    0n,
    components.modulus,
    components.publicExponent,
    components.privateExponent,
    components.prime1,
    components.prime2,
    components.exponent1,
    components.exponent2,
    components.coefficient,
  ], true);
}

interface DerElement {
  readonly value: Uint8Array;
  readonly next: number;
}

function readElement(
  bytes: Uint8Array,
  offset: number,
  expectedTag: number,
  limit = bytes.length,
): DerElement {
  if (offset < 0 || offset + 2 > limit || bytes[offset] !== expectedTag) {
    throw new Error("Unexpected DER tag or truncated value");
  }
  let cursor = offset + 1;
  const firstLength = bytes[cursor++]!;
  let length: number;
  if ((firstLength & 0x80) === 0) {
    length = firstLength;
  } else {
    const count = firstLength & 0x7f;
    if (count === 0 || count > 4 || cursor + count > limit || bytes[cursor] === 0) {
      throw new Error("Invalid or non-canonical DER length");
    }
    length = 0;
    for (let i = 0; i < count; i += 1) {
      length = length * 256 + bytes[cursor++]!;
    }
    if (length < 0x80) throw new Error("Non-canonical DER long-form length");
  }
  const end = cursor + length;
  if (end > limit || end > bytes.length) throw new Error("Truncated DER value");
  return { value: bytes.subarray(cursor, end), next: end };
}

function parsePositiveInteger(bytes: Uint8Array, offset: number, limit: number) {
  const element = readElement(bytes, offset, 0x02, limit);
  const value = element.value;
  if (value.length === 0 || (value[0]! & 0x80) !== 0) {
    throw new Error("RSA DER INTEGER must be positive");
  }
  if (value.length > 1 && value[0] === 0 && (value[1]! & 0x80) === 0) {
    throw new Error("Non-canonical RSA DER INTEGER");
  }
  return { value: bytesToBigint(value), next: element.next };
}

function parseIntegerSequence(bytes: Uint8Array, expectedCount: number): bigint[] {
  if (bytes.length === 0 || bytes.length > MAX_DER_BYTES) {
    throw new Error("RSA DER input is empty or exceeds the size limit");
  }
  const sequence = readElement(bytes, 0, 0x30);
  if (sequence.next !== bytes.length) throw new Error("Trailing data after RSA DER SEQUENCE");
  const values: bigint[] = [];
  let cursor = 0;
  while (cursor < sequence.value.length) {
    const parsed = parsePositiveInteger(sequence.value, cursor, sequence.value.length);
    values.push(parsed.value);
    cursor = parsed.next;
    if (values.length > expectedCount) throw new Error("Unexpected RSA DER field count");
  }
  if (cursor !== sequence.value.length || values.length !== expectedCount) {
    throw new Error("Unexpected RSA DER field count");
  }
  return values;
}

/** Parse a PKCS#1 RSAPrivateKey value and enforce its structural invariants. */
export function parseRsaPrivateKey(bytes: Uint8Array): RsaPrivateKeyComponents {
  const values = parseIntegerSequence(bytes, 9);
  if (values[0] !== 0n) throw new Error("Only two-prime PKCS#1 RSA keys are supported");
  const [, modulus, publicExponent, privateExponent, prime1, prime2, exponent1, exponent2, coefficient] = values;
  if (
    modulus === undefined ||
    publicExponent === undefined ||
    privateExponent === undefined ||
    prime1 === undefined ||
    prime2 === undefined ||
    exponent1 === undefined ||
    exponent2 === undefined ||
    coefficient === undefined
  ) {
    throw new Error("Incomplete RSA private key");
  }
  return {
    modulus,
    publicExponent,
    privateExponent,
    prime1,
    prime2,
    exponent1,
    exponent2,
    coefficient,
  };
}

/** Validate and return the modulus bit length of a PKCS#1 RSAPublicKey. */
export function validateRsaPublicKey(bytes: Uint8Array, expectedBits: number): boolean {
  try {
    const [modulus, publicExponent] = parseIntegerSequence(bytes, 2);
    if (
      modulus === undefined ||
      publicExponent !== 65537n ||
      (modulus & 1n) === 0n
    ) return false;
    return modulus.toString(2).length === expectedBits;
  } catch {
    return false;
  }
}

/** Derive canonical PKCS#1 public-key DER from PKCS#1 private-key DER. */
export function deriveRsaPublicKeyFromPrivate(bytes: Uint8Array): Uint8Array {
  const components = parseRsaPrivateKey(bytes);
  return encodeRsaPublicKey(components.modulus, components.publicExponent);
}
