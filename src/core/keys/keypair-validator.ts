import { x25519 } from "@noble/curves/ed25519.js";
import { ed448, x448 } from "@noble/curves/ed448.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  brainpoolP256r1,
  brainpoolP384r1,
  brainpoolP512r1,
} from "@noble/curves/misc.js";
import * as ed25519 from "@stablelib/ed25519";
import {
  ml_kem512,
  ml_kem768,
  ml_kem1024,
} from "@noble/post-quantum/ml-kem.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  slh_dsa_sha2_128s,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_256s,
  slh_dsa_sha2_256f,
  slh_dsa_shake_128s,
  slh_dsa_shake_128f,
  slh_dsa_shake_192s,
  slh_dsa_shake_192f,
  slh_dsa_shake_256s,
  slh_dsa_shake_256f,
} from "@noble/post-quantum/slh-dsa.js";
import { falcon512, falcon1024 } from "@noble/post-quantum/falcon.js";
import { MajikKeyError } from "../error.js";
import { arrayToBase64, base64ToUint8Array } from "../utils.js";
import { KeyId } from "./key-id.js";
import type { KeyId as KeyIdType } from "./key-id.js";
import { enableableKeyIds, getAlgorithm } from "./registry.js";
import type { MajikKeypairJSONInput } from "./keypair-types.js";
import { validateRsaKeypair } from "./rsa-keygen.js";
import { validateRsaPublicKey } from "./rsa-key-material.js";

/**
 * Canonical, registry-validated standalone keypair material.
 * Both byte arrays are detached; `privateKey` contains plaintext secret bytes
 * and must be zeroized by the caller when no longer needed.
 */
export interface ValidatedKeypairMaterial {
  id: KeyIdType;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

interface KeypairAdapter {
  publicKeyLength?: number;
  privateKeyLength?: number;
  derivePublicKey?(privateKey: Uint8Array): Uint8Array;
  validateKeypair?(publicKey: Uint8Array, privateKey: Uint8Array): boolean;
  validatePublicKey?(publicKey: Uint8Array): boolean;
}

interface NobleKeypairAlgorithm {
  lengths: {
    publicKey?: number;
    secretKey?: number;
  };
  getPublicKey(secretKey: Uint8Array, isCompressed?: boolean): Uint8Array;
}

const MAX_KEYPAIR_MATERIAL_BYTES = 64 * 1024;

const equalBytes = (left: Uint8Array, right: Uint8Array): boolean => {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let i = 0; i < left.length; i++) difference |= left[i] ^ right[i];
  return difference === 0;
};

function ed25519PublicFromSecret(privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== 64) {
    throw new Error("Ed25519 secret keys must contain seed || public key (64 bytes)");
  }

  const derived = ed25519.generateKeyPairFromSeed(privateKey.subarray(0, 32));
  try {
    const embeddedPublic = privateKey.subarray(32);
    if (!equalBytes(embeddedPublic, derived.publicKey)) {
      throw new Error("Ed25519 secret key contains an inconsistent embedded public key");
    }
    return new Uint8Array(derived.publicKey);
  } finally {
    derived.secretKey.fill(0);
    derived.publicKey.fill(0);
  }
}

function nobleAdapter(
  algorithm: NobleKeypairAlgorithm,
  options: { readonly publicKeyLength?: number; readonly uncompressed?: boolean } = {},
): KeypairAdapter {
  const publicKeyLength = options.publicKeyLength ?? algorithm.lengths.publicKey;
  const privateKeyLength = algorithm.lengths.secretKey;
  if (
    !Number.isInteger(publicKeyLength) ||
    !Number.isInteger(privateKeyLength) ||
    !publicKeyLength ||
    !privateKeyLength
  ) {
    throw new MajikKeyError(
      "The cryptographic implementation does not expose key length metadata",
    );
  }

  return {
    publicKeyLength,
    privateKeyLength,
    derivePublicKey: (privateKey) =>
      algorithm.getPublicKey(privateKey, options.uncompressed === true ? false : true),
  };
}

const pqAlgorithms: Array<[KeyIdType, NobleKeypairAlgorithm]> = [
  [KeyId.ML_KEM_512, ml_kem512],
  [KeyId.ML_KEM_768, ml_kem768],
  [KeyId.ML_KEM_1024, ml_kem1024],
  [KeyId.ML_DSA_44, ml_dsa44],
  [KeyId.ML_DSA_65, ml_dsa65],
  [KeyId.ML_DSA_87, ml_dsa87],
  [KeyId.SLH_DSA_SHA2_128S, slh_dsa_sha2_128s],
  [KeyId.SLH_DSA_SHA2_128F, slh_dsa_sha2_128f],
  [KeyId.SLH_DSA_SHA2_192S, slh_dsa_sha2_192s],
  [KeyId.SLH_DSA_SHA2_192F, slh_dsa_sha2_192f],
  [KeyId.SLH_DSA_SHA2_256S, slh_dsa_sha2_256s],
  [KeyId.SLH_DSA_SHA2_256F, slh_dsa_sha2_256f],
  [KeyId.SLH_DSA_SHAKE_128S, slh_dsa_shake_128s],
  [KeyId.SLH_DSA_SHAKE_128F, slh_dsa_shake_128f],
  [KeyId.SLH_DSA_SHAKE_192S, slh_dsa_shake_192s],
  [KeyId.SLH_DSA_SHAKE_192F, slh_dsa_shake_192f],
  [KeyId.SLH_DSA_SHAKE_256S, slh_dsa_shake_256s],
  [KeyId.SLH_DSA_SHAKE_256F, slh_dsa_shake_256f],
  [KeyId.FALCON_512, falcon512],
  [KeyId.FALCON_1024, falcon1024],
];

const pqAdapters = Object.fromEntries(
  pqAlgorithms.map(([id, algorithm]) => [id, nobleAdapter(algorithm)]),
) as Partial<Record<KeyIdType, KeypairAdapter>>;

const classicalAdapters: Partial<Record<KeyIdType, KeypairAdapter>> = {
  [KeyId.ED448]: nobleAdapter(ed448),
  [KeyId.X448]: nobleAdapter(x448),
  [KeyId.ECDSA_P256]: nobleAdapter(p256, { publicKeyLength: 65, uncompressed: true }),
  [KeyId.ECDSA_P384]: nobleAdapter(p384, { publicKeyLength: 97, uncompressed: true }),
  [KeyId.ECDSA_P521]: nobleAdapter(p521, { publicKeyLength: 133, uncompressed: true }),
  [KeyId.ECDSA_SECP256K1]: nobleAdapter(secp256k1, { publicKeyLength: 65, uncompressed: true }),
  [KeyId.ECDSA_BRAINPOOL_P256R1]: nobleAdapter(brainpoolP256r1, { publicKeyLength: 65, uncompressed: true }),
  [KeyId.ECDSA_BRAINPOOL_P384R1]: nobleAdapter(brainpoolP384r1, { publicKeyLength: 97, uncompressed: true }),
  [KeyId.ECDSA_BRAINPOOL_P512R1]: nobleAdapter(brainpoolP512r1, { publicKeyLength: 129, uncompressed: true }),
  [KeyId.RSA_2048]: {
    validateKeypair: (publicKey, privateKey) => validateRsaKeypair(publicKey, privateKey, 2048),
    validatePublicKey: (publicKey) => validateRsaPublicKey(publicKey, 2048),
  },
  [KeyId.RSA_3072]: {
    validateKeypair: (publicKey, privateKey) => validateRsaKeypair(publicKey, privateKey, 3072),
    validatePublicKey: (publicKey) => validateRsaPublicKey(publicKey, 3072),
  },
  [KeyId.RSA_4096]: {
    validateKeypair: (publicKey, privateKey) => validateRsaKeypair(publicKey, privateKey, 4096),
    validatePublicKey: (publicKey) => validateRsaPublicKey(publicKey, 4096),
  },
};

const ED_ADAPTER: KeypairAdapter = {
  publicKeyLength: 32,
  privateKeyLength: 64,
  derivePublicKey: ed25519PublicFromSecret,
};

function compositeMlDsa44Ed25519PublicFromSeeds(privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== 64) {
    throw new Error("Composite ML-DSA-44 + Ed25519 private material must contain two 32-byte seeds");
  }
  const mlDsa = ml_dsa44.keygen(privateKey.subarray(0, 32));
  let classical: ReturnType<typeof ed25519.generateKeyPairFromSeed> | undefined;
  try {
    classical = ed25519.generateKeyPairFromSeed(privateKey.subarray(32, 64));
    const publicKey = new Uint8Array(1312 + 32);
    publicKey.set(mlDsa.publicKey, 0);
    publicKey.set(classical.publicKey, 1312);
    return publicKey;
  } finally {
    // The ML-DSA secret exists before Ed25519 key generation; keep the
    // cleanup scope open so failures in either component still wipe it.
    mlDsa.secretKey.fill(0);
    classical?.secretKey.fill(0);
    classical?.publicKey.fill(0);
  }
}
function compositeMlDsa65Ed25519PublicFromSeeds(privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== 64) {
    throw new Error("Composite ML-DSA-65 + Ed25519 private material must contain two 32-byte seeds");
  }
  const mlDsa = ml_dsa65.keygen(privateKey.subarray(0, 32));
  let classical: ReturnType<typeof ed25519.generateKeyPairFromSeed> | undefined;
  try {
    classical = ed25519.generateKeyPairFromSeed(privateKey.subarray(32, 64));
    const publicKey = new Uint8Array(1952 + 32);
    publicKey.set(mlDsa.publicKey, 0);
    publicKey.set(classical.publicKey, 1952);
    return publicKey;
  } finally {
    mlDsa.secretKey.fill(0);
    classical?.secretKey.fill(0);
    classical?.publicKey.fill(0);
  }
}

function compositeMlDsa65EcdsaP256PublicFromSeeds(privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== 64) {
    throw new Error("Composite ML-DSA-65 + ECDSA P-256 private material must contain two 32-byte values");
  }
  const scalar = privateKey.subarray(32, 64);
  if (!p256.utils.isValidSecretKey(scalar)) {
    throw new Error("Composite ECDSA P-256 private scalar is invalid");
  }
  const mlDsa = ml_dsa65.keygen(privateKey.subarray(0, 32));
  let classicalPublicKey: Uint8Array | undefined;
  try {
    classicalPublicKey = p256.getPublicKey(scalar, false);
    const publicKey = new Uint8Array(1952 + 65);
    publicKey.set(mlDsa.publicKey, 0);
    publicKey.set(classicalPublicKey, 1952);
    return publicKey;
  } finally {
    mlDsa.secretKey.fill(0);
    classicalPublicKey?.fill(0);
  }
}

const ADAPTERS: Partial<Record<KeyIdType, KeypairAdapter>> = {
  [KeyId.X25519]: {
    publicKeyLength: 32,
    privateKeyLength: 32,
    derivePublicKey: (privateKey) => x25519.getPublicKey(privateKey),
  },
  [KeyId.ED25519]: ED_ADAPTER,
  [KeyId.COMPOSITE_ML_DSA_44_ED25519]: {
    publicKeyLength: 1344,
    privateKeyLength: 64,
    derivePublicKey: compositeMlDsa44Ed25519PublicFromSeeds,
  },
  [KeyId.COMPOSITE_ML_DSA_65_ED25519]: {
    publicKeyLength: 1984,
    privateKeyLength: 64,
    derivePublicKey: compositeMlDsa65Ed25519PublicFromSeeds,
  },
  [KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256]: {
    publicKeyLength: 2017,
    privateKeyLength: 64,
    derivePublicKey: compositeMlDsa65EcdsaP256PublicFromSeeds,
  },
  [KeyId.SOL]: ED_ADAPTER,
  [KeyId.BTC]: {
    publicKeyLength: 33,
    privateKeyLength: 32,
    derivePublicKey: (privateKey) => secp256k1.getPublicKey(privateKey),
  },
  [KeyId.ETH]: {
    publicKeyLength: 33,
    privateKeyLength: 32,
    derivePublicKey: (privateKey) => secp256k1.getPublicKey(privateKey),
  },
  ...classicalAdapters,
  ...pqAdapters,
};

Object.freeze(ADAPTERS);

function toBytes(value: unknown, field: "public" | "private"): Uint8Array {
  if (value instanceof Uint8Array) {
    if (value.byteLength === 0 || value.byteLength > MAX_KEYPAIR_MATERIAL_BYTES) {
      throw new MajikKeyError(`"${field}" key material exceeds the supported size bound`);
    }
    return new Uint8Array(value);
  }
  if (value instanceof ArrayBuffer) {
    if (value.byteLength === 0 || value.byteLength > MAX_KEYPAIR_MATERIAL_BYTES) {
      throw new MajikKeyError(`"${field}" key material exceeds the supported size bound`);
    }
    return new Uint8Array(new Uint8Array(value));
  }
  if (typeof value === "string") {
    const maxBase64Length = Math.ceil(MAX_KEYPAIR_MATERIAL_BYTES / 3) * 4;
    if (
      value.length === 0 ||
      value.length > maxBase64Length ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
    ) {
      throw new MajikKeyError(`Invalid or oversized base64 encoding for "${field}" key material`);
    }
    const decoded = base64ToUint8Array(value);
    if (
      decoded.length === 0 ||
      decoded.length > MAX_KEYPAIR_MATERIAL_BYTES ||
      arrayToBase64(decoded) !== value
    ) {
      decoded.fill(0);
      throw new MajikKeyError(`Invalid, non-canonical or oversized base64 for "${field}" key material`);
    }
    return decoded;
  }
  if (Array.isArray(value)) {
    if (value.length === 0 || value.length > MAX_KEYPAIR_MATERIAL_BYTES) {
      throw new MajikKeyError(`"${field}" byte array exceeds the supported size bound`);
    }
    const bytes = new Uint8Array(value.length);
    for (let i = 0; i < value.length; i++) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
      if (
        !descriptor ||
        !("value" in descriptor) ||
        typeof descriptor.value !== "number" ||
        !Number.isInteger(descriptor.value) ||
        descriptor.value < 0 ||
        descriptor.value > 255
      ) {
        bytes.fill(0);
        throw new MajikKeyError(
          `"${field}" must be a dense byte array containing integers from 0 to 255`,
        );
      }
      bytes[i] = descriptor.value;
    }
    return bytes;
  }
  throw new MajikKeyError(
    `"${field}" must be a Uint8Array, ArrayBuffer, byte array or base64 string`,
  );
}

function validateForId(
  id: KeyIdType,
  publicKey: Uint8Array,
  privateKey: Uint8Array,
): boolean {
  const adapter = ADAPTERS[id];
  if (!adapter) return false;
  try {
    if (adapter.validateKeypair) {
      return adapter.validateKeypair(publicKey, privateKey);
    }
    if (
      adapter.publicKeyLength === undefined ||
      adapter.privateKeyLength === undefined ||
      !adapter.derivePublicKey ||
      publicKey.length !== adapter.publicKeyLength ||
      privateKey.length !== adapter.privateKeyLength
    ) {
      return false;
    }
    const derived = adapter.derivePublicKey(privateKey);
    try {
      return equalBytes(derived, publicKey);
    } finally {
      derived.fill(0);
    }
  } catch {
    return false;
  }
}

function resolveId(
  requestedId: unknown,
  publicKey: Uint8Array,
  privateKey: Uint8Array,
): KeyIdType {
  if (requestedId !== undefined) {
    if (
      typeof requestedId !== "string" ||
      requestedId.length === 0 ||
      requestedId.length > 128
    ) {
      throw new MajikKeyError('The keypair "id" must be a non-empty namespace string');
    }

    const definition = getAlgorithm(requestedId);
    if (!definition) {
      throw new MajikKeyError(`Unknown keypair namespace "${requestedId}"`);
    }
    if (definition.status === "reserved") {
      throw new MajikKeyError(`Keypair namespace "${requestedId}" is reserved`);
    }
    if (definition.status === "unsupported") {
      throw new MajikKeyError(
        `Keypair namespace "${requestedId}" is unsupported: ${definition.note ?? ""}`,
      );
    }
    if (!definition.implemented || !enableableKeyIds().includes(definition.id)) {
      throw new MajikKeyError(
        `Keypair namespace "${requestedId}" is not implemented in this version`,
      );
    }
    if (!ADAPTERS[definition.id]) {
      throw new MajikKeyError(
        `Keypair namespace "${requestedId}" has no standalone keypair validator`,
      );
    }
    if (!validateForId(definition.id, publicKey, privateKey)) {
      throw new MajikKeyError(
        `Public/private key material does not match namespace "${requestedId}"`,
      );
    }
    return definition.id;
  }

  const matches = enableableKeyIds().filter((id) =>
    validateForId(id, publicKey, privateKey),
  );

  if (matches.length === 0) {
    throw new MajikKeyError(
      "Unable to identify a supported keypair namespace from the supplied public/private material",
    );
  }
  if (matches.length > 1) {
    throw new MajikKeyError(
      `Keypair namespace is ambiguous (${matches.join(", ")}). Supply an explicit id.`,
    );
  }
  return matches[0];
}

/**
 * Normalize and validate public-only material for a supported stored namespace.
 * This is used when a locked account admits a new public/encrypted key slot.
 */
export function validatePublicKeyInput(
  requestedId: unknown,
  value: unknown,
): Uint8Array {
  if (
    typeof requestedId !== "string" ||
    requestedId.length === 0 ||
    requestedId.length > 128
  ) {
    throw new MajikKeyError("The key namespace must be a non-empty string");
  }
  const definition = getAlgorithm(requestedId);
  const adapter = ADAPTERS[requestedId as KeyIdType];
  if (
    !definition ||
    definition.kind !== "stored" ||
    !definition.implemented ||
    (definition.status !== "stable" && definition.status !== "experimental") ||
    !adapter
  ) {
    throw new MajikKeyError(
      `Key namespace "${requestedId}" has no supported stored public-key validator`,
    );
  }

  const publicKey = toBytes(value, "public");
  if (adapter.validatePublicKey) {
    if (!adapter.validatePublicKey(publicKey)) {
      publicKey.fill(0);
      throw new MajikKeyError(`Public key for "${requestedId}" failed algorithm-specific validation`);
    }
    return publicKey;
  }
  if (adapter.publicKeyLength === undefined || publicKey.length !== adapter.publicKeyLength) {
    publicKey.fill(0);
    throw new MajikKeyError(
      `Public key for "${requestedId}" must contain exactly ${adapter.publicKeyLength ?? "a valid number of"} bytes`,
    );
  }
  return publicKey;
}

/**
 * Normalizes and cryptographically validates an untrusted standalone keypair.
 * Both explicit ids and inferred ids are checked against public-key derivation.
 */
export function validateKeypairInput(
  input: unknown,
): ValidatedKeypairMaterial {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new MajikKeyError("Standalone keypair JSON must be an object");
  }

  let descriptors: PropertyDescriptorMap;
  try {
    const prototype = Object.getPrototypeOf(input);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new MajikKeyError("Standalone keypair JSON must be a plain data object");
    }
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error) {
    if (error instanceof MajikKeyError) throw error;
    throw new MajikKeyError("Unable to inspect standalone keypair input safely", error);
  }

  for (const key of Reflect.ownKeys(descriptors)) {
    if (typeof key !== "string" || !["id", "public", "private"].includes(key)) {
      throw new MajikKeyError("Standalone keypair JSON contains an unsupported field");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) {
      throw new MajikKeyError(`Standalone keypair field "${key}" must be a data property, not an accessor`);
    }
  }

  const publicDescriptor = descriptors.public;
  const privateDescriptor = descriptors.private;
  const idDescriptor = descriptors.id;
  if (!publicDescriptor || !privateDescriptor) {
    throw new MajikKeyError('Standalone keypair JSON requires "public" and "private" fields');
  }

  const publicKey = toBytes(publicDescriptor.value, "public");
  let privateKey: Uint8Array | undefined;
  try {
    privateKey = toBytes(privateDescriptor.value, "private");
    const id = resolveId(idDescriptor?.value, publicKey, privateKey);
    return {
      id,
      publicKey: Uint8Array.prototype.slice.call(publicKey) as Uint8Array,
      privateKey: Uint8Array.prototype.slice.call(privateKey) as Uint8Array,
    };
  } finally {
    publicKey.fill(0);
    privateKey?.fill(0);
  }
}
