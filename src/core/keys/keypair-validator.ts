import { x25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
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

export interface ValidatedKeypairMaterial {
  id: KeyIdType;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

interface KeypairAdapter {
  publicKeyLength: number;
  privateKeyLength: number;
  derivePublicKey(privateKey: Uint8Array): Uint8Array;
}

interface NobleKeypairAlgorithm {
  lengths: {
    publicKey?: number;
    secretKey?: number;
  };
  getPublicKey(secretKey: Uint8Array): Uint8Array;
}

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
  const embeddedPublic = privateKey.subarray(32);
  if (!equalBytes(embeddedPublic, derived.publicKey)) {
    throw new Error("Ed25519 secret key contains an inconsistent embedded public key");
  }
  return derived.publicKey;
}

function nobleAdapter(algorithm: NobleKeypairAlgorithm): KeypairAdapter {
  const publicKeyLength = algorithm.lengths.publicKey;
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
    derivePublicKey: (privateKey) => algorithm.getPublicKey(privateKey),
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

const ED_ADAPTER: KeypairAdapter = {
  publicKeyLength: 32,
  privateKeyLength: 64,
  derivePublicKey: ed25519PublicFromSecret,
};

const ADAPTERS: Partial<Record<KeyIdType, KeypairAdapter>> = {
  [KeyId.X25519]: {
    publicKeyLength: 32,
    privateKeyLength: 32,
    derivePublicKey: (privateKey) => x25519.getPublicKey(privateKey),
  },
  [KeyId.ED25519]: ED_ADAPTER,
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
  ...pqAdapters,
};

function toBytes(value: unknown, field: "public" | "private"): Uint8Array {
  if (value instanceof Uint8Array) return value.slice();
  if (value instanceof ArrayBuffer) return new Uint8Array(value.slice(0));
  if (typeof value === "string") {
    const base64Pattern =
      /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
    if (!base64Pattern.test(value) || value.length === 0) {
      throw new MajikKeyError(`Invalid base64 encoding for "${field}" key material`);
    }
    const decoded = base64ToUint8Array(value);
    if (arrayToBase64(decoded) !== value) {
      throw new MajikKeyError(`Non-canonical base64 encoding for "${field}" key material`);
    }
    return decoded;
  }
  if (Array.isArray(value)) {
    if (
      value.length === 0 ||
      value.some(
        (byte) =>
          typeof byte !== "number" ||
          !Number.isInteger(byte) ||
          byte < 0 ||
          byte > 255,
      )
    ) {
      throw new MajikKeyError(
        `"${field}" must be a non-empty byte array containing integers from 0 to 255`,
      );
    }
    return Uint8Array.from(value as number[]);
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
  if (
    publicKey.length !== adapter.publicKeyLength ||
    privateKey.length !== adapter.privateKeyLength
  ) {
    return false;
  }

  try {
    return equalBytes(adapter.derivePublicKey(privateKey), publicKey);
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
    if (typeof requestedId !== "string" || requestedId.length === 0) {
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
 * Normalizes and cryptographically validates an untrusted standalone keypair.
 * Both explicit ids and inferred ids are checked against public-key derivation.
 */
export function validateKeypairInput(
  input: unknown,
): ValidatedKeypairMaterial {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new MajikKeyError("Standalone keypair JSON must be an object");
  }

  const candidate = input as Partial<MajikKeypairJSONInput>;
  const publicKey = toBytes(candidate.public, "public");
  const privateKey = toBytes(candidate.private, "private");

  try {
    const id = resolveId(candidate.id, publicKey, privateKey);
    return { id, publicKey: publicKey.slice(), privateKey: privateKey.slice() };
  } finally {
    // These are local parsing copies. The validated return value owns its
    // independent copies and remains intact.
    publicKey.fill(0);
    privateKey.fill(0);
  }
}
