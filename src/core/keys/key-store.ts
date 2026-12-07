/**
 * key-store.ts — Phase 2c core: the single in-memory + at-rest container for
 * every key on a MajikKey account. MajikKey (phase 2c-wire) delegates to this
 * instead of holding one private field per algorithm.
 *
 * Responsibilities
 *  - hold one slot per KeyId: public key, encrypted secret (IV||AES-GCM),
 *    and — only while unlocked — the raw secret
 *  - atomic unlock / lock / re-encrypt (no half-states)
 *  - (de)serialize to the new `keys` entries AND to the legacy flat JSON fields
 *    (Tier 1 migration + optional legacy export)
 *  - round-trip entries from NEWER library versions untouched (opaque
 *    pass-through) so a downgrade-then-save never drops keys
 *
 * It never derives a KDF key itself: callers pass resolver functions, so the
 * "one Argon2id run per operation" guarantee (phase 2a) stays in MajikKey.
 */
import { MajikKeyError } from "../error.js";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  generateRandomBytes,
  IV_LENGTH,
} from "../crypto/crypto-provider.js";
import { arrayToBase64, base64ToUint8Array } from "../utils.js";
import { KeyId } from "./key-id.js";
import { validateKeypairInput, validatePublicKeyInput } from "./keypair-validator.js";
import { KEY_ALGORITHMS, getAlgorithm, knownKeyIds } from "./registry.js";
import type { DerivedKeypair } from "./key-impls.js";
import type { KeyDerivation, KeyEntryJSON } from "./types.js";

/**
 * Internal key-store record. `publicKey` and encrypted bytes are owned by the
 * store; `secretKey` exists only while unlocked and is wiped on lock.
 */
export interface KeySlot {
  id: KeyId;
  publicKey: Uint8Array;
  /** IV(12) || AES-256-GCM ciphertext. Absent for public-only entries. */
  encryptedSecretKey?: Uint8Array;
  /** Raw secret. Present ONLY while the store is unlocked. */
  secretKey?: Uint8Array;
  derivation: KeyDerivation;
  createdAt?: string;
}

/** Supplies the AES key for a slot (X25519 of legacy accounts may need PBKDF2, the rest Argon2id). */
export type KeyResolver = (slot: KeySlot) => Uint8Array;

/** The flat, pre-registry JSON fields (a subset of MajikKeyJSON). */
export interface LegacyKeyJSON {
  publicKey: string;
  encryptedPrivateKey?: string;
  mlKemPublicKey?: string;
  encryptedMlKemSecretKey?: string;
  edPublicKey?: string;
  encryptedEdSecretKey?: string;
  mlDsaPublicKey?: string;
  encryptedMlDsaSecretKey?: string;
  btcPublicKey?: string;
  encryptedBtcSecretKey?: string;
}

const LEGACY_FIELDS: ReadonlyArray<
  readonly [KeyId, keyof LegacyKeyJSON, keyof LegacyKeyJSON]
> = [
  [KeyId.X25519, "publicKey", "encryptedPrivateKey"],
  [KeyId.ML_KEM_768, "mlKemPublicKey", "encryptedMlKemSecretKey"],
  [KeyId.ED25519, "edPublicKey", "encryptedEdSecretKey"],
  [KeyId.ML_DSA_87, "mlDsaPublicKey", "encryptedMlDsaSecretKey"],
  [KeyId.BTC, "btcPublicKey", "encryptedBtcSecretKey"],
];

const secureFill = Uint8Array.prototype.fill;
const zero = (u?: Uint8Array) => {
  if (u) secureFill.call(u, 0);
};

function wipeSlot(slot: KeySlot): void {
  zero(slot.publicKey);
  zero(slot.encryptedSecretKey);
  zero(slot.secretKey);
}

function cloneSlot(slot: KeySlot): KeySlot {
  return {
    id: slot.id,
    publicKey: slot.publicKey.slice(),
    ...(slot.encryptedSecretKey
      ? { encryptedSecretKey: new Uint8Array(slot.encryptedSecretKey) }
      : {}),
    ...(slot.secretKey ? { secretKey: new Uint8Array(slot.secretKey) } : {}),
    derivation: { ...slot.derivation },
    ...(slot.createdAt !== undefined ? { createdAt: slot.createdAt } : {}),
  };
}

/** Give resolver callbacks a detached metadata view without exposing a live secret. */
function resolverSlot(slot: KeySlot): KeySlot {
  const view = cloneSlot(slot);
  zero(view.secretKey);
  view.secretKey = undefined;
  return view;
}


const CANONICAL_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function decodeCanonicalBase64(
  value: unknown,
  label: string,
  maximumBytes = 64 * 1024,
): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > Math.ceil(maximumBytes / 3) * 4 + 4 ||
    !CANONICAL_BASE64.test(value)
  ) {
    throw new MajikKeyError("Invalid or oversized base64 data for " + label);
  }
  const decoded = base64ToUint8Array(value);
  if (
    decoded.length === 0 ||
    decoded.length > maximumBytes ||
    arrayToBase64(decoded) !== value
  ) {
    zero(decoded);
    throw new MajikKeyError("Non-canonical or oversized base64 data for " + label);
  }
  return decoded;
}

interface OpaqueCloneBudget {
  items: number;
  textBytes: number;
}

function cloneOpaqueJson(
  value: unknown,
  budget: OpaqueCloneBudget = { items: 0, textBytes: 0 },
  depth = 0,
): unknown {
  budget.items += 1;
  if (budget.items > 4096 || depth > 16) {
    throw new MajikKeyError("Opaque key entry exceeds its structural limits");
  }

  if (
    value === null ||
    typeof value === "boolean"
  ) return value;

  if (typeof value === "string") {
    budget.textBytes += value.length * 2;
    if (value.length > 64 * 1024 || budget.textBytes > 256 * 1024) {
      throw new MajikKeyError("Opaque key entry exceeds its text-data limits");
    }
    return value;
  }

  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new MajikKeyError("Opaque key entry contains a non-finite number");
    }
    return value;
  }

  if (Array.isArray(value)) {
    if (value.length > 1024) {
      throw new MajikKeyError("Opaque key entry array exceeds its item limit");
    }
    const descriptors = Object.getOwnPropertyDescriptors(value);
    for (const key of Reflect.ownKeys(descriptors)) {
      if (key === "length") continue;
      if (
        typeof key !== "string" ||
        !/^(0|[1-9][0-9]*)$/.test(key) ||
        !(Number(key) < value.length) ||
        !("value" in descriptors[key]!)
      ) {
        throw new MajikKeyError("Opaque key entry arrays must be dense JSON data arrays");
      }
    }
    const out: unknown[] = [];
    for (let i = 0; i < value.length; i++) {
      const descriptor = descriptors[String(i)];
      if (!descriptor || !("value" in descriptor)) {
        throw new MajikKeyError("Opaque key entry arrays must not contain holes");
      }
      out.push(cloneOpaqueJson(descriptor.value, budget, depth + 1));
    }
    return out;
  }

  if (
    !value ||
    typeof value !== "object" ||
    (Object.getPrototypeOf(value) !== Object.prototype &&
      Object.getPrototypeOf(value) !== null)
  ) {
    throw new MajikKeyError("Opaque key entry contains a non-JSON value");
  }

  const descriptors = Object.getOwnPropertyDescriptors(value);
  const out: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(descriptors)) {
    if (
      typeof key !== "string" ||
      key === "__proto__" ||
      key === "prototype" ||
      key === "constructor" ||
      key.length > 256
    ) {
      throw new MajikKeyError("Opaque key entry contains an unsafe property name");
    }
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) {
      throw new MajikKeyError("Opaque key entry properties must be data properties");
    }
    Object.defineProperty(out, key, {
      value: cloneOpaqueJson(descriptor.value, budget, depth + 1),
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  return out;
}

function cloneOpaqueEntry(entry: KeyEntryJSON): KeyEntryJSON {
  return cloneOpaqueJson(entry) as KeyEntryJSON;
}

function sameDerivation(actual: KeyDerivation, expected: KeyDerivation): boolean {
  const allowed = new Set(["scheme", "version", "info", "path", "note"]);
  if (Object.keys(actual).some((key) => !allowed.has(key))) return false;
  return (
    actual.scheme === expected.scheme &&
    actual.version === expected.version &&
    actual.info === expected.info &&
    actual.path === expected.path &&
    actual.note === expected.note
  );
}

function copySlotForAdmission(input: unknown): KeySlot {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new MajikKeyError("Invalid key slot");
  }

  let descriptors: PropertyDescriptorMap;
  try {
    const prototype = Object.getPrototypeOf(input);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new MajikKeyError("Key slots must be plain data objects");
    }
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error) {
    if (error instanceof MajikKeyError) throw error;
    throw new MajikKeyError("Unable to inspect key slot safely", error);
  }

  const allowed = new Set([
    "id", "publicKey", "encryptedSecretKey", "secretKey", "derivation", "createdAt",
  ]);
  for (const key of Reflect.ownKeys(descriptors)) {
    if (
      typeof key !== "string" ||
      !allowed.has(key) ||
      !(key in descriptors) ||
      !("value" in descriptors[key as string]!)
    ) {
      throw new MajikKeyError("Key slot contains unsupported fields or accessors");
    }
  }

  const read = (key: string): unknown => descriptors[key]?.value;
  const id = read("id");
  if (typeof id !== "string" || !getAlgorithm(id)) {
    throw new MajikKeyError("Invalid key slot namespace");
  }
  const definition = getAlgorithm(id)!;
  if (
    definition.kind !== "stored" ||
    !definition.implemented ||
    definition.status === "reserved" ||
    definition.status === "unsupported"
  ) {
    throw new MajikKeyError(`Key slot namespace "${id}" cannot be stored by this version`);
  }

  const publicKey = read("publicKey");
  const encryptedSecretKey = read("encryptedSecretKey");
  const secretKey = read("secretKey");
  const derivation = read("derivation");
  const createdAt = read("createdAt");

  if (
    !(publicKey instanceof Uint8Array) ||
    publicKey.length === 0 ||
    publicKey.length > 64 * 1024 ||
    !(encryptedSecretKey instanceof Uint8Array) ||
    encryptedSecretKey.length < IV_LENGTH + 16 ||
    encryptedSecretKey.length > 64 * 1024
  ) {
    throw new MajikKeyError("Key slot contains malformed or oversized key material");
  }
  if (
    !derivation ||
    typeof derivation !== "object" ||
    Array.isArray(derivation) ||
    (Object.getPrototypeOf(derivation) !== Object.prototype &&
      Object.getPrototypeOf(derivation) !== null)
  ) {
    throw new MajikKeyError("Invalid key slot derivation metadata");
  }
  const derivationDescriptors = Object.getOwnPropertyDescriptors(derivation);
  if (Reflect.ownKeys(derivationDescriptors).some((key) =>
    typeof key !== "string" || !("value" in derivationDescriptors[key as string]!),
  )) {
    throw new MajikKeyError("Key slot derivation metadata cannot contain accessors");
  }
  if (!sameDerivation(derivation as KeyDerivation, definition.derivation)) {
    throw new MajikKeyError(`Unsupported derivation metadata for key "${id}"`);
  }
  if (createdAt !== undefined && (typeof createdAt !== "string" || createdAt.length > 64)) {
    throw new MajikKeyError("Invalid key slot creation timestamp");
  }

  if (secretKey !== undefined) {
    const validated = validateKeypairInput({
      id,
      public: publicKey,
      private: secretKey,
    });
    return {
      id: id as KeyId,
      publicKey: validated.publicKey,
      secretKey: validated.privateKey,
      encryptedSecretKey: new Uint8Array(encryptedSecretKey),
      derivation: { ...definition.derivation },
      ...(createdAt !== undefined ? { createdAt } : {}),
    };
  }

  const validatedPublicKey = validatePublicKeyInput(id, publicKey);
  return {
    id: id as KeyId,
    publicKey: validatedPublicKey,
    encryptedSecretKey: new Uint8Array(encryptedSecretKey),
    derivation: { ...definition.derivation },
    ...(createdAt !== undefined ? { createdAt } : {}),
  };
}

/**
 * Runtime-private vault for stored key slots. Handles atomic unlock/lock,
 * validation, authenticated encryption, and compatibility serialization.
 * This is a low-level building block; applications should normally use
 * `MajikKey` rather than manipulate a store directly.
 */
export class KeyStore {
  readonly #slots = new Map<KeyId, KeySlot>();
  /** Entries whose id this library version doesn't know. Preserved verbatim. */
  readonly #opaque: KeyEntryJSON[] = [];
  #unlocked = false;

  // ── crypto primitives (same on-disk format as every blob since v1) ────────
  /** Encrypt plaintext with AES-256-GCM and prepend a fresh 12-byte IV.
   * @param aesKey 32-byte AES key derived from the vault KDF.
   * @param plaintext Secret bytes to encrypt.
   * @returns A detached `IV || ciphertext || tag` buffer owned by the caller.
   */
  static seal(aesKey: Uint8Array, plaintext: Uint8Array): Uint8Array {
    const iv = generateRandomBytes(IV_LENGTH);
    let ciphertext: Uint8Array | undefined;
    try {
      ciphertext = aesGcmEncrypt(aesKey, iv, plaintext);
      const out = new Uint8Array(iv.length + ciphertext.length);
      out.set(iv, 0);
      out.set(ciphertext, iv.length);
      return out;
    } finally {
      zero(iv);
      zero(ciphertext);
    }
  }

  /** Authenticate and decrypt an AES-256-GCM blob.
   * @param aesKey 32-byte vault AES key.
   * @param blob Encrypted bytes in `IV || ciphertext || tag` format.
   * @param label Human-readable label included in validation errors.
   * @returns Newly allocated plaintext bytes; caller must zeroize when finished.
   * @throws {MajikKeyError} If framing is invalid or authentication fails.
   */
  static open(aesKey: Uint8Array, blob: Uint8Array, label: string): Uint8Array {
    if (!(blob instanceof Uint8Array) || blob.length < IV_LENGTH + 16) {
      throw new MajikKeyError(`Invalid encrypted blob for ${label}`);
    }

    const iv = Uint8Array.prototype.slice.call(blob, 0, IV_LENGTH) as Uint8Array;
    const ciphertext = Uint8Array.prototype.slice.call(blob, IV_LENGTH) as Uint8Array;
    try {
      const plain = aesGcmDecrypt(aesKey, iv, ciphertext);
      if (!plain)
        throw new MajikKeyError(
          `Failed to decrypt ${label} — incorrect passphrase or corrupted data`,
        );
      return plain;
    } finally {
      zero(iv);
      zero(ciphertext);
    }
  }

  // ── construction ──────────────────────────────────────────────────────────

  /** Fresh derivation (create / importFromMnemonicBackup): seals every secret, returns UNLOCKED. */
  static fromDerived(
    derived: ReadonlyMap<KeyId, DerivedKeypair>,
    aesKey: Uint8Array,
  ): KeyStore {
    const store = new KeyStore();
    const staged = new Map<KeyId, KeySlot>();
    try {
      for (const [id, kp] of derived) {
        const definition = KEY_ALGORITHMS[id];
        if (
          !definition ||
          definition.kind !== "stored" ||
          !definition.implemented ||
          definition.status === "reserved" ||
          definition.status === "unsupported" ||
          staged.has(id)
        ) {
          throw new MajikKeyError(`Invalid or duplicate derived key namespace "${id}"`);
        }

        const validated = validateKeypairInput({
          id,
          public: kp.publicKey,
          private: kp.secretKey,
        });
        try {
          const slot: KeySlot = {
            id,
            publicKey: validated.publicKey,
            secretKey: validated.privateKey,
            encryptedSecretKey: KeyStore.seal(aesKey, validated.privateKey),
            derivation: { ...definition.derivation },
            createdAt: new Date().toISOString(),
          };
          staged.set(id, slot);
        } catch (error) {
          zero(validated.publicKey);
          zero(validated.privateKey);
          throw error;
        }
      }
    } catch (error) {
      for (const slot of staged.values()) wipeSlot(slot);
      throw error;
    }

    for (const [id, slot] of staged) store.#slots.set(id, slot);
    store.#unlocked = true;
    return store;
  }

  /** From the new `keys` JSON field. Unknown ids are preserved opaquely. */
  static fromEntries(entries: readonly KeyEntryJSON[]): KeyStore {
    if (!Array.isArray(entries) || entries.length > 64) {
      throw new MajikKeyError("Invalid key registry: expected at most 64 entries");
    }
    const store = new KeyStore();
    const seen = new Set<string>();
    for (let index = 0; index < entries.length; index++) {
      const entryDescriptor = Object.getOwnPropertyDescriptor(entries, String(index));
      if (!entryDescriptor || !("value" in entryDescriptor)) {
        throw new MajikKeyError("Invalid key registry: entries must be dense data values");
      }
      const e = entryDescriptor.value as KeyEntryJSON;
      if (
        !e ||
        typeof e !== "object" ||
        Array.isArray(e) ||
        (Object.getPrototypeOf(e) !== Object.prototype && Object.getPrototypeOf(e) !== null)
      ) {
        throw new MajikKeyError("Invalid key entry in `keys`");
      }
      const descriptors = Object.getOwnPropertyDescriptors(e);
      if (Reflect.ownKeys(descriptors).some((key) =>
        typeof key !== "string" || !("value" in descriptors[key as string]!),
      )) {
        throw new MajikKeyError("Invalid key entry: accessors and symbol properties are not allowed");
      }
      if (
        typeof e.id !== "string" || e.id.length === 0 || e.id.length > 128 ||
        typeof e.publicKey !== "string" || e.publicKey.length === 0 || e.publicKey.length > 64 * 1024 ||
        (e.encryptedSecretKey !== undefined &&
          (typeof e.encryptedSecretKey !== "string" ||
            e.encryptedSecretKey.length === 0 ||
            e.encryptedSecretKey.length > 64 * 1024))
      ) {
        throw new MajikKeyError("Invalid key entry in `keys`: malformed or oversized key material");
      }
      if (
        !e.derivation ||
        typeof e.derivation !== "object" ||
        Array.isArray(e.derivation) ||
        (Object.getPrototypeOf(e.derivation) !== Object.prototype &&
          Object.getPrototypeOf(e.derivation) !== null)
      ) {
        throw new MajikKeyError(`Invalid derivation metadata for key "${e.id}"`);
      }
      const derivationDescriptors = Object.getOwnPropertyDescriptors(e.derivation);
      if (Reflect.ownKeys(derivationDescriptors).some((key) =>
        typeof key !== "string" || !("value" in derivationDescriptors[key as string]!),
      )) {
        throw new MajikKeyError("Invalid derivation metadata: accessors are not allowed");
      }
      if (
        typeof e.derivation.scheme !== "string" ||
        e.derivation.scheme.length === 0 ||
        e.derivation.scheme.length > 128 ||
        !Number.isSafeInteger(e.derivation.version) ||
        e.derivation.version < 1
      ) {
        throw new MajikKeyError(`Invalid derivation metadata for key "${e.id}"`);
      }
      for (const field of ["info", "path", "note"] as const) {
        const value = e.derivation[field];
        if (value !== undefined && (typeof value !== "string" || value.length > 1024)) {
          throw new MajikKeyError(`Invalid derivation metadata field "${field}"`);
        }
      }
      if (e.createdAt !== undefined &&
        (typeof e.createdAt !== "string" || e.createdAt.length > 64)) {
        throw new MajikKeyError(`Invalid createdAt metadata for key "${e.id}"`);
      }
      if (seen.has(e.id))
        throw new MajikKeyError(`Duplicate key entry "${e.id}"`);
      seen.add(e.id);
      const algorithm = getAlgorithm(e.id);
      const checkedPublic = decodeCanonicalBase64(e.publicKey, "key " + e.id + " public key");
      if (e.encryptedSecretKey !== undefined) {
        const checkedEncrypted = decodeCanonicalBase64(
          e.encryptedSecretKey,
          "key " + e.id + " encrypted secret",
        );
        if (checkedEncrypted.length < IV_LENGTH + 16) {
          zero(checkedPublic);
          zero(checkedEncrypted);
          throw new MajikKeyError("Invalid encrypted secret length for key " + e.id);
        }
        zero(checkedEncrypted);
      }
      const isManaged =
        !!algorithm &&
        algorithm.kind === "stored" &&
        algorithm.implemented &&
        (algorithm.status === "stable" || algorithm.status === "experimental");
      if (!isManaged) {
        zero(checkedPublic);
        store.#opaque.push(cloneOpaqueEntry(e));
        // Unknown, reserved, unsupported and derived ids remain opaque. Deep
        // copy every field—including nested derivation extensions—within the
        // bounded JSON-data budget so no caller-owned object is retained.
        continue;
      }
      const allowedManagedFields = new Set([
        "id", "publicKey", "encryptedSecretKey", "derivation", "createdAt",
      ]);
      if (Reflect.ownKeys(descriptors).some(
        (key) => typeof key !== "string" || !allowedManagedFields.has(key),
      )) {
        zero(checkedPublic);
        throw new MajikKeyError(
          "Known key entries cannot contain unrecognized extension fields",
        );
      }
      if (!sameDerivation(e.derivation, algorithm!.derivation)) {
        zero(checkedPublic);
        throw new MajikKeyError(
          `Unsupported derivation scheme/version for known key "${e.id}"`,
        );
      }
      let publicKey: Uint8Array;
      try {
        publicKey = validatePublicKeyInput(e.id, checkedPublic);
      } finally {
        zero(checkedPublic);
      }
      let encryptedSecretKey: Uint8Array | undefined;
      if (e.encryptedSecretKey !== undefined) {
        encryptedSecretKey = decodeCanonicalBase64(
          e.encryptedSecretKey,
          "key " + e.id + " encrypted secret",
        );
      }
      store.#slots.set(e.id as KeyId, {
        id: e.id as KeyId,
        publicKey,
        encryptedSecretKey,
        derivation: { ...e.derivation },
        createdAt: e.createdAt,
      });
    }
    return store;
  }

  /** Tier 1 migration: wrap the flat pre-registry fields. No secrets, no KDF needed. */
  static fromLegacyJSON(j: LegacyKeyJSON): KeyStore {
    if (
      !j ||
      typeof j !== "object" ||
      Array.isArray(j) ||
      (Object.getPrototypeOf(j) !== Object.prototype && Object.getPrototypeOf(j) !== null)
    ) {
      throw new MajikKeyError("Legacy key JSON must be a plain data object");
    }
    const descriptors = Object.getOwnPropertyDescriptors(j);
    const allowedFields = new Set(
      LEGACY_FIELDS.flatMap(([, publicField, encryptedField]) => [
        publicField,
        encryptedField,
      ]),
    );
    for (const key of Reflect.ownKeys(descriptors)) {
      if (
        typeof key !== "string" ||
        !allowedFields.has(key as keyof LegacyKeyJSON) ||
        !("value" in descriptors[key as string]!)
      ) {
        throw new MajikKeyError("Legacy key JSON contains unsupported fields or accessors");
      }
    }

    const store = new KeyStore();
    for (const [id, publicField, encryptedField] of LEGACY_FIELDS) {
      const publicValue = descriptors[publicField as string]?.value;
      const encryptedValue = descriptors[encryptedField as string]?.value;
      if (publicValue === undefined || publicValue === "") {
        if (encryptedValue !== undefined && encryptedValue !== "") {
          throw new MajikKeyError("Legacy encrypted secret for " + id + " has no public key");
        }
        continue;
      }
      if (typeof publicValue !== "string" || publicValue.length > 64 * 1024) {
        throw new MajikKeyError("Invalid legacy public key for " + id);
      }
      if (encryptedValue !== undefined &&
        (typeof encryptedValue !== "string" || encryptedValue.length > 64 * 1024)) {
        throw new MajikKeyError("Invalid legacy encrypted secret for " + id);
      }
      const encodedPublicKey = decodeCanonicalBase64(publicValue, "legacy public key " + id);
      let publicKey: Uint8Array;
      try {
        publicKey = validatePublicKeyInput(id, encodedPublicKey);
      } finally {
        zero(encodedPublicKey);
      }
      let encryptedSecretKey: Uint8Array | undefined;
      if (encryptedValue !== undefined) {
        encryptedSecretKey = decodeCanonicalBase64(
          encryptedValue,
          "legacy encrypted secret " + id,
        );
        if (encryptedSecretKey.length < IV_LENGTH + 16) {
          zero(publicKey);
          zero(encryptedSecretKey);
          throw new MajikKeyError("Invalid legacy encrypted secret length for " + id);
        }
      }
      store.#slots.set(id, {
        id,
        publicKey,
        encryptedSecretKey,
        derivation: { ...KEY_ALGORITHMS[id].derivation },
      });
    }
    if (!store.#slots.has(KeyId.X25519)) {
      for (const slot of store.#slots.values()) wipeSlot(slot);
      throw new MajikKeyError("Legacy key JSON is missing the X25519 public key");
    }
    return store;
  }

  // ── queries ───────────────────────────────────────────────────────────────

  /** Whether secret buffers are currently retained by the store. */
  get isUnlocked(): boolean {
    return this.#unlocked;
  }
  /** Check whether a stored slot exists for an id. */
  has(id: string): boolean {
    return this.#slots.has(id as KeyId);
  }
  /** Check whether every requested id has a stored slot. */
  hasAll(ids: readonly string[]): boolean {
    return ids.every((i) => this.has(i));
  }
  /** Return requested ids for which no stored slot exists. */
  missing(ids: readonly KeyId[]): KeyId[] {
    return ids.filter((i) => !this.#slots.has(i));
  }
  /** Stored ids in canonical registry order. */
  ids(): KeyId[] {
    return knownKeyIds().filter((id) => this.#slots.has(id));
  }
  /** `true` when an unknown/future registry entry carries encrypted secret bytes. */
  get hasOpaqueSecrets(): boolean {
    return this.#opaque.some((e) => !!e.encryptedSecretKey);
  }
  /**
   * Return a detached snapshot of a slot. When unlocked, secretKey is a
   * caller-owned copy; callers MUST zero it when finished. Mutating any
   * snapshot field never changes the store.
   */
  slot(id: KeyId): KeySlot | undefined {
    const slot = this.#slots.get(id);
    return slot ? cloneSlot(slot) : undefined;
  }

  /** Return a detached copy of a stored public key.
   * @throws {MajikKeyError} If the id is not stored.
   */
  getPublicKey(id: string): Uint8Array {
    const s = this.#slots.get(id as KeyId);
    if (!s) throw new MajikKeyError(`No "${id}" key on this account`);
    return s.publicKey.slice();
  }

  /** Return the live store-owned secret for an unlocked stored key.
   * Callers must treat the returned bytes as read-only; `lock()` wipes this buffer.
   * @throws {MajikKeyError} If the key is absent or the store is locked.
   */
  getSecretKey(id: string): Uint8Array {
    const s = this.#slots.get(id as KeyId);
    if (!s) throw new MajikKeyError(`No "${id}" key on this account`);
    if (!this.#unlocked || !s.secretKey)
      throw new MajikKeyError("MajikKey is locked. Call unlock() first.");
    return s.secretKey;
  }

  /**
   * Non-throwing access to the live store-owned secret while unlocked.
   * This is intentionally a mutable reference so lock() can zero the same
   * allocation; callers MUST treat it as read-only.
   */
  peekSecretKey(id: string): Uint8Array | undefined {
    return this.#unlocked ? this.#slots.get(id as KeyId)?.secretKey : undefined;
  }

  /**
   * Install raw secrets onto existing slots and mark the store unlocked
   * (fromDangerousJSON). Every id must already have a slot, and every slot
   * with encrypted material must receive its corresponding raw secret.
   *
   * The store validates and retains detached copies. The caller keeps ownership
   * of the supplied buffers and MUST zero them after this call.
   */
  attachSecrets(secrets: ReadonlyMap<string, Uint8Array>): void {
    const staged = new Map<KeyId, Uint8Array>();
    try {
      for (const [id, secret] of secrets) {
        const slot = this.#slots.get(id as KeyId);
        if (!slot)
          throw new MajikKeyError(`Secret supplied for unknown key "${id}"`);

        const validated = validateKeypairInput({
          id,
          public: slot.publicKey,
          private: secret,
        });
        zero(validated.publicKey);
        staged.set(slot.id, validated.privateKey);
      }

      const expected = [...this.#slots.values()]
        .filter((slot) => !!slot.encryptedSecretKey)
        .map((slot) => slot.id);
      if (expected.some((id) => !staged.has(id))) {
        throw new MajikKeyError(
          "Secret import must provide every encrypted key in the registry",
        );
      }
    } catch (error) {
      for (const secret of staged.values()) zero(secret);
      throw error;
    }

    for (const [id, secret] of staged) {
      const slot = this.#slots.get(id)!;
      zero(slot.secretKey);
      slot.secretKey = secret;
    }
    this.#unlocked = true;
  }

  /**
   * Detached raw-secret copies for every slot (only while unlocked).
   * The caller owns these copies and MUST zero them when finished.
   * Used by toDangerousJSON.
   */
  exportSecrets(): Map<KeyId, Uint8Array> {
    if (!this.#unlocked)
      throw new MajikKeyError("MajikKey is locked. Call unlock() first.");
    const out = new Map<KeyId, Uint8Array>();
    for (const s of this.#slots.values())
      if (s.secretKey) out.set(s.id, s.secretKey.slice());
    return out;
  }

  // ── lock / unlock (atomic) ────────────────────────────────────────────────

  /** Decrypt every secret into temporaries; commit only if ALL succeed. */
  unlock(keyFor: KeyResolver): void {
    const staged = new Map<KeyId, Uint8Array>();
    try {
      for (const slot of this.#slots.values()) {
        if (!slot.encryptedSecretKey) continue;
        const view = resolverSlot(slot);
        let aesKey: Uint8Array;
        try {
          aesKey = keyFor(view);
        } finally {
          wipeSlot(view);
        }
        const plaintext = KeyStore.open(
          aesKey,
          slot.encryptedSecretKey,
          `${slot.id} secret key`,
        );
        try {
          const validated = validateKeypairInput({
            id: slot.id,
            public: slot.publicKey,
            private: plaintext,
          });
          zero(validated.publicKey);
          zero(validated.privateKey);
          staged.set(slot.id, plaintext);
        } catch (error) {
          zero(plaintext);
          throw new MajikKeyError(
            `Decrypted secret for "${slot.id}" does not match its stored public key`,
            error,
          );
        }
      }
    } catch (e) {
      for (const p of staged.values()) zero(p);
      throw e;
    }
    for (const [id, secret] of staged) {
      const slot = this.#slots.get(id)!;
      zero(slot.secretKey);
      slot.secretKey = secret;
    }
    this.#unlocked = true;
  }

  /** Zeroize every store-owned secret buffer and transition to the locked state. */
  lock(): void {
    for (const s of this.#slots.values()) {
      zero(s.secretKey);
      s.secretKey = undefined;
    }
    this.#unlocked = false;
  }

  // ── passphrase change / KDF migration (decrypt all → seal all → commit) ───

  /** Returns freshly sealed blobs under `newKey`. Mutates nothing. */
  prepareReseal(
    oldKeyFor: KeyResolver,
    newKey: Uint8Array,
  ): Map<KeyId, Uint8Array> {
    if (this.hasOpaqueSecrets)
      throw new MajikKeyError(
        "This account holds keys from a newer library version. Upgrade the library before changing the passphrase.",
      );
    const out = new Map<KeyId, Uint8Array>();
    try {
      for (const slot of this.#slots.values()) {
        if (!slot.encryptedSecretKey) continue;
        const view = resolverSlot(slot);
        let aesKey: Uint8Array;
        try {
          aesKey = oldKeyFor(view);
        } finally {
          wipeSlot(view);
        }
        const plain = KeyStore.open(
          aesKey,
          slot.encryptedSecretKey,
          `${slot.id} secret key`,
        );
        try {
          const validated = validateKeypairInput({
            id: slot.id,
            public: slot.publicKey,
            private: plain,
          });
          zero(validated.publicKey);
          zero(validated.privateKey);
          out.set(slot.id, KeyStore.seal(newKey, plain));
        } catch (error) {
          throw new MajikKeyError(
            `Decrypted secret for "${slot.id}" does not match its stored public key`,
            error,
          );
        } finally {
          zero(plain);
        }
      }
      return out;
    } catch (error) {
      for (const blob of out.values()) zero(blob);
      out.clear();
      throw error;
    }
  }

  /** Atomically replace every encrypted slot with a fully validated resealed blob set. */
  commitReseal(blobs: ReadonlyMap<KeyId, Uint8Array>): void {
    const expected = [...this.#slots.values()]
      .filter((slot) => !!slot.encryptedSecretKey)
      .map((slot) => slot.id);
    if (blobs.size !== expected.length) {
      throw new MajikKeyError("Reseal commit must contain every encrypted key exactly once");
    }
    for (const id of expected) {
      if (!blobs.has(id)) {
        throw new MajikKeyError(`Reseal commit is missing encrypted key "${id}"`);
      }
    }

    const staged = new Map<KeyId, Uint8Array>();
    try {
      for (const [id, blob] of blobs) {
        const slot = this.#slots.get(id);
        if (!slot || !slot.encryptedSecretKey || !expected.includes(id)) {
          throw new MajikKeyError(`Cannot reseal unknown or public-only key "${id}"`);
        }
        if (
          !(blob instanceof Uint8Array) ||
          blob.length < IV_LENGTH + 16 ||
          blob.length > 64 * 1024
        ) {
          throw new MajikKeyError(`Invalid resealed ciphertext for "${id}"`);
        }
        staged.set(id, new Uint8Array(blob));
      }
    } catch (error) {
      for (const blob of staged.values()) zero(blob);
      throw error;
    }

    for (const [id, blob] of staged) {
      const slot = this.#slots.get(id)!;
      zero(slot.encryptedSecretKey);
      slot.encryptedSecretKey = blob;
    }
  }

  /** Add one key after the caller has sealed its secret material. */
  add(slot: KeySlot): void {
    this.addMany([slot]);
  }

  /**
   * Atomically admit a staged batch. Every id is checked before the first
   * mutation, so duplicate ids cannot leave a partially extended registry.
   */
  addMany(slots: readonly KeySlot[]): void {
    const staged = new Map<KeyId, KeySlot>();
    try {
      for (const input of slots) {
        const slot = copySlotForAdmission(input);
        if (staged.has(slot.id) || this.#slots.has(slot.id)) {
          wipeSlot(slot);
          throw new MajikKeyError(`"${slot.id}" already exists on this account`);
        }
        staged.set(slot.id, slot);
      }
    } catch (error) {
      for (const slot of staged.values()) wipeSlot(slot);
      throw error;
    }

    for (const [id, slot] of staged) this.#slots.set(id, slot);
  }

  // ── serialization ─────────────────────────────────────────────────────────

  /** Serialize known entries plus detached opaque future entries for registry JSON. */
  toEntries(): KeyEntryJSON[] {
    const known = this.ids().map((id): KeyEntryJSON => {
      const s = this.#slots.get(id)!;
      return {
        id,
        publicKey: arrayToBase64(s.publicKey),
        ...(s.encryptedSecretKey
          ? { encryptedSecretKey: arrayToBase64(s.encryptedSecretKey) }
          : {}),
        derivation: { ...s.derivation },
        ...(s.createdAt ? { createdAt: s.createdAt } : {}),
      };
    });
    const opaque = this.#opaque.map((entry) => cloneOpaqueEntry(entry));
    return [...known, ...opaque];
  }

  /** Flat pre-registry fields — for `toJSON({ legacy: true })` so older readers keep working. */
  toLegacyJSON(): LegacyKeyJSON {
    const out: Partial<LegacyKeyJSON> = {};
    for (const [id, pubField, encField] of LEGACY_FIELDS) {
      const s = this.#slots.get(id);
      if (!s) continue;
      out[pubField] = arrayToBase64(s.publicKey);
      if (s.encryptedSecretKey)
        out[encField] = arrayToBase64(s.encryptedSecretKey);
    }
    return out as LegacyKeyJSON;
  }
}


Object.freeze(KeyStore);
Object.freeze(KeyStore.prototype);