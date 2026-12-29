/**
 * MajikKey.ts
 * Seed phrase account library for the Majikah ecosystem.
 *
 * v0.8 — key REGISTRY. Every account stores a set of keypairs in a KeyStore,
 * addressed by namespaced id (see core/keys/key-id.ts). The core four
 * (classic:x25519, classic:ed25519, pq:ml-kem-768, pq:ml-dsa-87) are always
 * present on new accounts; anything else is opt-in via `keys` / `addKeys()`.
 *
 * The pre-registry per-algorithm getters still work and are marked
 * @deprecated: they are thin wrappers over the registry accessors.
 *
 * Derivation (all deterministic from the BIP-39 mnemonic) lives in
 * core/keys/key-impls.ts. Frozen "legacy-v1" recipes are pinned by
 * vectors/legacy-v1.vectors.json.
 */

import {
  generateMnemonic as bip39GenerateMnemonic,
  mnemonicToSeed,
  validateMnemonic,
} from "@scure/bip39";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  deriveKeyFromPassphraseArgon2,
  deriveKeyFromMnemonicArgon2,
  deriveKeyFromPassphrase,
  fingerprintFromPublicRaw,
  generateRandomBytes,
  IV_LENGTH,
} from "./core/crypto/crypto-provider.js";
import {
  MajikContactData,
  MajikContactMeta,
} from "@majikah/majik-contact";
import { MajikContact } from "@majikah/majik-contact";
import {
  arrayToBase64,
  base64ToArrayBuffer,
  utf8ToBase64,
  base64ToUtf8,
  seedStringToArray,
  seedArrayToString,
  base64ToUint8Array,
} from "./core/utils.js";

import {
  KDF_VERSION,
  KDF_PROFILES,
  LEGACY_MAJIK_MNEMONIC_SALT,
  BACKUP_SALT_WRITE_VERSION,
  backupSaltFor,
} from "./core/crypto/constants.js";
import { MajikKeyValidator } from "./core/validator.js";
import { BACKUP_FORMAT_VERSION } from "./core/backup/types.js";
import { MajikKeyError } from "./core/error.js";
import type {
  BitcoinRawPublicKey,
  ED25519RawPublicKey,
  MajikKeyAddress,
  MajikKeyDangerousJSON,
  MajikKeyFingerprint,
  MajikKeyJSON,
  MajikKeyMetadata,
  MLDSA87RawPublicKey,
  MLKEM768RawPublicKey,
  MnemonicJSON,
  X25519RawKey,
} from "./core/types.js";
import { MajikMessageIdentity } from "./core/database/system/identity.js";
import { MajikUser } from "@thezelijah/majik-user";
import { MnemonicLanguage, WORDLISTS } from "./core/crypto/wordlist.js";

import {
  MajikKeyWeb3Namespace,
  BitcoinDerivationOptions,
  BitcoinKeypairMaterial,
  deriveBitcoinKeypairFromSeed,
  signWithBitcoinMaterial,
  toBitcoinAddress,
  toWIF,
  deriveSolanaKeypairFromEdSecretKey,
  signWithSolanaMaterial,
  solanaAddressFromPublicKey,
  SolanaKeypairMaterial,
  solanaMaterialFromEd25519SecretKey,
  toSolanaAddress,
  toSolanaKeyPairSigner,
  EthereumKeypairMaterial,
  ethereumAddressFromPublicKey,
  signEthereumHash,
  signEthereumMessage,
  toEthereumPrivateKeyHex,
} from "./core/web3/index.js";

import { CORE_KEYS, KeyFamily, KeyId } from "./core/keys/key-id.js";
import {
  KEY_ALGORITHMS,
  enableableKeyIds,
  getAlgorithm,
  knownKeyIds,
  resolveRequestedKeys,
} from "./core/keys/registry.js";
import { deriveKeys } from "./core/keys/key-impls.js";
import { KeyStore, KeySlot } from "./core/keys/key-store.js";
import { validateKeypairInput } from "./core/keys/keypair-validator.js";
import { KeyInfo, MajikKeypair } from "./core/keys/keypair-handle.js";
import { MajikCompositeKeypair } from "./core/keys/composite-keypair.js";
import type { KeyPurpose } from "./core/keys/types.js";
import type { MajikKeypairInput } from "./core/keys/keypair-handle.js";
import { MajikKeyMJKKEY } from "./majik-key-mjkkey.js";
import type { MJKKEYFileLike } from "./core/mjkkey/types.js";

export { KeyId, KeyFamily, CORE_KEYS } from "./core/keys/key-id.js";
export { MajikKeypair } from "./core/keys/keypair-handle.js";
export { MajikCompositeKeypair } from "./core/keys/composite-keypair.js";
export type { CompositeKeyComponent, CompositeKeyComponentInput, CompositeKeypair } from "./core/keys/composite-keypair.js";
export type { KeyInfo } from "./core/keys/keypair-handle.js";
export type { MajikKeypairInput } from "./core/keys/keypair-handle.js";

const secureFill = Uint8Array.prototype.fill;

function equalBytesConstantTime(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let i = 0; i < left.length; i++) difference |= left[i]! ^ right[i]!;
  return difference === 0;
}

const SALT_SIZE = 32;
const KEYS_VERSION = 1;

// ─── Interfaces ───────────────────────────────────────────────────────────────
/**
 * In-memory identity bundle for an *unlocked* MajikKey. Returned by
 * `toKeyIdentity()`. Kept for backward compatibility; prefer the registry
 * accessors (`getKeypair()`, `getPublicKey()`, `getPrivateKey(id)`).
 */
export interface MajikKeyIdentity {
  id: MajikKeyFingerprint;
  publicKey: X25519RawKey;
  fingerprint: MajikKeyFingerprint;
  privateKey: X25519RawKey;
  encryptedPrivateKey: ArrayBuffer;
  salt: string;
  kdfVersion: KDF_VERSION;
  mlKemPublicKey: Uint8Array;
  mlKemSecretKey?: Uint8Array;
  edPublicKey?: Uint8Array;
  edSecretKey?: Uint8Array;
  mlDsaPublicKey?: Uint8Array;
  mlDsaSecretKey?: Uint8Array;
  /** @experimental */
  btcPublicKey?: Uint8Array;
  /** @experimental */
  btcSecretKey?: Uint8Array;
}

/** @deprecated Pre-registry shape. No longer produced; kept so existing type imports keep compiling. */
export type MajikKeyDerivedIdentity = MajikKeyIdentity & {
  encryptedMlKemSecretKey: ArrayBuffer;
  encryptedEdSecretKey: ArrayBuffer;
  encryptedMlDsaSecretKey: ArrayBuffer;
  encryptedBtcSecretKey?: ArrayBuffer;
};

/**
 * Compact, JSON-safe identity projection for consumers that only need the
 * account id, public X25519 key, fingerprint, and encrypted identity secret.
 * `toSerializedIdentity()` requires an unlocked account for compatibility.
 */
export interface SerializedIdentity {
  id: string;
  publicKey: MajikKeyAddress;
  fingerprint: MajikKeyFingerprint;
  encryptedPrivateKey?: string;
  salt?: string;
}

/** @deprecated Pre-registry constructor payload. The constructor now takes a KeyStore. */
export interface MajikKeyConstructorOptions {
  id: string;
  publicKey: X25519RawKey;
  publicKeyBase64: MajikKeyAddress;
  fingerprint: MajikKeyFingerprint;
  encryptedPrivateKey: ArrayBuffer;
  encryptedPrivateKeyBase64: string;
  salt: string;
  backup: string;
  label?: string;
  timestamp?: Date;
  kdfVersion?: KDF_VERSION;
  mlKemPublicKey: MLKEM768RawPublicKey;
  mlKemSecretKey?: Uint8Array;
  encryptedMlKemSecretKey?: ArrayBuffer;
  encryptedMlKemSecretKeyBase64?: string;
  privateKey?: X25519RawKey;
  edPublicKey?: ED25519RawPublicKey;
  encryptedEdSecretKey?: ArrayBuffer;
  encryptedEdSecretKeyBase64?: string;
  mlDsaPublicKey?: MLDSA87RawPublicKey;
  encryptedMlDsaSecretKey?: ArrayBuffer;
  encryptedMlDsaSecretKeyBase64?: string;
  edSecretKey?: Uint8Array;
  mlDsaSecretKey?: Uint8Array;
  btcPublicKey?: BitcoinRawPublicKey;
  encryptedBtcSecretKey?: ArrayBuffer;
  encryptedBtcSecretKeyBase64?: string;
  btcSecretKey?: Uint8Array;
  mnemonicLanguage?: MnemonicLanguage;
}

/** Options for create(), fromMnemonicJSON() and importFromMnemonicBackup(). */
export interface MajikKeyCreateOptions {
  mnemonicLanguage?: MnemonicLanguage;
  /**
   * Extra keypairs to create ON TOP of the core four (always included).
   * Defaults to none. e.g. `keys: [KeyId.BTC]`.
   */
  keys?: KeyId[];
  /** @deprecated Use `keys: [KeyId.BTC]`. `true` adds `web3:btc`; omitted/false no longer derives it. */
  deriveBitcoin?: boolean;
}

/** Options controlling backward-compatible fields in `MajikKey.toJSON()`. */
export interface MajikKeyToJSONOptions {
  /**
   * Also write the pre-registry flat fields (`encryptedMlKemSecretKey`, …)
   * so older library versions / the Rust port can read the export.
   * Defaults to TRUE in this release; planned to flip to false in the next major.
   */
  legacy?: boolean;
}

/** Internal constructor payload. */
interface MajikKeyInit {
  id: string;
  fingerprint: MajikKeyFingerprint;
  salt: string;
  backup: string;
  label?: string;
  timestamp?: Date;
  kdfVersion?: KDF_VERSION;
  mnemonicLanguage?: MnemonicLanguage;
  store: KeyStore;
}

/**
 * MajikKey
 * ---
 * Registry of keypairs deterministically derived from one BIP-39 mnemonic.
 * See core/keys/registry.ts for every supported algorithm and its status.
 */
export class MajikKey {
  readonly #id: string;
  readonly #publicKey: X25519RawKey;
  readonly #publicKeyBase64: string;
  readonly #fingerprint: string;
  readonly #backup: string;
  readonly #timestamp: Date;
  readonly #mnemonicLanguage: MnemonicLanguage;

  readonly #store: KeyStore;
  #salt: string;
  #label: string;
  #kdfVersion: KDF_VERSION;

  /** @experimental derived view over classic:ed25519; cached while unlocked */
  #solanaKeypairMaterial?: SolanaKeypairMaterial;

  private constructor(init: MajikKeyInit) {
    this.#id = init.id;
    this.#store = init.store;
    const xPub = init.store.getPublicKey(KeyId.X25519);
    this.#publicKey = { raw: xPub };
    this.#publicKeyBase64 = arrayToBase64(xPub);
    this.#fingerprint = init.fingerprint;
    this.#salt = init.salt;
    this.#backup = init.backup;
    this.#label = init.label || "";
    this.#timestamp = init.timestamp ? new Date(init.timestamp.getTime()) : new Date();
    this.#kdfVersion = init.kdfVersion ?? KDF_VERSION.PBKDF2;
    this.#mnemonicLanguage = init.mnemonicLanguage || "en";
  }

  // ── Getters ─────────────────────────────────────────────────────────────────

  /** Stable account identifier. For accounts created by this library it is the X25519 fingerprint. */
  get id(): MajikKeyFingerprint {
    return this.#id;
  }
  /** Base64-encoded SHA-256 fingerprint of the account's X25519 public key. */
  get fingerprint(): MajikKeyFingerprint {
    return this.#fingerprint;
  }
  /** X25519 public key. Always available, even when locked. */
  get publicKey(): X25519RawKey {
    return { ...this.#publicKey, raw: this.#publicKey.raw.slice() };
  }
  /** Base64-encoded X25519 public key. Safe to persist or share. */
  get publicKeyBase64(): MajikKeyAddress {
    return this.#publicKeyBase64;
  }
  /** User-editable, non-secret account label. */
  get label(): string {
    return this.#label;
  }
  /** BIP-39 wordlist language associated with this account. */
  get mnemonicLanguage(): MnemonicLanguage {
    return this.#mnemonicLanguage;
  }
  /** Encrypted mnemonic-verification backup carried with the account. */
  get backup(): string {
    return this.#backup;
  }
  /** Account creation timestamp, returned as a defensive `Date` copy. */
  get timestamp(): Date {
    return new Date(this.#timestamp.getTime());
  }
  /** Version of the KDF profile used to protect this account's stored secrets. */
  get kdfVersion(): KDF_VERSION {
    return this.#kdfVersion;
  }
  /** `true` when the account vault uses the current Argon2id KDF profile. */
  get isArgon2id(): boolean {
    return this.#kdfVersion === KDF_VERSION.ARGON2ID;
  }
  /** `true` when private-key buffers are unavailable in the account's active store. */
  get isLocked(): boolean {
    return !this.#store.isUnlocked;
  }
  /** `true` when the account currently holds decrypted private-key material. */
  get isUnlocked(): boolean {
    return this.#store.isUnlocked;
  }

  /** `true` if this account holds every key in CORE_KEYS. Legacy accounts may not — see `missingKeys()` / `addKeys()`. */
  get isCoreComplete(): boolean {
    return this.#store.hasAll(CORE_KEYS);
  }

  /** `true` if this account is on Argon2id *and* has ML-KEM-768 keys. */
  get isFullyUpgraded(): boolean {
    return this.isArgon2id && this.hasMlKem;
  }

  // ── Registry accessors ──────────────────────────────────────────────────────

  /** Is this key present on the account? Works while locked. Derived views (web3:sol) count when their source key exists. */
  hasKey(id: KeyId): boolean {
    if (this.#store.has(id)) return true;
    const def = getAlgorithm(id);
    return (
      !!def &&
      def.kind === "derived" &&
      !!def.derivedFrom &&
      this.#store.has(def.derivedFrom)
    );
  }

  /** Returns `true` only when every requested key id is present (including derivable views). */
  hasKeys(ids: readonly KeyId[]): boolean {
    return ids.every((id) => this.hasKey(id));
  }

  /** Which of `ids` (default: the core four) are NOT on this account. */
  missingKeys(ids: readonly KeyId[] = CORE_KEYS): KeyId[] {
    return ids.filter((id) => !this.hasKey(id));
  }

  /** Namespaced ids of every key available on this account, in canonical order. */
  availableKeys(options?: { family?: KeyFamily }): KeyId[] {
    return knownKeyIds(options?.family).filter((id) => this.hasKey(id));
  }

  /** Metadata for every available key. No secret material. */
  listKeys(): KeyInfo[] {
    return this.availableKeys().map((id) => {
      const def = KEY_ALGORITHMS[id];
      let pub: string | undefined;
      try {
        pub = arrayToBase64(this.getPublicKey(id));
      } catch {
        pub = undefined; // derived view while locked
      }
      return {
        id,
        family: def.family,
        purpose: def.purpose,
        kind: def.kind,
        status: def.status,
        publicKeyBase64: pub,
      };
    });
  }

  /** Every algorithm id this library version can create/enable. */
  static supportedKeys(): KeyId[] {
    return enableableKeyIds();
  }

  /** Public key bytes for `id`. Works while locked (derived views need an unlocked account). */
  getPublicKey(id: KeyId): Uint8Array {
    if (this.#store.has(id)) return this.#store.getPublicKey(id);
    if (id === KeyId.SOL && this.#store.has(KeyId.ED25519))
      return this.getSolanaKeypairMaterial().publicKey.slice();
    throw new MajikKeyError(`No "${id}" key on this account`);
  }

  /**
   * With no argument: the X25519 private key wrapper.
   * @deprecated The no-argument form. Use `getPrivateKey(KeyId.X25519)`.
   */
  getPrivateKey(): X25519RawKey;
  /** Secret key bytes for `id`. Throws if locked or absent. ⚠️ Live key material. */
  getPrivateKey(id: KeyId): Uint8Array;
  /** Shared implementation for the documented deprecated and key-id overloads above. */
  getPrivateKey(id?: KeyId): X25519RawKey | Uint8Array {
    if (id === undefined) return { raw: this._requireSecret(KeyId.X25519) };
    if (id === KeyId.SOL && this.#store.has(KeyId.ED25519))
      return this.getSolanaKeypairMaterial().secretKey;
    return this._requireSecret(id);
  }

  /** A live handle with `.public` / `.private` / `.publicBase64`. Reads through to the account, so it never goes stale across lock(). */
  getKeypair(id: KeyId): MajikKeypair {
    if (!this.hasKey(id))
      throw new MajikKeyError(`No "${id}" key on this account`);
    return new MajikKeypair(
      id,
      () => this.getPublicKey(id),
      () => this.getPrivateKey(id),
      () => this.isUnlocked,
    );
  }

  /**
   * Build a versioned, ordered container from independently stored keypairs.
   *
   * This is a keypair bundle, not a standardized composite signature or key
   * agreement algorithm. Use a dedicated KeyId.COMPOSITE_* profile when the
   * desired construction is defined by an industry standard such as RFC 10073.
   *
   * Every component must be present as a stored key, and the account must be
   * unlocked. Duplicate identifiers are removed while preserving first input
   * occurrence. All components must share the same non-wallet purpose.
   *
   * The returned bundle owns detached copies of its private material. Call
   * destroy() or dispose() when it is no longer needed.
   *
   * @param ids Ordered component identifiers to include.
   * @returns A disposable MJKC version 1 keypair bundle.
   */
  composeKeypair(ids: readonly KeyId[]): MajikCompositeKeypair {
    if (!Array.isArray(ids) || ids.length < 2 || ids.length > 64) {
      throw new MajikKeyError("composeKeypair() requires between 2 and 64 input key identifiers");
    }

    const orderedIds: KeyId[] = [];
    const seen = new Set<string>();
    for (const id of ids) {
      if (typeof id !== "string" || id.length === 0) {
        throw new MajikKeyError("composeKeypair() received an invalid key identifier");
      }
      if (!seen.has(id)) {
        seen.add(id);
        orderedIds.push(id);
      }
    }
    if (orderedIds.length < 2) {
      throw new MajikKeyError("composeKeypair() requires at least 2 distinct key identifiers");
    }
    if (orderedIds.length > 16) {
      throw new MajikKeyError("composeKeypair() supports at most 16 distinct components");
    }

    let purpose: Exclude<KeyPurpose, "wallet"> | undefined;
    for (const id of orderedIds) {
      // Check actual account availability before inspecting or reading secrets.
      if (!this.hasKey(id)) {
        throw new MajikKeyError(
          "Key " + id + " is not available on this account. Add or derive it before composing keypairs.",
        );
      }
      if (id.includes(":composite-")) {
        throw new MajikKeyError(
          "Native composite key " + id + " cannot be nested in a generic bundle. Retrieve it directly with getKeypair().",
        );
      }

      const definition = getAlgorithm(id);
      if (
        !definition ||
        definition.kind !== "stored" ||
        !definition.implemented ||
        (definition.status !== "stable" && definition.status !== "experimental")
      ) {
        throw new MajikKeyError(
          "Key " + id + " is not an enabled, stored algorithm and cannot be included in a keypair bundle.",
        );
      }
      if (definition.purpose === "wallet") {
        throw new MajikKeyError("Wallet key views cannot be included in a cryptographic keypair bundle");
      }
      if (purpose !== undefined && definition.purpose !== purpose) {
        throw new MajikKeyError(
          "All components in a keypair bundle must have the same purpose (signature, key agreement, or KEM)",
        );
      }
      purpose = definition.purpose;
    }

    if (!this.isUnlocked) {
      throw new MajikKeyError("MajikKey is locked. Call unlock() before composing keypairs.");
    }
    if (!purpose) {
      throw new MajikKeyError("Unable to determine a shared component purpose");
    }

    const components: Array<{
      id: KeyId;
      publicKey: Uint8Array;
      privateKey: Uint8Array;
    }> = [];

    try {
      for (const id of orderedIds) {
        const publicKey = this.getPublicKey(id);
        const privateKey = new Uint8Array(this.getPrivateKey(id));
        components.push({ id, publicKey, privateKey });
      }
      return new MajikCompositeKeypair(components, purpose);
    } finally {
      for (const component of components) {
        component.publicKey.fill(0);
        component.privateKey.fill(0);
      }
    }
  }

  private _requireSecret(id: KeyId, missingMessage?: string): Uint8Array {
    if (this.isLocked) {
      throw new MajikKeyError("MajikKey is locked. Call unlock() first.");
    }

    const slot = this.#store.slot(id);

    if (!slot) {
      throw new MajikKeyError(
        missingMessage ??
          `No "${id}" key on this account — add it with addKeys(), which requires the mnemonic.`,
      );
    }

    const secret = this.#store.peekSecretKey(id);

    if (!secret) {
      if (id === KeyId.BTC) {
        throw new MajikKeyError(
          "Bitcoin private key material is unavailable; re-import via importFromMnemonicBackup.",
        );
      }

      throw new MajikKeyError(
        missingMessage ??
          `Private key material for "${id}" is unavailable. Re-import the account from its mnemonic backup.`,
      );
    }

    return secret;
  }

  // ── Deprecated per-algorithm getters (wrappers over the registry) ───────────

  /** @deprecated Use `getPublicKey(KeyId.ML_KEM_768)`. */
  get mlKemPublicKey(): MLKEM768RawPublicKey {
    return (this.#store.has(KeyId.ML_KEM_768)
      ? this.#store.getPublicKey(KeyId.ML_KEM_768)
      : undefined) as unknown as MLKEM768RawPublicKey;
  }
  /** @deprecated Use `getPrivateKey(KeyId.ML_KEM_768)`. */
  get mlKemSecretKey(): Uint8Array | undefined {
    return this.#store.peekSecretKey(KeyId.ML_KEM_768);
  }
  /** @deprecated Use `hasKey(KeyId.ML_KEM_768)`. */
  get hasMlKem(): boolean {
    return this.#store.has(KeyId.ML_KEM_768);
  }
  /** @deprecated Use `getPublicKey(KeyId.ED25519)`. */
  get edPublicKey(): ED25519RawPublicKey | undefined {
    return this.#store.has(KeyId.ED25519)
      ? this.#store.getPublicKey(KeyId.ED25519)
      : undefined;
  }
  /** @deprecated Use `getPublicKey(KeyId.ML_DSA_87)`. */
  get mlDsaPublicKey(): MLDSA87RawPublicKey | undefined {
    return this.#store.has(KeyId.ML_DSA_87)
      ? this.#store.getPublicKey(KeyId.ML_DSA_87)
      : undefined;
  }
  /** @deprecated Use `hasKeys([KeyId.ED25519, KeyId.ML_DSA_87])`. */
  get hasSigningKeys(): boolean {
    return this.#store.has(KeyId.ED25519) && this.#store.has(KeyId.ML_DSA_87);
  }
  /** @experimental @deprecated Use `getPublicKey(KeyId.BTC)`. */
  get btcPublicKey(): BitcoinRawPublicKey | undefined {
    return this.#store.has(KeyId.BTC)
      ? this.#store.getPublicKey(KeyId.BTC)
      : undefined;
  }
  /** @experimental @deprecated Use `hasKey(KeyId.BTC)`. */
  get hasBitcoin(): boolean {
    return this.#store.has(KeyId.BTC);
  }

  /** @deprecated Use `getPrivateKey(KeyId.ML_KEM_768)`. */
  getMlKemSecretKey(): Uint8Array {
    return this._requireSecret(
      KeyId.ML_KEM_768,
      "No ML-KEM secret key — add it with addKeys() (requires the mnemonic).",
    );
  }
  /** @deprecated Use `getPrivateKey(KeyId.ED25519)`. */
  getEdSecretKey(): Uint8Array {
    return this._requireSecret(
      KeyId.ED25519,
      "No Ed25519 secret key — add it with addKeys() (requires the mnemonic).",
    );
  }
  /** @deprecated Use `getPrivateKey(KeyId.ML_DSA_87)`. */
  getMlDsaSecretKey(): Uint8Array {
    return this._requireSecret(
      KeyId.ML_DSA_87,
      "No ML-DSA secret key — add it with addKeys() (requires the mnemonic).",
    );
  }
  /** @experimental @deprecated Use `getPrivateKey(KeyId.BTC)`. */
  getBtcSecretKey(): Uint8Array {
    return this._requireSecret(
      KeyId.BTC,
      "No Bitcoin secret key — add it with addKeys([KeyId.BTC], mnemonic, passphrase).",
    );
  }

  /** Non-secret snapshot of this account's state. */
  get metadata(): MajikKeyMetadata {
    return {
      id: this.id,
      fingerprint: this.fingerprint,
      label: this.label,
      timestamp: this.timestamp,
      isLocked: this.isLocked,
      kdfVersion: this.kdfVersion,
      hasMlKem: this.hasMlKem,
      web3: {
        hasEthereum: this.hasEthereum,
        hasBitcoin: this.hasBitcoin,
        hasSolana: this.hasSolanaKeypair,
      },
      keys: this.availableKeys(),
      mnemonicLanguage: this.mnemonicLanguage || "en",
    };
  }

  // ── CREATE ──────────────────────────────────────────────────────────────────

  /**
   * Creates a brand-new MajikKey from a BIP-39 mnemonic and returns it UNLOCKED.
   *
   * Always derives the core four (X25519, Ed25519, ML-KEM-768, ML-DSA-87).
   * Pass `options.keys` for more, e.g. `{ keys: [KeyId.BTC] }`.
   *
   * ⚠️ Behavior change vs 0.7: Bitcoin is no longer derived by default.
   *
   * @throws {MajikKeyError} on invalid mnemonic/passphrase/label or unusable key ids.
   */
  static async create(
    mnemonic: string,
    passphrase: string,
    label?: string,
    options: MajikKeyCreateOptions = {},
  ): Promise<MajikKey> {
    try {
      MajikKeyValidator.validateMnemonic(mnemonic);
      MajikKeyValidator.validatePassphrase(passphrase);
      MajikKeyValidator.validateLabel(label);

      const mnemonicLanguage = options.mnemonicLanguage || "en";
      const ids = MajikKey._resolveCreateKeys(options);

      const wordlist = await MajikKey._getWordlist(mnemonicLanguage);
      if (!validateMnemonic(mnemonic, wordlist)) {
        throw new MajikKeyError("Invalid BIP39 mnemonic phrase");
      }

      const d = await MajikKey._deriveFromMnemonic(mnemonic, passphrase, ids);
      let transferred = false;
      try {
        const backup = await MajikKey._exportMnemonicBackup(
          {
            id: d.fingerprint,
            fingerprint: d.fingerprint,
            publicRaw: d.xPublic,
            privateRaw: d.xSecret,
          },
          mnemonic,
        );

        const account = new MajikKey({
          id: d.fingerprint,
          fingerprint: d.fingerprint,
          salt: d.salt,
          backup,
          label: label || "",
          timestamp: new Date(),
          kdfVersion: KDF_VERSION.ARGON2ID,
          mnemonicLanguage,
          store: d.store,
        });
        transferred = true;
        return account;
      } finally {
        secureFill.call(d.xSecret, 0);
        if (!transferred) d.store.lock();
      }
    } catch (err) {
      if (err instanceof MajikKeyError) throw err;
      throw new MajikKeyError("Failed to create MajikKey", err);
    }
  }

  private static _resolveCreateKeys(options: MajikKeyCreateOptions): KeyId[] {
    const requested: string[] = [...(options.keys ?? [])];
    if (options.deriveBitcoin === true) requested.push(KeyId.BTC);
    return resolveRequestedKeys(requested);
  }

  // ── READ ────────────────────────────────────────────────────────────────────

  /**
   * Parse a MajikKey from JSON. Accepts BOTH shapes:
   *  - registry JSON (has `keys`)  → used as-is
   *  - legacy flat JSON (no `keys`) → auto-migrated in memory (no secrets, no
   *    passphrase, no mnemonic needed). Re-serialize with toJSON() to persist
   *    the upgraded shape.
   */
  static fromJSON(json: MajikKeyJSON | string): MajikKey {
    try {
      if (typeof json === "string" && json.length > 16 * 1024 * 1024) {
        throw new MajikKeyError("MajikKey JSON exceeds the 16 MiB input limit");
      }
      const parsed: MajikKeyJSON =
        typeof json === "string" ? JSON.parse(json) : json;
      const anyParsed = MajikKeyValidator.validateObjectBoundary(parsed);

      let store: KeyStore;
      let base: {
        id: string;
        fingerprint: string;
        salt: string;
        backup: string;
        label?: string;
        timestamp: string;
        kdfVersion?: number;
        mnemonicLanguage?: MnemonicLanguage;
      };

      if (Array.isArray(anyParsed.keys)) {
        base = MajikKey._validateRegistryJSON(anyParsed);
        store = KeyStore.fromEntries(anyParsed.keys);
        if (!store.has(KeyId.X25519))
          throw new MajikKeyError(
            "Invalid MajikKey JSON: `keys` has no classic:x25519 entry",
          );
        // If the flat legacy field is also present it must agree (corruption/tamper check).
        if (
          anyParsed.publicKey &&
          anyParsed.publicKey !==
            arrayToBase64(store.getPublicKey(KeyId.X25519))
        )
          throw new MajikKeyError(
            "Invalid MajikKey JSON: `publicKey` does not match the classic:x25519 entry",
          );
      } else {
        const validated = MajikKeyValidator.validateJSON(parsed);
        base = validated;
        store = KeyStore.fromLegacyJSON({
          publicKey: validated.publicKey,
          encryptedPrivateKey: validated.encryptedPrivateKey,
          mlKemPublicKey: validated.mlKemPublicKey,
          encryptedMlKemSecretKey: validated.encryptedMlKemSecretKey,
          edPublicKey: validated.edPublicKey,
          encryptedEdSecretKey: validated.encryptedEdSecretKey,
          mlDsaPublicKey: validated.mlDsaPublicKey,
          encryptedMlDsaSecretKey: validated.encryptedMlDsaSecretKey,
          btcPublicKey: validated.btcPublicKey,
          encryptedBtcSecretKey: validated.encryptedBtcSecretKey,
        });
      }

      if (!Number.isFinite(Date.parse(base.timestamp))) {
        throw new MajikKeyError("Invalid MajikKey JSON: timestamp must be a valid date");
      }

      const identitySlot = store.slot(KeyId.X25519);
      if (!identitySlot?.encryptedSecretKey) {
        throw new MajikKeyError(
          "Invalid MajikKey JSON: classic:x25519 must include its encrypted private key",
        );
      }

      const actualFingerprint = fingerprintFromPublicRaw(store.getPublicKey(KeyId.X25519));
      if (actualFingerprint !== base.fingerprint) {
        throw new MajikKeyError(
          "Invalid MajikKey JSON: fingerprint does not match the classic:x25519 public key",
        );
      }

      return new MajikKey({
        id: base.id,
        fingerprint: base.fingerprint,
        salt: base.salt,
        backup: base.backup,
        label: base.label || "",
        timestamp: new Date(base.timestamp),
        kdfVersion: MajikKey._resolveKdfVersion(base.kdfVersion, KDF_VERSION.PBKDF2),
        mnemonicLanguage: base.mnemonicLanguage || "en",
        store,
      });
    } catch (err) {
      if (err instanceof MajikKeyError) throw err;
      throw new MajikKeyError("Failed to parse MajikKey from JSON", err);
    }
  }

  /**
   * Parse a complete .mjkkey binary artifact into a locked MajikKey.
   *
   * File parsing never unlocks the account. Call unlock(passphrase) explicitly
   * before using private-key operations.
   */
  static async fromMJKKEY(input: MJKKEYFileLike): Promise<MajikKey> {
    const artifact = await MajikKeyMJKKEY.from(input);
    return MajikKey.fromJSON(artifact.toJSON());
  }

  private static _resolveKdfVersion(
    value: unknown,
    defaultVersion: KDF_VERSION,
  ): KDF_VERSION {
    if (value === undefined) return defaultVersion;
    if (value === KDF_VERSION.PBKDF2 || value === KDF_VERSION.ARGON2ID) {
      return value;
    }
    throw new MajikKeyError(`Unsupported KDF version: ${String(value)}`);
  }

  private static _validateRegistryJSON(j: any) {
    for (const f of ["id", "fingerprint", "salt", "backup", "timestamp"]) {
      if (typeof j[f] !== "string" || !j[f])
        throw new MajikKeyError(`Invalid MajikKey JSON: missing "${f}"`);
    }
    if (j.keysVersion !== undefined) {
      if (!Number.isSafeInteger(j.keysVersion) || j.keysVersion < 1) {
        throw new MajikKeyError("Invalid MajikKey JSON: keysVersion must be a positive safe integer");
      }
      if (j.keysVersion > KEYS_VERSION) {
        throw new MajikKeyError(
          `This MajikKey JSON uses keys schema v${j.keysVersion}; this library supports up to v${KEYS_VERSION}. Upgrade the library.`,
        );
      }
      if (j.keysVersion !== KEYS_VERSION) {
        throw new MajikKeyError(`Unsupported MajikKey keys schema version: ${j.keysVersion}`);
      }
    }
    return j as {
      id: string;
      fingerprint: string;
      salt: string;
      backup: string;
      label?: string;
      timestamp: string;
      kdfVersion?: number;
      mnemonicLanguage?: MnemonicLanguage;
    };
  }

  /**
   * Export a fully unlocked MajikKey with all raw private keys.
   * ⚠️ DANGEROUS — output contains unencrypted private key material.
   * Only use for server-side secrets injection.
   */
  toDangerousJSON(): MajikKeyDangerousJSON {
    if (this.isLocked)
      throw new MajikKeyError(
        "MajikKey must be unlocked to export dangerous JSON.",
      );
    if (!this.hasKeys(CORE_KEYS))
      throw new MajikKeyError(
        "MajikKey is missing core keys — add them with addKeys(CORE_KEYS, mnemonic, passphrase) first.",
      );

    const secretKeys: Record<string, string> = {};
    const exportedSecrets = this.#store.exportSecrets();
    try {
      for (const [id, secret] of exportedSecrets)
        secretKeys[id] = arrayToBase64(secret);
    } finally {
      for (const secret of exportedSecrets.values()) secureFill.call(secret, 0);
    }

    const s = (id: KeyId) => this.#store.getSecretKey(id);
    return {
      ...this.toJSON(),
      privateKeyBase64: arrayToBase64(s(KeyId.X25519)),
      mlKemSecretKeyBase64: arrayToBase64(s(KeyId.ML_KEM_768)),
      edSecretKeyBase64: arrayToBase64(s(KeyId.ED25519)),
      mlDsaSecretKeyBase64: arrayToBase64(s(KeyId.ML_DSA_87)),
      btcSecretKeyBase64: this.#store.has(KeyId.BTC)
        ? arrayToBase64(s(KeyId.BTC))
        : undefined,
      secretKeys,
    };
  }

  /**
   * Reconstruct a fully unlocked MajikKey from a dangerous JSON export.
   * ⚠️ DANGEROUS — input contains unencrypted private key material.
   * No KDF is involved — reconstruction is instant.
   */
  static fromDangerousJSON(json: MajikKeyDangerousJSON | string): MajikKey {
    let importedStore: KeyStore | undefined;
    try {
      if (typeof json === "string" && json.length > 16 * 1024 * 1024) {
        throw new MajikKeyError("MajikKey dangerous JSON exceeds the 16 MiB input limit");
      }
      const parsed = typeof json === "string" ? JSON.parse(json) : json;
      const anyParsed = MajikKeyValidator.validateObjectBoundary(parsed);

      for (const field of [
        "id", "fingerprint", "publicKey", "privateKeyBase64",
        "edPublicKey", "edSecretKeyBase64", "mlDsaPublicKey",
        "mlDsaSecretKeyBase64", "mlKemPublicKey", "mlKemSecretKeyBase64",
        "salt", "backup", "timestamp",
      ]) {
        const value = anyParsed[field];
        if (
          typeof value !== "string" ||
          value.length === 0 ||
          value.length > 64 * 1024
        ) {
          throw new MajikKeyError(
            `Invalid MajikKeyDangerousJSON — missing required fields or invalid "${field}"`,
          );
        }
      }

      const hasRegistry = Array.isArray(anyParsed.keys);
      if (hasRegistry) MajikKey._validateRegistryJSON(anyParsed);
      const store = hasRegistry
        ? KeyStore.fromEntries(anyParsed.keys as any)
        : KeyStore.fromLegacyJSON({
            publicKey: anyParsed.publicKey as string,
            encryptedPrivateKey: anyParsed.encryptedPrivateKey as string | undefined,
            mlKemPublicKey: anyParsed.mlKemPublicKey as string | undefined,
            encryptedMlKemSecretKey: anyParsed.encryptedMlKemSecretKey as string | undefined,
            edPublicKey: anyParsed.edPublicKey as string | undefined,
            encryptedEdSecretKey: anyParsed.encryptedEdSecretKey as string | undefined,
            mlDsaPublicKey: anyParsed.mlDsaPublicKey as string | undefined,
            encryptedMlDsaSecretKey: anyParsed.encryptedMlDsaSecretKey as string | undefined,
            btcPublicKey: anyParsed.btcPublicKey as string | undefined,
            encryptedBtcSecretKey: anyParsed.encryptedBtcSecretKey as string | undefined,
          });
      importedStore = store;
      if (!store.slot(KeyId.X25519)?.encryptedSecretKey) {
        throw new MajikKeyError(
          "Invalid MajikKeyDangerousJSON: classic:x25519 must include its encrypted private key",
        );
      }
      const kdfVersion = MajikKey._resolveKdfVersion(
        anyParsed.kdfVersion,
        KDF_VERSION.ARGON2ID,
      );
      if (
        anyParsed.publicKey !== arrayToBase64(store.getPublicKey(KeyId.X25519))
      ) {
        throw new MajikKeyError(
          "Invalid MajikKeyDangerousJSON: publicKey does not match classic:x25519 registry key",
        );
      }
      if (
        fingerprintFromPublicRaw(store.getPublicKey(KeyId.X25519)) !==
        anyParsed.fingerprint
      ) {
        throw new MajikKeyError(
          "Invalid MajikKeyDangerousJSON: fingerprint does not match classic:x25519 public key",
        );
      }

      if (!Number.isFinite(Date.parse(anyParsed.timestamp as string))) {
        throw new MajikKeyError("Invalid MajikKeyDangerousJSON: timestamp must be a valid date");
      }

      const secrets = new Map<string, Uint8Array>();
      const put = (id: KeyId, value: unknown) => {
        if (value === undefined) return;
        if (
          typeof value !== "string" ||
          value.length === 0 ||
          value.length > 64 * 1024
        ) {
          throw new MajikKeyError(`Invalid dangerous secret material for "${id}"`);
        }
        if (!store.has(id)) {
          throw new MajikKeyError(`Dangerous secret supplied for absent key "${id}"`);
        }
        const decoded = base64ToUint8Array(value);
        if (arrayToBase64(decoded) !== value) {
          secureFill.call(decoded, 0);
          throw new MajikKeyError(`Non-canonical base64 secret material for "${id}"`);
        }
        const previous = secrets.get(id);
        if (previous) {
          if (!equalBytesConstantTime(previous, decoded)) {
            secureFill.call(decoded, 0);
            throw new MajikKeyError(`Conflicting dangerous secret fields for "${id}"`);
          }
          secureFill.call(decoded, 0);
          return;
        }
        secrets.set(id, decoded);
      };

      try {
        put(KeyId.X25519, anyParsed.privateKeyBase64);
        put(KeyId.ML_KEM_768, anyParsed.mlKemSecretKeyBase64);
        put(KeyId.ED25519, anyParsed.edSecretKeyBase64);
        put(KeyId.ML_DSA_87, anyParsed.mlDsaSecretKeyBase64);
        put(KeyId.BTC, anyParsed.btcSecretKeyBase64);

        const secretKeys = anyParsed.secretKeys;
        if (secretKeys !== undefined) {
          if (
            !secretKeys ||
            typeof secretKeys !== "object" ||
            Array.isArray(secretKeys) ||
            (Object.getPrototypeOf(secretKeys) !== Object.prototype &&
              Object.getPrototypeOf(secretKeys) !== null)
          ) {
            throw new MajikKeyError("Invalid dangerous secretKeys map");
          }
          const descriptors = Object.getOwnPropertyDescriptors(secretKeys);
          const secretKeyNames = Reflect.ownKeys(descriptors);
          if (secretKeyNames.length > 64) {
            throw new MajikKeyError("Dangerous secretKeys map exceeds the 64-entry limit");
          }
          for (const key of secretKeyNames) {
            if (typeof key !== "string") {
              throw new MajikKeyError("Invalid dangerous secret key identifier");
            }
            const descriptor = descriptors[key];
            if (!descriptor || !("value" in descriptor)) {
              throw new MajikKeyError("Invalid dangerous secretKeys map properties");
            }
            if (key.length === 0 || key.length > 128) {
              throw new MajikKeyError("Invalid dangerous secret key identifier");
            }
            put(key as KeyId, descriptor.value);
          }
        }

        store.attachSecrets(secrets);
      } finally {
        for (const secret of secrets.values()) secureFill.call(secret, 0);
      }

      return new MajikKey({
        id: anyParsed.id as string,
        fingerprint: anyParsed.fingerprint as string,
        salt: anyParsed.salt as string,
        backup: anyParsed.backup as string,
        label: (anyParsed.label as string | undefined) || "",
        timestamp: anyParsed.timestamp ? new Date(anyParsed.timestamp as string) : undefined,
        kdfVersion,
        mnemonicLanguage: anyParsed.mnemonicLanguage as MnemonicLanguage | undefined,
        store,
      });
    } catch (err) {
      importedStore?.lock();
      if (err instanceof MajikKeyError) throw err;
      throw new MajikKeyError(
        "Failed to reconstruct MajikKey from dangerous JSON",
        err,
      );
    }
  }

  // ── MnemonicJSON ─────────────────────────────────────────────────────────────

  /**
   * Export the recovery phrase as a portable `MnemonicJSON` object.
   *
   * **Sensitive:** the returned object contains the plaintext mnemonic and,
   * when supplied, the plaintext passphrase. Requires an unlocked account.
   *
   * @param mnemonic Original BIP-39 recovery phrase for this account.
   * @param passphrase Optional passphrase to carry in the export as plaintext.
   */
  toMnemonicJSON(mnemonic: string, passphrase?: string): MnemonicJSON {
    if (this.isLocked)
      throw new MajikKeyError(
        "Cannot export locked MajikKey to MnemonicJSON. Unlock first.",
      );
    MajikKeyValidator.validateMnemonic(mnemonic);
    if (passphrase !== undefined)
      MajikKeyValidator.validatePassphrase(passphrase, "Passphrase");
    return {
      id: this.#backup,
      seed: seedStringToArray(mnemonic.trim()),
      phrase: passphrase?.trim() || undefined,
      language: this.#mnemonicLanguage,
    };
  }

  /**
   * Re-create an account from a `MnemonicJSON` recovery export.
   * The mnemonic is validated and used to derive a fresh encrypted vault;
   * the account is returned unlocked. The `passphrase` argument is required
   * even when the export also contains its optional plaintext `phrase` field.
   *
   * @param mnemonicJson Object or JSON string produced by `toMnemonicJSON()` / `MajikKeyBackup`.
   * @param passphrase Passphrase for the new account vault.
   * @param label Optional human-readable account label.
   * @param options Optional mnemonic-language and additional-key selection.
   */
  static async fromMnemonicJSON(
    mnemonicJson: MnemonicJSON | string,
    passphrase: string,
    label?: string,
    options: MajikKeyCreateOptions = {},
  ): Promise<MajikKey> {
    try {
      if (typeof mnemonicJson === "string" && mnemonicJson.length > 256 * 1024) {
        throw new MajikKeyError("MnemonicJSON exceeds the 256 KiB input limit");
      }
      const input: unknown =
        typeof mnemonicJson === "string"
          ? JSON.parse(mnemonicJson)
          : mnemonicJson;

      let descriptors: PropertyDescriptorMap;
      try {
        if (
          !input ||
          typeof input !== "object" ||
          Array.isArray(input) ||
          (Object.getPrototypeOf(input) !== Object.prototype &&
            Object.getPrototypeOf(input) !== null)
        ) {
          throw new MajikKeyError("MnemonicJSON must be a plain data object");
        }
        descriptors = Object.getOwnPropertyDescriptors(input);
      } catch (error) {
        if (error instanceof MajikKeyError) throw error;
        throw new MajikKeyError("Unable to inspect MnemonicJSON safely", error);
      }

      const allowedFields = new Set(["id", "seed", "phrase", "language", "version"]);
      for (const key of Reflect.ownKeys(descriptors)) {
        if (
          typeof key !== "string" ||
          !allowedFields.has(key) ||
          !("value" in descriptors[key as string]!)
        ) {
          throw new MajikKeyError("MnemonicJSON contains unsupported fields or accessors");
        }
      }

      const id = descriptors.id?.value;
      const seed = descriptors.seed?.value;
      const phrase = descriptors.phrase?.value;
      const language = descriptors.language?.value;
      const version = descriptors.version?.value;

      if (typeof id !== "string" || id.length === 0 || id.length > 128 * 1024) {
        throw new MajikKeyError("Invalid MnemonicJSON: requires a bounded non-empty backup id");
      }
      if (
        !Array.isArray(seed) ||
        Object.getPrototypeOf(seed) !== Array.prototype ||
        ![12, 15, 18, 21, 24].includes(seed.length)
      ) {
        throw new MajikKeyError("Invalid MnemonicJSON: seed must be a dense BIP-39 word array");
      }

      const seedDescriptors = Object.getOwnPropertyDescriptors(seed);
      for (const key of Reflect.ownKeys(seedDescriptors)) {
        if (key === "length") continue;
        if (
          typeof key !== "string" ||
          !/^(0|[1-9][0-9]*)$/.test(key) ||
          Number(key) >= seed.length ||
          !("value" in seedDescriptors[key]!)
        ) {
          throw new MajikKeyError("MnemonicJSON seed must contain only dense word values");
        }
      }

      const words: string[] = [];
      for (let index = 0; index < seed.length; index++) {
        const descriptor = seedDescriptors[String(index)];
        if (
          !descriptor ||
          !("value" in descriptor) ||
          typeof descriptor.value !== "string" ||
          descriptor.value.length === 0 ||
          descriptor.value.length > 32
        ) {
          throw new MajikKeyError("MnemonicJSON seed must be a dense BIP-39 word array of data values");
        }
        words.push(descriptor.value);
      }

      if (phrase !== undefined &&
        (typeof phrase !== "string" || phrase.length > 1024)) {
        throw new MajikKeyError("MnemonicJSON phrase exceeds its supported size");
      }
      if (language !== undefined &&
        (typeof language !== "string" || language.length > 32)) {
        throw new MajikKeyError("MnemonicJSON language is invalid");
      }
      if (version !== undefined) {
        if (!Number.isSafeInteger(version) || version < 1) {
          throw new MajikKeyError("MnemonicJSON version must be a positive safe integer");
        }
        if (version > BACKUP_FORMAT_VERSION) {
          throw new MajikKeyError(
            `Unsupported MnemonicJSON version ${version}; upgrade the library`,
          );
        }
      }

      const mnemonic = seedArrayToString(words);
      MajikKeyValidator.validateMnemonic(mnemonic);

      // Explicit caller option wins. Otherwise preserve the embedded language.
      const mnemonicLanguage =
        options.mnemonicLanguage ?? (language as MnemonicLanguage | undefined) ?? "en";

      const wordlist = await MajikKey._getWordlist(mnemonicLanguage);
      if (!validateMnemonic(mnemonic, wordlist)) {
        throw new MajikKeyError("Invalid BIP39 mnemonic phrase");
      }

      return await MajikKey.create(mnemonic, passphrase, label, {
        ...options,
        mnemonicLanguage,
      });
    } catch (err) {
      if (err instanceof MajikKeyError) {
        throw err;
      }

      throw new MajikKeyError("Failed to import MnemonicJSON", err);
    }
  }

  // ── UPDATE ───────────────────────────────────────────────────────────────────

  /** Update the non-secret account label.
   * @param newLabel New label (up to the validator's 256-character limit).
   * @returns This account for method chaining.
   */
  updateLabel(newLabel: string): this {
    MajikKeyValidator.validateLabel(newLabel);
    this.#label = newLabel || "";
    return this;
  }

  /**
   * Re-encrypt every stored private key under a new passphrase and fresh salt.
   * The operation requires an unlocked account and commits only after all
   * existing encrypted entries have been successfully re-sealed.
   *
   * @param currentPassphrase Current vault passphrase.
   * @param newPassphrase Replacement vault passphrase.
   * @returns This account, still unlocked.
   * @throws {MajikKeyError} If the account is locked, validation fails, or re-encryption fails.
   */
  async updatePassphrase(
    currentPassphrase: string,
    newPassphrase: string,
  ): Promise<this> {
    if (this.isLocked)
      throw new MajikKeyError("MajikKey must be unlocked to update passphrase");
    MajikKeyValidator.validatePassphrase(
      currentPassphrase,
      "Current passphrase",
    );
    MajikKeyValidator.validatePassphrase(newPassphrase, "New passphrase");
    try {
      await this._reencryptAll(currentPassphrase, newPassphrase);
      return this;
    } catch (err) {
      if (err instanceof MajikKeyError) throw err;
      throw new MajikKeyError("Failed to update passphrase", err);
    }
  }

  /**
   * Migrate KDF from PBKDF2 to Argon2id without changing passphrase.
   * Does not add new key types — use addKeys() (requires the mnemonic).
   */
  async migrate(passphrase: string): Promise<this> {
    MajikKeyValidator.validatePassphrase(passphrase);
    if (this.#kdfVersion === KDF_VERSION.ARGON2ID) return this;
    try {
      await this._reencryptAll(passphrase, passphrase);
      return this;
    } catch (err) {
      if (err instanceof MajikKeyError) throw err;
      throw new MajikKeyError("Failed to migrate MajikKey to Argon2id", err);
    }
  }

  /**
   * Add keypairs this account doesn't have yet (new algorithms, or core keys
   * missing on a legacy account). Requires the original MNEMONIC: new keys are
   * derived from the seed, which is never stored. Also requires the current
   * passphrase (to encrypt the new keys under the account's existing salt).
   *
   * Safe by construction: the mnemonic must reproduce this account's X25519
   * key, and the passphrase must decrypt it, before anything is added.
   * Keys already present are skipped. Account must be on Argon2id — call
   * `migrate(passphrase)` first if `isArgon2id` is false.
   *
   * @returns the ids that were added
   */
  async addKeys(
    ids: readonly KeyId[],
    mnemonic: string,
    passphrase: string,
  ): Promise<KeyId[]> {
    let salt: Uint8Array | undefined;
    let aesKey: Uint8Array | undefined;
    let seed64: Uint8Array | undefined;
    let identityDerived: ReturnType<typeof deriveKeys> | undefined;
    let derived: ReturnType<typeof deriveKeys> | undefined;
    let verifiedSecret: Uint8Array | undefined;

    try {
      MajikKeyValidator.validateMnemonic(mnemonic);
      MajikKeyValidator.validatePassphrase(passphrase);
      if (!this.isArgon2id) {
        throw new MajikKeyError(
          "Account is on the legacy KDF. Call migrate(passphrase) before addKeys().",
        );
      }

      // Resolve the entire request before deriving or mutating anything.
      const resolved = resolveRequestedKeys(ids);
      const toAdd = [...new Set(ids)].filter(
        (id) => resolved.includes(id) && !this.#store.has(id),
      );
      if (toAdd.length === 0) return [];

      const wordlist = await MajikKey._getWordlist(this.#mnemonicLanguage);
      if (!validateMnemonic(mnemonic, wordlist)) {
        throw new MajikKeyError("Invalid BIP39 mnemonic phrase");
      }

      salt = new Uint8Array(base64ToArrayBuffer(this.#salt));
      aesKey = await MajikKey._deriveVaultKey(passphrase, salt);
      seed64 = await mnemonicToSeed(mnemonic);

      const x25519Slot = this.#store.slot(KeyId.X25519);
      if (!x25519Slot?.encryptedSecretKey) {
        throw new MajikKeyError("Account has no encrypted X25519 key");
      }

      // Passphrase validation and seed provenance are independent checks.
      verifiedSecret = KeyStore.open(
        aesKey,
        x25519Slot.encryptedSecretKey,
        "classic:x25519 secret key",
      );

      identityDerived = deriveKeys(seed64, [KeyId.X25519]);
      const identity = identityDerived.get(KeyId.X25519);
      if (
        !identity ||
        !equalBytesConstantTime(identity.publicKey, x25519Slot.publicKey) ||
        !verifiedSecret ||
        !equalBytesConstantTime(identity.secretKey, verifiedSecret) ||
        fingerprintFromPublicRaw(identity.publicKey) !== this.#fingerprint
      ) {
        throw new MajikKeyError(
          "That mnemonic does not belong to this account",
        );
      }

      // Stage every new slot first. If derivation or sealing fails, no registry
      // entries have been added and all derived secret buffers are wiped.
      derived = deriveKeys(seed64, toAdd);
      const slots: KeySlot[] = [];
      for (const [id, kp] of derived) {
        const slot: KeySlot = {
          id,
          publicKey: kp.publicKey,
          encryptedSecretKey: KeyStore.seal(aesKey, kp.secretKey),
          derivation: KEY_ALGORITHMS[id].derivation,
          createdAt: new Date().toISOString(),
        };
        if (this.isUnlocked) slot.secretKey = kp.secretKey;
        slots.push(slot);
      }

      this.#store.addMany(slots);
      return toAdd;
    } catch (err) {
      if (err instanceof MajikKeyError) throw err;
      throw new MajikKeyError("Failed to add keys", err);
    } finally {
      if (verifiedSecret) secureFill.call(verifiedSecret, 0);
      if (aesKey) secureFill.call(aesKey, 0);
      if (seed64) secureFill.call(seed64, 0);
      if (salt) secureFill.call(salt, 0);
      for (const pair of identityDerived?.values() ?? []) {
        secureFill.call(pair.secretKey, 0);
      }
      // addMany() now takes defensive copies, so staging buffers never
      // transfer ownership to the store and are always wiped here.
      for (const pair of derived?.values() ?? []) {
        secureFill.call(pair.secretKey, 0);
      }
    }
  }

  /**
   * Import one standalone keypair only when it is deterministically derived
   * from this account's original BIP-39 recovery phrase.
   *
   * The recovery phrase proves key provenance; the destination passphrase
   * proves authority to modify this encrypted vault. They are separate checks.
   * Both are required. Standalone keypair validity alone cannot prove which
   * mnemonic produced it.
   *
   * The account's current lock state is preserved. No registry mutation occurs
   * until the phrase, account identity, imported public/private pair and vault
   * passphrase have all been verified.
   *
   * @returns the namespace id that was added
   */
  async addKeypair(
    input: MajikKeypairInput,
    mnemonic: string,
    passphrase: string,
  ): Promise<KeyId> {
    let imported: MajikKeypair | undefined;
    let privateKey: Uint8Array | undefined;
    let publicKey: Uint8Array | undefined;
    let salt: Uint8Array | undefined;
    let aesKey: Uint8Array | undefined;
    let seed64: Uint8Array | undefined;
    let verifiedSecret: Uint8Array | undefined;
    let identityDerived: ReturnType<typeof deriveKeys> | undefined;
    let keypairDerived: ReturnType<typeof deriveKeys> | undefined;
    let pendingSlot: KeySlot | undefined;
    let registered = false;

    try {
      if (input instanceof MajikKeypair) {
        // Read the values and re-validate into a detached instance. Do not
        // dispatch through a caller-overridable toJSON() implementation.
        imported = MajikKeypair.fromJSON({
          id: input.id,
          public: input.public,
          private: input.private,
        });
      } else if (input instanceof Uint8Array || input instanceof ArrayBuffer) {
        imported = MajikKeypair.fromCBOR(input);
      } else {
        imported = MajikKeypair.fromJSON(input);
      }

      const id = imported.id;
      const definition = getAlgorithm(id);
      if (!definition || definition.kind !== "stored") {
        throw new MajikKeyError(
          `"${id}" is a derived view and cannot be added as an independent stored keypair.`,
        );
      }
      if (!enableableKeyIds().includes(id)) {
        throw new MajikKeyError(
          `"${id}" is not an enabled keypair namespace in this version.`,
        );
      }
      if (this.#store.has(id)) {
        throw new MajikKeyError(`"${id}" already exists on this account`);
      }
      if (!this.isArgon2id) {
        throw new MajikKeyError(
          "Account is on the legacy KDF. Call migrate(passphrase) before addKeypair().",
        );
      }

      MajikKeyValidator.validateMnemonic(mnemonic);
      MajikKeyValidator.validatePassphrase(passphrase);

      const wordlist = await MajikKey._getWordlist(this.#mnemonicLanguage);
      if (!validateMnemonic(mnemonic, wordlist)) {
        throw new MajikKeyError("Invalid BIP39 mnemonic phrase");
      }

      // Keep independent copies; never wipe caller-owned buffers.
      privateKey = imported.private.slice();
      publicKey = imported.public.slice();
      seed64 = await mnemonicToSeed(mnemonic);

      // First prove that the supplied phrase is this account's phrase by
      // re-deriving the identity key anchored in the account fingerprint.
      identityDerived = deriveKeys(seed64, [KeyId.X25519]);
      const identity = identityDerived.get(KeyId.X25519);
      const x25519Slot = this.#store.slot(KeyId.X25519);
      if (
        !identity ||
        !x25519Slot ||
        !equalBytesConstantTime(identity.publicKey, x25519Slot.publicKey) ||
        fingerprintFromPublicRaw(identity.publicKey) !== this.#fingerprint
      ) {
        throw new MajikKeyError(
          "That recovery phrase does not belong to this account",
        );
      }

      // Then prove both halves of the imported pair are exactly the output of
      // the account's deterministic derivation recipe for this namespace.
      keypairDerived = deriveKeys(seed64, [id]);
      const expected = keypairDerived.get(id);
      if (
        !expected ||
        !equalBytesConstantTime(expected.publicKey, publicKey) ||
        !equalBytesConstantTime(expected.secretKey, privateKey)
      ) {
        throw new MajikKeyError(
          `The imported "${id}" keypair was not derived from this account's recovery phrase`,
        );
      }

      salt = new Uint8Array(base64ToArrayBuffer(this.#salt));
      aesKey = await MajikKey._deriveVaultKey(
        passphrase,
        salt,
        KDF_VERSION.ARGON2ID,
      );

      if (!x25519Slot.encryptedSecretKey) {
        throw new MajikKeyError(
          "Account has no encrypted X25519 key to verify the passphrase against",
        );
      }

      verifiedSecret = KeyStore.open(
        aesKey,
        x25519Slot.encryptedSecretKey,
        "classic:x25519 secret key",
      );
      const expectedIdentity = identityDerived.get(KeyId.X25519);
      if (
        !expectedIdentity ||
        !equalBytesConstantTime(expectedIdentity.secretKey, verifiedSecret)
      ) {
        throw new MajikKeyError(
          "The destination vault's X25519 secret does not match its mnemonic-derived identity",
        );
      }

      pendingSlot = {
        id,
        publicKey: publicKey.slice(),
        encryptedSecretKey: KeyStore.seal(aesKey, privateKey),
        derivation: definition.derivation,
        createdAt: new Date().toISOString(),
      };

      // Match the store's current state: locked stores receive only ciphertext.
      if (this.isUnlocked) pendingSlot.secretKey = privateKey.slice();
      this.#store.add(pendingSlot);
      registered = true;
      return id;
    } catch (err) {
      if (err instanceof MajikKeyError) throw err;
      throw new MajikKeyError("Failed to add standalone keypair", err);
    } finally {
      // add() makes a detached copy even on success.
      if (pendingSlot?.secretKey) {
        secureFill.call(pendingSlot.secretKey, 0);
      }
      if (verifiedSecret) secureFill.call(verifiedSecret, 0);
      if (seed64) secureFill.call(seed64, 0);
      if (privateKey) secureFill.call(privateKey, 0);
      if (publicKey) secureFill.call(publicKey, 0);
      if (salt) secureFill.call(salt, 0);
      if (aesKey) secureFill.call(aesKey, 0);
      for (const pair of identityDerived?.values() ?? []) {
        secureFill.call(pair.secretKey, 0);
      }
      for (const pair of keypairDerived?.values() ?? []) {
        secureFill.call(pair.secretKey, 0);
      }
      if (imported) {
        try {
          secureFill.call(imported.private, 0);
        } catch {
          // Best-effort wipe of the detached parser-owned copy.
        }
      }
    }
  }

  // ── LOCK / UNLOCK ────────────────────────────────────────────────────────────

  /**
   * Lock the account and zeroize store-owned secret buffers where the runtime permits.
   * Existing live key handles immediately stop exposing private material.
   * This does not guarantee forensic erasure of all historical JavaScript copies.
   * @returns This account for method chaining.
   */
  lock(): this {
    this.#store.lock();
    if (this.#solanaKeypairMaterial) {
      secureFill.call(this.#solanaKeypairMaterial.secretKey, 0);
    }
    this.#solanaKeypairMaterial = undefined;
    return this;
  }

  /** One KDF run decrypts every key. Atomic: a failure leaves the account fully locked. */
  async unlock(passphrase: string): Promise<this> {
    try {
      if (this.isUnlocked)
        throw new MajikKeyError("MajikKey is already unlocked");
      MajikKeyValidator.validatePassphrase(passphrase);

      const salt = new Uint8Array(base64ToArrayBuffer(this.#salt));
      let primaryKey: Uint8Array | undefined;
      let argonKey: Uint8Array | undefined;
      try {
        primaryKey = await MajikKey._deriveVaultKey(
          passphrase,
          salt,
          this.#kdfVersion,
        );
        argonKey =
          this.#kdfVersion === KDF_VERSION.ARGON2ID ? primaryKey : undefined;
        if (!argonKey && this._hasNonX25519Blobs())
          argonKey = await MajikKey._deriveVaultKey(
            passphrase,
            salt,
            KDF_VERSION.ARGON2ID,
          );
        this.#store.unlock((slot) =>
          slot.id === KeyId.X25519 ? primaryKey! : argonKey!,
        );
        return this;
      } finally {
        if (primaryKey) secureFill.call(primaryKey, 0);
        if (argonKey && argonKey !== primaryKey) secureFill.call(argonKey, 0);
        secureFill.call(salt, 0);
      }
    } catch (err) {
      if (err instanceof MajikKeyError) throw err;
      throw new MajikKeyError(
        "Failed to unlock MajikKey — incorrect passphrase or corrupted data",
        err,
      );
    }
  }

  /**
   * Check whether a passphrase can authenticate the encrypted identity key.
   * Does not unlock the account or retain decrypted key material.
   * @param passphrase Candidate vault passphrase.
   * @returns `true` when the passphrase authenticates the account; otherwise `false`.
   */
  async verify(passphrase: string): Promise<boolean> {
    try {
      const salt = new Uint8Array(base64ToArrayBuffer(this.#salt));
      let key: Uint8Array | undefined;
      let plaintext: Uint8Array | undefined;
      let publicKey: Uint8Array | undefined;
      let validated: ReturnType<typeof validateKeypairInput> | undefined;
      try {
        key = await MajikKey._deriveVaultKey(
          passphrase,
          salt,
          this.#kdfVersion,
        );
        plaintext = KeyStore.open(
          key,
          this.#store.slot(KeyId.X25519)!.encryptedSecretKey!,
          "private key",
        );
        publicKey = this.#store.getPublicKey(KeyId.X25519);
        validated = validateKeypairInput({
          id: KeyId.X25519,
          public: publicKey,
          private: plaintext,
        });
        return true;
      } finally {
        if (validated) {
          secureFill.call(validated.publicKey, 0);
          secureFill.call(validated.privateKey, 0);
        }
        if (publicKey) secureFill.call(publicKey, 0);
        if (plaintext) secureFill.call(plaintext, 0);
        if (key) secureFill.call(key, 0);
        secureFill.call(salt, 0);
      }
    } catch {
      return false;
    }
  }

  /** @deprecated Use `getPrivateKey(KeyId.X25519)`. */
  getPrivateKeyBase64(): string {
    return arrayToBase64(this._requireSecret(KeyId.X25519));
  }

  /**
   * Executes an operation against an already-unlocked MajikKey and
   * automatically locks the key when the operation completes (even on throw).
   */
  static async withAutoLock<T>(
    key: MajikKey,
    operation: (key: MajikKey) => T | Promise<T>,
  ): Promise<T> {
    if (!(key instanceof MajikKey)) {
      throw new MajikKeyError("A valid MajikKey instance is required");
    }
    if (key.isLocked) {
      throw new MajikKeyError(
        "MajikKey must be unlocked before calling withAutoLock()",
      );
    }
    if (typeof operation !== "function") {
      throw new MajikKeyError("Operation must be a function");
    }
    try {
      return await operation(key);
    } finally {
      key.lock();
    }
  }

  private _hasNonX25519Blobs(): boolean {
    return this.#store
      .ids()
      .some(
        (id) =>
          id !== KeyId.X25519 && !!this.#store.slot(id)?.encryptedSecretKey,
      );
  }

  /**
   * Decrypt every blob under (current passphrase, current salt/KDF), re-encrypt
   * under (new passphrase, fresh salt, Argon2id), then commit atomically.
   * Does not need the account to be unlocked and never touches plaintext in memory.
   */
  private async _reencryptAll(
    currentPassphrase: string,
    newPassphrase: string,
  ): Promise<void> {
    const oldSalt = new Uint8Array(base64ToArrayBuffer(this.#salt));
    const newSalt = generateRandomBytes(SALT_SIZE);
    let oldPrimary: Uint8Array | undefined;
    let oldArgon: Uint8Array | undefined;
    let newKey: Uint8Array | undefined;
    let resealedBlobs: Map<KeyId, Uint8Array> | undefined;
    try {
      oldPrimary = await MajikKey._deriveVaultKey(
        currentPassphrase,
        oldSalt,
        this.#kdfVersion,
      );
      oldArgon =
        this.#kdfVersion === KDF_VERSION.ARGON2ID ? oldPrimary : undefined;
      if (!oldArgon && this._hasNonX25519Blobs())
        oldArgon = await MajikKey._deriveVaultKey(
          currentPassphrase,
          oldSalt,
          KDF_VERSION.ARGON2ID,
        );

      newKey = await MajikKey._deriveVaultKey(
        newPassphrase,
        newSalt,
        KDF_VERSION.ARGON2ID,
      );
      resealedBlobs = this.#store.prepareReseal(
        (slot) => (slot.id === KeyId.X25519 ? oldPrimary! : oldArgon!),
        newKey,
      );
      this.#store.commitReseal(resealedBlobs);
      this.#salt = arrayToBase64(newSalt);
      this.#kdfVersion = KDF_VERSION.ARGON2ID;
    } finally {
      if (oldPrimary) secureFill.call(oldPrimary, 0);
      if (oldArgon && oldArgon !== oldPrimary) secureFill.call(oldArgon, 0);
      if (newKey) secureFill.call(newKey, 0);
      if (resealedBlobs) {
        for (const blob of resealedBlobs.values()) secureFill.call(blob, 0);
      }
      secureFill.call(oldSalt, 0);
      secureFill.call(newSalt, 0);
    }
  }

  // ── SERIALIZATION ────────────────────────────────────────────────────────────

  /**
   * Serialize (safe at rest: only passphrase-encrypted secrets).
   * Writes the registry (`keys`) AND, by default, the pre-registry flat fields
   * for compatibility. Pass `{ legacy: false }` for registry-only output.
   * (JSON.stringify passes a string here; that is treated as "defaults".)
   */
  toJSON(options?: MajikKeyToJSONOptions | string): MajikKeyJSON {
    const legacy = !(typeof options === "object" && options?.legacy === false);
    return {
      id: this.#id,
      label: this.#label,
      publicKey: this.#publicKeyBase64,
      fingerprint: this.#fingerprint,
      salt: this.#salt,
      backup: this.#backup,
      timestamp: this.#timestamp.toISOString(),
      kdfVersion: this.#kdfVersion,
      mnemonicLanguage: this.#mnemonicLanguage,
      keysVersion: KEYS_VERSION,
      keys: this.#store.toEntries(),
      ...(legacy ? this.#store.toLegacyJSON() : {}),
    } as MajikKeyJSON;
  }

  /**
   * Export this account as a self-contained .mjkkey Blob.
   *
   * Security invariant: lock() is always called before any serialization.
   * Exported secret-key material is limited to its existing AES-GCM ciphertext.
   */
  toMJKKEY(): Blob {
    this.lock();
    return MajikKeyMJKKEY.fromJSON(this.toJSON({ legacy: false })).toBlob();
  }

  /**
   * Export the complete .mjkkey container as raw bytes.
   *
   * This method has the same mandatory lock-before-serialization behavior as
   * toMJKKEY().
   */
  toMJKKEYBytes(): Uint8Array {
    this.lock();
    return MajikKeyMJKKEY.fromJSON(this.toJSON({ legacy: false })).toBytes();
  }

  /** Serialize the safe-at-rest account representation as JSON text.
   * @param pretty Set to `true` to indent the output for human readability.
   * @returns JSON text containing encrypted secret material, never raw private keys.
   */
  toString(pretty = false): string {
    return JSON.stringify(this.toJSON(), null, pretty ? 2 : 0);
  }

  // ── UTILITY ──────────────────────────────────────────────────────────────────

  /**
   * Generate a cryptographically random BIP-39 recovery phrase.
   * @param strength Entropy strength: `128` produces 12 words; `256` produces 24.
   * @param language BIP-39 wordlist language (defaults to English).
   * @returns The generated mnemonic phrase.
   * @throws {MajikKeyError} If the strength or language is unsupported.
   */
  static async generateMnemonic(
    strength: 128 | 256 = 128,
    language: MnemonicLanguage = "en",
  ): Promise<string> {
    if (strength !== 128 && strength !== 256)
      throw new MajikKeyError("Strength must be 128 or 256");
    const loader = WORDLISTS[language];
    if (!loader) throw new MajikKeyError("Unsupported language");
    const wordlist = await MajikKey._getWordlist(language);
    return bip39GenerateMnemonic(wordlist, strength);
  }

  /**
   * Check the basic mnemonic input shape (non-empty text and an allowed BIP-39 word count).
   * This helper does not load a wordlist or verify the checksum; account creation
   * and import perform full language-specific BIP-39 validation.
   * @param mnemonic Candidate recovery phrase.
   * @returns `true` when the basic shape is acceptable; otherwise `false`.
   */
  static validateMnemonic(mnemonic: string): boolean {
    try {
      MajikKeyValidator.validateMnemonic(mnemonic);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Converts the MajikKey to a MajikContact.
   * You can pass a custom metadata type if needed, e.g., toContact<MyMeta>()
   */
  toContact<TMeta extends MajikContactMeta = MajikContactMeta>(
    initialMeta?: Partial<TMeta>,
  ): MajikContact<TMeta>;
  /** Build any MajikContact subclass by passing its constructor. */
  toContact<
    TMeta extends MajikContactMeta,
    TContact extends MajikContact<TMeta>,
  >(
    ContactClass: new (data: MajikContactData<TMeta>) => TContact,
    initialMeta?: Partial<TMeta>,
  ): TContact;
  /** Shared implementation for the default and custom-contact overloads above. */
  toContact(arg1?: unknown, arg2?: unknown): MajikContact<any> {
    const ContactClass = (
      typeof arg1 === "function" ? arg1 : MajikContact
    ) as new (data: MajikContactData<any>) => MajikContact<any>;
    const initialMeta = (typeof arg1 === "function" ? arg2 : arg1) as
      | Partial<MajikContactMeta>
      | undefined;

    return new ContactClass({
      id: this.#id,
      publicKey: { ...this.#publicKey, raw: this.#publicKey.raw.slice() },
      fingerprint: this.#fingerprint,
      meta: { label: this.#label, ...initialMeta },
      mlKey: arrayToBase64(this.mlKemPublicKey),
      edPublicKeyBase64: this.edPublicKey
        ? arrayToBase64(this.edPublicKey)
        : undefined,
      mlDsaPublicKeyBase64: this.mlDsaPublicKey
        ? arrayToBase64(this.mlDsaPublicKey)
        : undefined,
    });
  }

  /**
   * Create the legacy in-memory identity bundle expected by older Majikah consumers.
   * **Sensitive:** includes raw secret key references/copies. Prefer the key registry
   * APIs in new integrations. Requires an unlocked account.
   * @returns The compatibility identity bundle.
   * @throws {MajikKeyError} If the account is locked.
   */
  toKeyIdentity(): MajikKeyIdentity {
    if (this.isLocked)
      throw new MajikKeyError(
        "Cannot convert locked MajikKey to KeyIdentity. Unlock first.",
      );
    const blob = this.#store.slot(KeyId.X25519)!.encryptedSecretKey!;
    return {
      id: this.#id,
      publicKey: { ...this.#publicKey, raw: this.#publicKey.raw.slice() },
      fingerprint: this.#fingerprint,
      privateKey: { raw: this._requireSecret(KeyId.X25519) },
      encryptedPrivateKey: blob.slice().buffer as ArrayBuffer,
      salt: this.#salt,
      kdfVersion: this.#kdfVersion,
      mlKemPublicKey: this.mlKemPublicKey,
      mlKemSecretKey: this.mlKemSecretKey,
      edPublicKey: this.edPublicKey,
      edSecretKey: this.#store.peekSecretKey(KeyId.ED25519),
      mlDsaPublicKey: this.mlDsaPublicKey,
      mlDsaSecretKey: this.#store.peekSecretKey(KeyId.ML_DSA_87),
      btcPublicKey: this.btcPublicKey,
      btcSecretKey: this.#store.peekSecretKey(KeyId.BTC),
    };
  }

  /**
   * Create the legacy serialized identity projection for compatible consumers.
   * Requires an unlocked account for compatibility with the historical API.
   * @returns A JSON-safe object containing public identity data and encrypted X25519 material.
   */
  toSerializedIdentity(): SerializedIdentity {
    if (this.isLocked)
      throw new MajikKeyError(
        "Cannot convert locked MajikKey to SerializedIdentity. Unlock first.",
      );
    return {
      id: this.#id,
      publicKey: this.#publicKeyBase64,
      fingerprint: this.#fingerprint,
      encryptedPrivateKey: arrayToBase64(
        this.#store.slot(KeyId.X25519)!.encryptedSecretKey!,
      ),
      salt: this.#salt,
    };
  }

  /**
   * Build the Majik Message device identity associated with a validated MajikUser.
   * @param user User identity that will own the device key.
   * @param options Optional display label and restricted-device flag.
   * @returns A validated `MajikMessageIdentity` instance.
   * @throws If the user is invalid or identity creation fails.
   */
  async toMajikMessageIdentity(
    user: MajikUser,
    options?: { label?: string; restricted?: boolean },
  ): Promise<MajikMessageIdentity> {
    MajikKeyValidator.assert(user, "MajikUser is required");
    const userValidResult = user.validate();
    if (!userValidResult.isValid)
      throw new Error(
        `Invalid MajikUser: ${userValidResult.errors.join(", ")}`,
      );
    const keyContact = await this.toContact().toJSON();
    return MajikMessageIdentity.create(user, keyContact, options);
  }

  // ── BACKUP ───────────────────────────────────────────────────────────────────

  /**
   * Create a mnemonic-encrypted recovery backup for this account.
   * Requires an unlocked account and the original mnemonic; the resulting
   * string is encrypted and can be imported with `importFromMnemonicBackup()`.
   * @param mnemonic Original BIP-39 recovery phrase.
   * @returns Serialized encrypted backup.
   * @throws {MajikKeyError} If the account is locked or the mnemonic is invalid.
   */
  async exportMnemonicBackup(mnemonic: string): Promise<string> {
    if (this.isLocked)
      throw new MajikKeyError("MajikKey must be unlocked to export backup");
    MajikKeyValidator.validateMnemonic(mnemonic);
    return MajikKey._exportMnemonicBackup(
      {
        id: this.#id,
        fingerprint: this.#fingerprint,
        publicRaw: this.#publicKey.raw,
        privateRaw: this._requireSecret(KeyId.X25519),
      },
      mnemonic,
    );
  }

  /**
   * Import a MajikKey from a mnemonic-encrypted backup. Re-derives the account
   * from the mnemonic: the core four (plus `options.keys`) under a new passphrase.
   */
  static async importFromMnemonicBackup(
    backup: string,
    mnemonic: string,
    passphrase: string,
    label?: string,
    options: MajikKeyCreateOptions = {},
  ): Promise<MajikKey> {
    try {
      if (!backup || typeof backup !== "string" || backup.length > 128 * 1024)
        throw new MajikKeyError("Backup must be a non-empty string within the 128 KiB input limit");
      MajikKeyValidator.validateMnemonic(mnemonic);
      MajikKeyValidator.validatePassphrase(passphrase);
      MajikKeyValidator.validateLabel(label);

      const mnemonicLanguage = options.mnemonicLanguage || "en";
      const ids = MajikKey._resolveCreateKeys(options);

      const wordlist = await MajikKey._getWordlist(mnemonicLanguage);
      if (!validateMnemonic(mnemonic, wordlist)) {
        throw new MajikKeyError("Invalid BIP39 mnemonic phrase");
      }

      const backupJson = base64ToUtf8(backup);
      const parsed = JSON.parse(backupJson) as {
        id?: string;
        iv: string;
        ciphertext: string;
        publicKey: string;
        fingerprint: string;
        backupKdfVersion?: number;
        /** 1 (or absent) = legacy "MajikMessage…" salt; 2 = "MajikKey…" salt. */
        backupSaltVersion?: number;
      };

      if (
        !parsed ||
        typeof parsed !== "object" ||
        Array.isArray(parsed) ||
        typeof parsed.iv !== "string" ||
        typeof parsed.ciphertext !== "string" ||
        typeof parsed.publicKey !== "string" ||
        typeof parsed.fingerprint !== "string" ||
        (parsed.id !== undefined &&
          (typeof parsed.id !== "string" || parsed.id.length > 256))
      ) {
        throw new MajikKeyError("Invalid backup format");
      }

      let backupIv: Uint8Array | undefined;
      let backupCiphertext: Uint8Array | undefined;
      let backupPublicKey: Uint8Array | undefined;
      try {
        const decodeCanonical = (
          encoded: string,
          label: string,
          maximumBytes: number,
        ): Uint8Array => {
          if (
            encoded.length === 0 ||
            encoded.length > Math.ceil(maximumBytes / 3) * 4 + 4
          ) {
            throw new MajikKeyError(`Invalid or oversized backup ${label}`);
          }
          const decoded = base64ToUint8Array(encoded);
          if (
            decoded.length === 0 ||
            decoded.length > maximumBytes ||
            arrayToBase64(decoded) !== encoded
          ) {
            secureFill.call(decoded, 0);
            throw new MajikKeyError(`Non-canonical or oversized backup ${label}`);
          }
          return decoded;
        };

        backupIv = decodeCanonical(parsed.iv, "IV", IV_LENGTH);
        backupCiphertext = decodeCanonical(parsed.ciphertext, "ciphertext", 1024);
        backupPublicKey = decodeCanonical(parsed.publicKey, "public key", 32);

        if (backupIv.length !== IV_LENGTH || backupPublicKey.length !== 32) {
          throw new MajikKeyError("Invalid backup key or IV length");
        }
        if (backupCiphertext.length !== 32 + 16) {
          throw new MajikKeyError("Invalid X25519 backup ciphertext length");
        }
        if (
          fingerprintFromPublicRaw(backupPublicKey) !== parsed.fingerprint
        ) {
          throw new MajikKeyError(
            "Backup identity metadata does not match its X25519 public key",
          );
        }
      } finally {
        if (backupIv) secureFill.call(backupIv, 0);
        if (backupCiphertext) secureFill.call(backupCiphertext, 0);
        if (backupPublicKey) secureFill.call(backupPublicKey, 0);
      }

      const backupKdfVersion = MajikKey._resolveKdfVersion(
        parsed.backupKdfVersion,
        KDF_VERSION.PBKDF2,
      );
      if (parsed.backupSaltVersion !== undefined) {
        try {
          backupSaltFor(parsed.backupSaltVersion);
        } catch {
          throw new MajikKeyError(
            `Unsupported mnemonic backup salt version: ${String(parsed.backupSaltVersion)}`,
          );
        }
      }

      // Verify mnemonic is correct before doing expensive re-derivation
      await MajikKey._verifyBackupDecryption(
        parsed.iv,
        parsed.ciphertext,
        mnemonic,
        backupKdfVersion,
        parsed.backupSaltVersion,
        parsed.publicKey,
        parsed.fingerprint,
      );

      const d = await MajikKey._deriveFromMnemonic(mnemonic, passphrase, ids);
      let transferred = false;
      try {
        if (
          parsed.fingerprint !== d.fingerprint ||
          parsed.publicKey !== arrayToBase64(d.xPublic)
        ) {
          throw new MajikKeyError(
            "Mnemonic backup identity does not match the supplied recovery phrase",
          );
        }

        const account = new MajikKey({
          id: parsed.id || d.fingerprint,
          fingerprint: d.fingerprint,
          salt: d.salt,
          backup,
          label: label || "",
          timestamp: new Date(),
          kdfVersion: KDF_VERSION.ARGON2ID,
          mnemonicLanguage, // fix: previously dropped, silently resetting to "en"
          store: d.store,
        });
        transferred = true;
        return account;
      } finally {
        secureFill.call(d.xSecret, 0);
        if (!transferred) d.store.lock();
      }
    } catch (err) {
      if (err instanceof MajikKeyError) throw err;
      throw new MajikKeyError("Failed to import from mnemonic backup", err);
    }
  }

  // ── PRIVATE: derivation + vault crypto ───────────────────────────────────────

  private static async _getWordlist(
    language: MnemonicLanguage,
  ): Promise<string[]> {
    const supported: MnemonicLanguage[] = [
      "en",
      "fr",
      "es",
      "it",
      "ja",
      "ko",
      "czech",
      "pt",
      "zh-cn",
      "zh-tw",
    ];

    if (!supported.includes(language as MnemonicLanguage)) {
      throw new MajikKeyError(`Unsupported language: ${String(language)}`);
    }

    const loader = WORDLISTS[language] ?? WORDLISTS.en;

    const mod = await loader();
    return mod.wordlist;
  }

  /**
   * Derive `ids` from the mnemonic and seal each secret under ONE Argon2id
   * key (single salt, single KDF run). Returns an UNLOCKED store.
   */
  private static async _deriveFromMnemonic(
    mnemonic: string,
    passphrase: string,
    ids: readonly KeyId[],
  ) {
    const seed64 = await mnemonicToSeed(mnemonic);
    let salt: Uint8Array | undefined;
    let derived: ReturnType<typeof deriveKeys> | undefined;
    let aesKey: Uint8Array | undefined;
    let store: KeyStore | undefined;
    let transferred = false;

    try {
      salt = generateRandomBytes(SALT_SIZE);
      derived = deriveKeys(seed64, ids);
      aesKey = await MajikKey._deriveVaultKey(passphrase, salt);

      store = KeyStore.fromDerived(derived, aesKey);
      const x = derived.get(KeyId.X25519)!;
      const result = {
        store,
        salt: arrayToBase64(salt),
        fingerprint: fingerprintFromPublicRaw(x.publicKey),
        xPublic: new Uint8Array(x.publicKey),
        xSecret: new Uint8Array(x.secretKey),
      };
      transferred = true;
      return result;
    } finally {
      secureFill.call(seed64, 0);
      if (salt) secureFill.call(salt, 0);
      if (aesKey) secureFill.call(aesKey, 0);
      if (!transferred) store?.lock();
      for (const pair of derived?.values() ?? []) {
        secureFill.call(pair.secretKey, 0);
      }
    }
  }

  /** One KDF run. kdfVersion 1 = legacy PBKDF2 (X25519 blob of old accounts only). */
  private static async _deriveVaultKey(
    passphrase: string,
    salt: Uint8Array,
    kdfVersion: KDF_VERSION = KDF_VERSION.ARGON2ID,
  ): Promise<Uint8Array> {
    switch (kdfVersion) {
      case KDF_VERSION.PBKDF2:
        return deriveKeyFromPassphrase(passphrase, salt);
      case KDF_VERSION.ARGON2ID:
        return deriveKeyFromPassphraseArgon2(passphrase, salt);
      default:
        throw new MajikKeyError(`Unsupported KDF version: ${String(kdfVersion)}`);
    }
  }

  // ── PRIVATE: Backup ──────────────────────────────────────────────────────────

  private static async _verifyBackupDecryption(
    ivBase64: string,
    ciphertextBase64: string,
    mnemonic: string,
    backupKdfVersion: KDF_VERSION,
    backupSaltVersion: number | undefined,
    publicKeyBase64: string,
    expectedFingerprint: string,
  ): Promise<void> {
    let iv: Uint8Array | undefined;
    let ciphertext: Uint8Array | undefined;
    let mnemonicSalt: Uint8Array | undefined;
    let keyBytes: Uint8Array | undefined;
    let plain: Uint8Array | null | undefined;

    const validateBackupPlaintext = (plaintext: Uint8Array): void => {
      const publicKey = base64ToUint8Array(publicKeyBase64);
      let validated: ReturnType<typeof validateKeypairInput> | undefined;
      try {
        if (
          publicKey.length !== 32 ||
          arrayToBase64(publicKey) !== publicKeyBase64 ||
          fingerprintFromPublicRaw(publicKey) !== expectedFingerprint
        ) {
          throw new MajikKeyError("Backup identity metadata does not match its X25519 public key");
        }
        validated = validateKeypairInput({
          id: KeyId.X25519,
          public: publicKey,
          private: plaintext,
        });
      } catch (error) {
        throw new MajikKeyError(
          "Decrypted mnemonic backup secret does not match its X25519 public key",
          error,
        );
      } finally {
        secureFill.call(publicKey, 0);
        if (validated) {
          secureFill.call(validated.publicKey, 0);
          secureFill.call(validated.privateKey, 0);
        }
      }
    };

    try {
      iv = new Uint8Array(base64ToArrayBuffer(ivBase64));
      ciphertext = new Uint8Array(base64ToArrayBuffer(ciphertextBase64));
      mnemonicSalt = new TextEncoder().encode(backupSaltFor(backupSaltVersion));

      if (backupKdfVersion === KDF_VERSION.ARGON2ID) {
        keyBytes = await deriveKeyFromMnemonicArgon2(mnemonic, mnemonicSalt);
        plain = aesGcmDecrypt(keyBytes, iv, ciphertext);
        if (!plain) {
          throw new MajikKeyError(
            "Failed to decrypt backup — invalid mnemonic or corrupted data",
          );
        }
        validateBackupPlaintext(plain);
        return;
      }

      if (backupKdfVersion !== KDF_VERSION.PBKDF2) {
        throw new MajikKeyError(`Unsupported backup KDF version: ${String(backupKdfVersion)}`);
      }

      // PBKDF2 backups predate salt versioning: always the legacy salt.
      const legacyKey = await MajikKey._deriveLegacyMnemonicKey(mnemonic);
      try {
        plain = new Uint8Array(await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: iv.buffer as ArrayBuffer },
          legacyKey,
          ciphertext.buffer as ArrayBuffer,
        ));
        validateBackupPlaintext(plain);
      } catch {
        throw new MajikKeyError(
          "Failed to decrypt backup — invalid mnemonic or corrupted data",
        );
      }
    } finally {
      if (keyBytes) secureFill.call(keyBytes, 0);
      if (plain) secureFill.call(plain, 0);
      if (iv) secureFill.call(iv, 0);
      if (ciphertext) secureFill.call(ciphertext, 0);
      if (mnemonicSalt) secureFill.call(mnemonicSalt, 0);
    }
  }

  private static async _exportMnemonicBackup(
    identity: {
      id: string;
      fingerprint: string;
      publicRaw: Uint8Array;
      privateRaw: Uint8Array;
    },
    mnemonic: string,
  ): Promise<string> {
    const mnemonicSalt = new TextEncoder().encode(
      backupSaltFor(BACKUP_SALT_WRITE_VERSION),
    );
    let keyBytes: Uint8Array | undefined;
    let iv: Uint8Array | undefined;
    let ciphertext: Uint8Array | undefined;
    try {
      keyBytes = await deriveKeyFromMnemonicArgon2(mnemonic, mnemonicSalt);
      iv = generateRandomBytes(IV_LENGTH);
      ciphertext = aesGcmEncrypt(keyBytes, iv, identity.privateRaw);

      return utf8ToBase64(
        JSON.stringify({
          id: identity.id,
          iv: arrayToBase64(iv),
          ciphertext: arrayToBase64(ciphertext),
          publicKey: arrayToBase64(identity.publicRaw),
          fingerprint: identity.fingerprint,
          backupKdfVersion: KDF_VERSION.ARGON2ID,
          backupSaltVersion: BACKUP_SALT_WRITE_VERSION,
        }),
      );
    } finally {
      if (keyBytes) secureFill.call(keyBytes, 0);
      if (iv) secureFill.call(iv, 0);
      if (ciphertext) secureFill.call(ciphertext, 0);
      secureFill.call(mnemonicSalt, 0);
    }
  }

  private static async _deriveLegacyMnemonicKey(
    mnemonic: string,
  ): Promise<CryptoKey> {
    const salt = new TextEncoder().encode(LEGACY_MAJIK_MNEMONIC_SALT);
    const mnemonicBytes = new TextEncoder().encode(mnemonic);
    try {
      const keyMaterial = await crypto.subtle.importKey(
        "raw",
        mnemonicBytes,
        { name: "PBKDF2" },
        false,
        ["deriveKey"],
      );
      return await crypto.subtle.deriveKey(
        {
          name: "PBKDF2",
          salt,
          iterations: KDF_PROFILES.BACKUP_PBKDF2_V1.iterations,
          hash: "SHA-256",
        },
        keyMaterial,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      );
    } finally {
      secureFill.call(salt, 0);
      secureFill.call(mnemonicBytes, 0);
    }
  }

  // ── WEB3 (EXPERIMENTAL) ─────────────────────────────────────────────────────

  /**
   * @experimental
   */
  get web3(): MajikKeyWeb3Namespace | undefined {
    if (!this.hasSolanaKeypair) return undefined;

    const solanaMaterial = this._getOrDeriveSolanaMaterial();

    const btcSecret = this.#store.peekSecretKey(KeyId.BTC);
    const btcMaterial: BitcoinKeypairMaterial | undefined =
      btcSecret && this.#store.has(KeyId.BTC)
        ? {
            privateKey: btcSecret,
            publicKey: this.#store.getPublicKey(KeyId.BTC),
          }
        : undefined;

    const ethSecret = this.#store.peekSecretKey(KeyId.ETH);
    const ethMaterial: EthereumKeypairMaterial | undefined =
      ethSecret && this.#store.has(KeyId.ETH)
        ? {
            privateKey: ethSecret,
            publicKey: this.#store.getPublicKey(KeyId.ETH),
          }
        : undefined;

    return {
      solana: {
        publicKey: solanaMaterial.publicKey.slice(),
        secretKey: solanaMaterial.secretKey,
        address: solanaAddressFromPublicKey(solanaMaterial.publicKey),
        getSolanaKeypair: () => toSolanaKeyPairSigner(solanaMaterial),
        getSolanaAddress: () => toSolanaAddress(solanaMaterial),
        sign: (message: Uint8Array) =>
          signWithSolanaMaterial(solanaMaterial, message),
      },
      bitcoin: btcMaterial && {
        publicKey: btcMaterial.publicKey,
        privateKey: btcMaterial.privateKey,
        getBitcoinAddress: () => toBitcoinAddress(btcMaterial),
        getWIF: (options?: { compressed?: boolean }) =>
          toWIF(btcMaterial, options),
        sign: (hash: Uint8Array, scheme?: "ecdsa" | "schnorr") =>
          signWithBitcoinMaterial(btcMaterial, hash, scheme),
      },
      ethereum: ethMaterial && {
        publicKey: ethMaterial.publicKey,
        privateKey: ethMaterial.privateKey,
        address: ethereumAddressFromPublicKey(ethMaterial.publicKey),
        getPrivateKeyHex: () => toEthereumPrivateKeyHex(ethMaterial),
        signHash: (hash32: Uint8Array) => signEthereumHash(ethMaterial, hash32),
        signMessage: (message: string | Uint8Array) =>
          signEthereumMessage(ethMaterial, message),
      },
    };
  }

  // ── BITCOIN (EXPERIMENTAL) ──────────────────────────────────────────────────

  /** @experimental True if this MajikKey can currently produce Bitcoin material (unlocked + has a Bitcoin key). */
  get hasBitcoinKeypair(): boolean {
    return this.#store.peekSecretKey(KeyId.BTC) !== undefined;
  }

  /**
   * @experimental Raw Bitcoin keypair material for the stored (domain-separated)
   * key. The REAL BIP-84 key needs the mnemonic:
   * use `MajikKey.deriveStandardBitcoinFromMnemonic(mnemonic)`.
   */
  getBitcoinKeypairMaterial(
    options?: BitcoinDerivationOptions,
  ): BitcoinKeypairMaterial {
    if (this.isLocked)
      throw new MajikKeyError("MajikKey is locked. Call unlock() first.");
    if (!options?.standard && !options?.path) {
      return {
        privateKey: this.getBtcSecretKey(),
        publicKey: this.#store.getPublicKey(KeyId.BTC),
      };
    }
    throw new MajikKeyError(
      "Deriving the standard BIP-84 path requires the mnemonic — " +
        "use MajikKey.deriveStandardBitcoinFromMnemonic(mnemonic) instead.",
    );
  }

  /** @experimental Derive the REAL BIP-84 mainnet Bitcoin keypair straight from a mnemonic. */
  static async deriveStandardBitcoinFromMnemonic(
    mnemonic: string,
    mnemonicLanguage: MnemonicLanguage = "en",
  ): Promise<BitcoinKeypairMaterial> {
    MajikKeyValidator.validateMnemonic(mnemonic);
    const wordlist = await MajikKey._getWordlist(mnemonicLanguage);
    if (!validateMnemonic(mnemonic, wordlist)) {
      throw new MajikKeyError("Invalid BIP39 mnemonic phrase");
    }
    const seed = await mnemonicToSeed(mnemonic);
    try {
      return deriveBitcoinKeypairFromSeed(seed, { standard: true });
    } finally {
      secureFill.call(seed, 0);
    }
  }

  /** @experimental WIF export of the stored (domain-separated) Bitcoin key. */
  getBitcoinWIF(options?: { compressed?: boolean }): string {
    return toWIF(this.getBitcoinKeypairMaterial(), options);
  }

  // ── ETHEREUM (EXPERIMENTAL) ─────────────────────────────────────────────────

  /** @experimental True if this account has a stored Ethereum key (works while locked). */
  get hasEthereum(): boolean {
    return this.#store.has(KeyId.ETH);
  }

  /**
   * @experimental EIP-55 Ethereum address (standard m/44'/60'/0'/0/0 — the same
   * address MetaMask shows for this mnemonic). Public-only, so it works while locked.
   */
  getEthereumAddress(): string {
    if (!this.#store.has(KeyId.ETH))
      throw new MajikKeyError(
        "No Ethereum key — add it with addKeys([KeyId.ETH], mnemonic, passphrase).",
      );
    return ethereumAddressFromPublicKey(this.#store.getPublicKey(KeyId.ETH));
  }

  /** @experimental Raw Ethereum keypair material. Requires an unlocked account. */
  getEthereumKeypairMaterial(): EthereumKeypairMaterial {
    return {
      privateKey: this._requireSecret(KeyId.ETH),
      publicKey: this.#store.getPublicKey(KeyId.ETH),
    };
  }

  /** @experimental 0x-prefixed private key hex, for wallet "import private key". */
  getEthereumPrivateKeyHex(): string {
    return toEthereumPrivateKeyHex(this.getEthereumKeypairMaterial());
  }

  // ── SOLANA (EXPERIMENTAL) ───────────────────────────────────────────────────

  /** @experimental True if this MajikKey can currently produce a Solana keypair (unlocked + has Ed25519). */
  get hasSolanaKeypair(): boolean {
    return this.#store.peekSecretKey(KeyId.ED25519) !== undefined;
  }

  private _getOrDeriveSolanaMaterial(): SolanaKeypairMaterial {
    const ed = this.#store.peekSecretKey(KeyId.ED25519);
    if (!ed)
      throw new MajikKeyError(
        "No Ed25519 secret key — MajikKey must be unlocked and have signing keys.",
      );
    if (!this.#solanaKeypairMaterial) {
      this.#solanaKeypairMaterial = deriveSolanaKeypairFromEdSecretKey(ed);
    }
    return this.#solanaKeypairMaterial;
  }

  /** @experimental Raw Solana keypair material. `reuseMessageKey: true` reuses the message-signing Ed25519 key. */
  getSolanaKeypairMaterial(options?: {
    reuseMessageKey?: boolean;
  }): SolanaKeypairMaterial {
    const ed = this._requireSecret(
      KeyId.ED25519,
      "No Ed25519 secret key — add it with addKeys() (requires the mnemonic).",
    );
    if (options?.reuseMessageKey) return solanaMaterialFromEd25519SecretKey(ed);
    return this._getOrDeriveSolanaMaterial();
  }

  /** @experimental Real @solana/kit Keypair instance (lazy-loads @solana/kit). */
  async getSolanaKeypair(options?: {
    reuseMessageKey?: boolean;
  }): Promise<any> {
    return toSolanaKeyPairSigner(this.getSolanaKeypairMaterial(options));
  }

  /** @experimental Base58 Solana address. Does NOT require @solana/kit. */
  getSolanaAddress(options?: { reuseMessageKey?: boolean }): string {
    return solanaAddressFromPublicKey(
      this.getSolanaKeypairMaterial(options).publicKey,
    );
  }
}

// Freeze static methods (e.g., MajikKey.create, MajikKey.fromJSON)
Object.freeze(MajikKey);

// Freeze instance methods (e.g., this.lock, this.unlock)
Object.freeze(MajikKey.prototype);
