/**
 * keypair-handle.ts — live account-backed handles and standalone keypairs.
 *
 * Account-backed handles read through accessor closures so a handle obtained
 * before lock() cannot expose stale or zeroized secret material. Standalone
 * instances are created only through strict JSON/CBOR validation.
 */
import type { KeyFamily, KeyId } from "./key-id.js";
import { KEY_ALGORITHMS } from "./registry.js";
import type { KeyPurpose, KeyStatus } from "./types.js";
import { arrayToBase64 } from "../utils.js";
import { MajikKeyError } from "../error.js";
import { validateKeypairInput } from "./keypair-validator.js";
import type { ValidatedKeypairMaterial } from "./keypair-validator.js";
import {
  encodeKeypairCBOR,
  decodeKeypairCBOR,
  MAX_KEYPAIR_CBOR_BYTES,
} from "./keypair-cbor.js";
import type {
  MajikKeypairBase64JSON,
  MajikKeypairJSON,
  MajikKeypairJSONInput,
} from "./keypair-types.js";

export type {
  MajikKeypairBase64JSON,
  MajikKeypairBytesInput,
  MajikKeypairJSON,
  MajikKeypairJSONInput,
} from "./keypair-types.js";

/** Accepted serialized or in-memory inputs for standalone keypair import. */
export type MajikKeypairInput =
  | MajikKeypair
  | MajikKeypairJSON
  | MajikKeypairBase64JSON
  | MajikKeypairJSONInput
  | string
  | Uint8Array
  | ArrayBuffer;

/**
 * Live, read-through view of one keypair owned by a `MajikKey` account.
 * Public metadata remains available while locked; private access is delegated
 * to the owning account and fails after it is locked.
 */
export class MajikKeypair {
  /**
   * @param id Permanent namespaced algorithm identifier.
   * @param readPublic Callback returning current public-key bytes.
   * @param readPrivate Callback returning current secret bytes or throwing while locked.
   * @param readUnlocked Callback reporting the owning account's lock state.
   * @internal Instances are normally created by `MajikKey.getKeypair()`.
   */
  constructor(
    readonly id: KeyId,
    private readonly readPublic: () => Uint8Array,
    private readonly readPrivate: () => Uint8Array,
    private readonly readUnlocked: () => boolean,
  ) {}

  /** Namespaced algorithm id, e.g. "pq:ml-dsa-87". */
  get algorithm(): KeyId {
    return this.id;
  }
  /** Registry family (`classic`, `pq`, or `web3`) for this key. */
  get family(): KeyFamily {
    return KEY_ALGORITHMS[this.id].family;
  }
  /** Registered purpose, such as `signature`, `kem`, or `wallet`. */
  get purpose(): KeyPurpose {
    return KEY_ALGORITHMS[this.id].purpose;
  }
  /** Maturity status assigned by the key registry. */
  get status(): KeyStatus {
    return KEY_ALGORITHMS[this.id].status;
  }
  /** Whether the owning account currently exposes secret bytes. */
  get isUnlocked(): boolean {
    return this.readUnlocked();
  }
  /** Public key bytes. Available while locked (except derived views like web3:sol). */
  get public(): Uint8Array {
    return this.readPublic();
  }
  /** Base64-encoded public key. Safe to store or transmit. */
  get publicBase64(): string {
    return arrayToBase64(this.readPublic());
  }
  /** Secret key bytes. Throws if the account is locked. ⚠️ Live key material. */
  get private(): Uint8Array {
    return this.readPrivate();
  }

  /**
   * Exports the standalone public/private pair as JSON-compatible byte arrays.
   * ⚠️ The returned object contains unencrypted private key material.
   */
  toJSON(): MajikKeypairJSON {
    this._assertUnlockedForExport();
    return {
      id: this.id,
      public: Array.from(this.public),
      private: Array.from(this.private),
    };
  }

  /**
   * Exports the standalone public/private pair as base64-encoded JSON.
   * ⚠️ The returned object contains unencrypted private key material.
   */
  toJSONBase64(): MajikKeypairBase64JSON {
    this._assertUnlockedForExport();
    return {
      id: this.id,
      public: arrayToBase64(this.public),
      private: arrayToBase64(this.private),
    };
  }

  /**
   * Exports the standalone public/private pair as deterministic CBOR bytes.
   * ⚠️ The returned bytes contain unencrypted private key material.
   */
  toCBOR(): Uint8Array {
    this._assertUnlockedForExport();
    return encodeKeypairCBOR(this.id, this.public, this.private);
  }

  /** Reconstructs a standalone keypair from byte-array or base64 JSON. */
  static fromJSON(input: MajikKeypairJSONInput | string): MajikKeypair {
    try {
      if (typeof input === "string" && input.length > 1024 * 1024) {
        throw new MajikKeyError("Standalone keypair JSON exceeds the 1 MiB input limit");
      }
      const parsed = typeof input === "string" ? JSON.parse(input) : input;
      return MajikKeypair._fromValidated(validateKeypairInput(parsed));
    } catch (error) {
      if (error instanceof MajikKeyError) throw error;
      throw new MajikKeyError("Failed to parse standalone MajikKeypair JSON", error);
    }
  }

  /** Reconstructs a standalone keypair from its CBOR representation. */
  static fromCBOR(input: Uint8Array | ArrayBuffer): MajikKeypair {
    let bytes: Uint8Array | undefined;
    let decoded: ReturnType<typeof decodeKeypairCBOR> | undefined;
    try {
      const inputLength =
        input instanceof Uint8Array ? input.byteLength :
        input instanceof ArrayBuffer ? input.byteLength : -1;
      if (inputLength <= 0 || inputLength > MAX_KEYPAIR_CBOR_BYTES) {
        throw new MajikKeyError(
          `Standalone keypair CBOR must be non-empty and no larger than ${MAX_KEYPAIR_CBOR_BYTES} bytes`,
        );
      }
      bytes =
        input instanceof Uint8Array
          ? new Uint8Array(input)
          : input instanceof ArrayBuffer
            ? new Uint8Array(new Uint8Array(input))
            : undefined;
      if (!bytes) {
        throw new MajikKeyError(
          "MajikKeypair.fromCBOR() requires a Uint8Array or ArrayBuffer",
        );
      }
      decoded = decodeKeypairCBOR(bytes);
      return MajikKeypair._fromValidated(validateKeypairInput(decoded));
    } catch (error) {
      if (error instanceof MajikKeyError) throw error;
      throw new MajikKeyError("Failed to parse standalone MajikKeypair CBOR", error);
    } finally {
      // This copy of the encoded input and the decoder's byte strings are
      // parser-owned and can be wiped without mutating the caller's buffer.
      bytes?.fill(0);
      decoded?.public.fill(0);
      decoded?.private.fill(0);
    }
  }

  private _assertUnlockedForExport(): void {
    if (!this.isUnlocked) {
      throw new MajikKeyError(
        "Cannot export a locked MajikKeypair. Unlock the owning MajikKey first.",
      );
    }
  }

  private static _fromValidated(
    material: ValidatedKeypairMaterial,
  ): MajikKeypair {
    try {
      const publicKey = material.publicKey.slice();
      const privateKey = material.privateKey.slice();
      return new MajikKeypair(
        material.id,
        () => publicKey,
        () => privateKey,
        () => true,
      );
    } finally {
      // The validator's intermediate buffers are no longer needed after the
      // standalone instance takes its own copies.
      material.publicKey.fill(0);
      material.privateKey.fill(0);
    }
  }
}

/** Non-secret inventory item returned by `MajikKey.listKeys()`. */
export interface KeyInfo {
  id: KeyId;
  family: KeyFamily;
  purpose: KeyPurpose;
  kind: "stored" | "derived";
  status: KeyStatus;
  /** Undefined for derived views while locked. */
  publicKeyBase64?: string;
}

Object.freeze(MajikKeypair);
Object.freeze(MajikKeypair.prototype);
