import type { KeyId } from "./key-id.js";

/** JSON-safe standalone keypair. Byte arrays are represented as number arrays. */
/** Standalone keypair JSON representation with numeric byte arrays.
 * **Sensitive:** `private` contains unencrypted private-key bytes.
 */
export interface MajikKeypairJSON {
  id: KeyId;
  public: number[];
  private: number[];
}

/** JSON-safe standalone keypair with base64-encoded byte material. */
/** Standalone keypair JSON representation with Base64-encoded key bytes.
 * **Sensitive:** `private` contains unencrypted private-key material.
 */
export interface MajikKeypairBase64JSON {
  id: KeyId;
  public: string;
  private: string;
}

/** Accepted representation for one key's byte material. */
/** Accepted byte-oriented input forms for standalone keypair CBOR parsing. */
export type MajikKeypairBytesInput =
  | Uint8Array
  | ArrayBuffer
  | readonly number[]
  | string;

/**
 * Input accepted by MajikKeypair.fromJSON(). The namespace may be omitted
 * when the public/private pair maps to exactly one supported algorithm.
 */
/** Accepted JSON object shape used by standalone keypair validation/import. */
export interface MajikKeypairJSONInput {
  id?: string;
  public: MajikKeypairBytesInput;
  private: MajikKeypairBytesInput;
}
