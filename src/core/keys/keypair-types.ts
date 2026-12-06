import type { KeyId } from "./key-id.js";

/** JSON-safe standalone keypair. Byte arrays are represented as number arrays. */
export interface MajikKeypairJSON {
  id: KeyId;
  public: number[];
  private: number[];
}

/** JSON-safe standalone keypair with base64-encoded byte material. */
export interface MajikKeypairBase64JSON {
  id: KeyId;
  public: string;
  private: string;
}

/** Accepted representation for one key's byte material. */
export type MajikKeypairBytesInput =
  | Uint8Array
  | ArrayBuffer
  | readonly number[]
  | string;

/**
 * Input accepted by MajikKeypair.fromJSON(). The namespace may be omitted
 * when the public/private pair maps to exactly one supported algorithm.
 */
export interface MajikKeypairJSONInput {
  id?: string;
  public: MajikKeypairBytesInput;
  private: MajikKeypairBytesInput;
}
