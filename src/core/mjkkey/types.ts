import type { KeyDerivation, KeyEntryJSON } from "../keys/types.js";
import type { MajikKeyJSON } from "../types.js";

/** Raw-binary representation of the encrypted mnemonic-verification backup. */
export interface MJKKEYBackupCBOR {
  id?: Uint8Array;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  publicKey: Uint8Array;
  fingerprint: Uint8Array;
  backupKdfVersion: number;
  backupSaltVersion?: number;
}

/** One namespaced key entry in the MJKKEY CBOR payload. */
export interface MJKKEYKeyEntryCBOR {
  id: string;
  publicKey: Uint8Array;
  encryptedSecretKey?: Uint8Array;
  derivation: KeyDerivation;
  createdAt?: string;
}

/**
 * CBOR-native MJKKEY v1 root payload. All cryptographic byte fields are
 * Uint8Array values and therefore encode as CBOR byte strings.
 */
export interface MJKKEYPayloadCBOR {
  version: 1;
  id: Uint8Array;
  fingerprint: Uint8Array;
  label: string;
  salt: Uint8Array;
  backup: MJKKEYBackupCBOR;
  timestamp: string;
  kdfVersion: number;
  mnemonicLanguage: string;
  keysVersion: number;
  keys: MJKKEYKeyEntryCBOR[];
}

/** File-like inputs accepted by the MJKKEY parser. */
export type MJKKEYFileLike = Blob | Uint8Array | ArrayBuffer;

/** A compact JSON-compatible account snapshot used at the MajikKey boundary. */
export type MJKKEYAccountJSON = MajikKeyJSON;

/** Existing key-entry shape retained for the account's JSON-compatible API. */
export type MJKKEYKeyEntryJSON = KeyEntryJSON;
