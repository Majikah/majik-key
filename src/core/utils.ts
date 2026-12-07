/* ================================
 * Utilities
 * ================================ */

import { KEY_ALGO } from "./crypto/constants.js";
import { MnemonicJSON } from "./types.js";

export async function keyToBase64(
  key: CryptoKey | { raw: Uint8Array },
): Promise<string> {
  const anyKey: any = key as any;
  if (anyKey && anyKey.raw instanceof Uint8Array) {
    return arrayBufferToBase64(anyKey.raw.buffer);
  }
  const raw = await crypto.subtle.exportKey("raw", key as CryptoKey);
  return arrayBufferToBase64(raw);
}

export async function base64ToKey(
  base64: string,
): Promise<CryptoKey | { raw: Uint8Array }> {
  const raw = base64ToArrayBuffer(base64);
  try {
    return await crypto.subtle.importKey("raw", raw, KEY_ALGO, true, []);
  } catch (e) {
    // WebCrypto may not support X25519; return a raw-key wrapper as fallback
    const ua = new Uint8Array(raw);
    const wrapper: any = { type: "public", raw: ua };
    return wrapper as unknown as CryptoKey | { raw: Uint8Array };
  }
}

// utils/utilities.ts
/** Encode a byte array as standard Base64 text. */
export function arrayToBase64(data: Uint8Array): string {
  let binary = "";
  const bytes = data;
  const len = bytes.byteLength;

  for (let i = 0; i < len; i++) {
    binary += String.fromCharCode(bytes[i]);
  }

  return btoa(binary);
}

/** Decode Base64 text into a newly allocated byte array. */
export function base64ToUint8Array(base64: string): Uint8Array {
  return new Uint8Array(base64ToArrayBuffer(base64));
}

/** Encode the contents of an ArrayBuffer as standard Base64 text. */
export function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

/** Decode Base64 text into a newly allocated ArrayBuffer. */
export function base64ToArrayBuffer(base64: string): ArrayBuffer {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes.buffer;
}

/** Decode Base64 text as UTF-8. */
export function base64ToUtf8(base64: string): string {
  const buf = base64ToArrayBuffer(base64);
  return new TextDecoder().decode(new Uint8Array(buf));
}

/** Encode a UTF-8 string as standard Base64 text. */
export function utf8ToBase64(str: string): string {
  const bytes = new TextEncoder().encode(str);
  return arrayBufferToBase64(bytes.buffer);
}

/** Concatenate two ArrayBuffers into a newly allocated buffer. */
export function concatArrayBuffers(
  a: ArrayBuffer,
  b: ArrayBuffer,
): ArrayBuffer {
  const tmp = new Uint8Array(a.byteLength + b.byteLength);
  tmp.set(new Uint8Array(a), 0);
  tmp.set(new Uint8Array(b), a.byteLength);
  return tmp.buffer;
}

/** Concatenate two byte arrays into a newly allocated Uint8Array. */
export function concatUint8Arrays(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.byteLength + b.byteLength);
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

/**
 * Converts a space-separated seed phrase string into MnemonicJSON
 */
export function seedToJSON(
  seed: string,
  id: string,
  phrase?: string,
): MnemonicJSON {
  return {
    seed: seed
      .trim()
      .split(/\s+/)
      .map((w) => w.toLowerCase())
      .filter(Boolean),
    id,
    phrase,
  };
}

/**
 * Converts MnemonicJSON into a single space-separated string
 */
export function jsonToSeed(json: MnemonicJSON): string {
  return seedArrayToString(json.seed);
}

/** Split a whitespace-separated mnemonic into normalized lowercase words. */
export function seedStringToArray(seed: string): string[] {
  return seed
    .trim()
    .split(/\s+/)
    .map((w) => w.toLowerCase())
    .filter(Boolean);
}

/**
 * Convert an array of words to a mnemonic string
 */
export function seedArrayToString(seed: string[]): string {
  return seed.join(" ");
}
