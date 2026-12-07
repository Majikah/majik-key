/**
 * Restricted deterministic CBOR codec for MJKKEY.
 *
 * MJKKEY uses ordinary, definite-length CBOR maps, arrays, text strings,
 * byte strings, unsigned integers, booleans and null. Tags, floats,
 * indefinite-length items and non-text map keys are not part of the format.
 */
import {
  MAX_MJKKEY_CBOR_DEPTH,
  MAX_MJKKEY_CBOR_ITEMS,
  MAX_MJKKEY_PAYLOAD_BYTES,
} from "./constants.js";

function pushArgument(out: number[], major: number, value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) {
    throw new TypeError("MJKKEY CBOR length or integer is out of range");
  }

  if (value < 24) {
    out.push((major << 5) | value);
  } else if (value <= 0xff) {
    out.push((major << 5) | 24, value);
  } else if (value <= 0xffff) {
    out.push((major << 5) | 25, value >>> 8, value & 0xff);
  } else {
    out.push(
      (major << 5) | 26,
      Math.floor(value / 0x1000000) & 0xff,
      (value >>> 16) & 0xff,
      (value >>> 8) & 0xff,
      value & 0xff,
    );
  }
}

const encoder = new TextEncoder();

function encodeText(value: string, out: number[]): Uint8Array {
  const bytes = encoder.encode(value);
  pushArgument(out, 3, bytes.byteLength);
  for (const byte of bytes) out.push(byte);
  return bytes;
}

function compareCanonicalKeys(
  left: { key: string; encoded: Uint8Array },
  right: { key: string; encoded: Uint8Array },
): number {
  if (left.encoded.byteLength !== right.encoded.byteLength) {
    return left.encoded.byteLength - right.encoded.byteLength;
  }
  for (let i = 0; i < left.encoded.byteLength; i++) {
    if (left.encoded[i] !== right.encoded[i]) {
      return left.encoded[i] - right.encoded[i];
    }
  }
  return 0;
}

function encodeValue(
  value: unknown,
  out: number[],
  active: WeakSet<object>,
  state: { items: number },
  depth: number,
): void {
  state.items++;
  if (state.items > MAX_MJKKEY_CBOR_ITEMS) {
    throw new TypeError("MJKKEY CBOR exceeds the maximum item count");
  }
  if (depth > MAX_MJKKEY_CBOR_DEPTH) {
    throw new TypeError("MJKKEY CBOR exceeds the maximum nesting depth");
  }

  if (value === null) {
    out.push(0xf6);
    return;
  }
  if (value === false) {
    out.push(0xf4);
    return;
  }
  if (value === true) {
    out.push(0xf5);
    return;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new TypeError("MJKKEY CBOR only permits safe integer numbers");
    }
    if (value >= 0) pushArgument(out, 0, value);
    else pushArgument(out, 1, -1 - value);
    return;
  }
  if (typeof value === "string") {
    encodeText(value, out);
    return;
  }
  if (value instanceof Uint8Array) {
    pushArgument(out, 2, value.byteLength);
    for (const byte of value) out.push(byte);
    return;
  }
  if (typeof value !== "object" || value === undefined) {
    throw new TypeError("MJKKEY CBOR contains an unsupported value type");
  }

  if (active.has(value)) {
    throw new TypeError("MJKKEY CBOR cannot encode cyclic object references");
  }
  active.add(value);
  try {
    if (Array.isArray(value)) {
      if (
        Object.getPrototypeOf(value) !== Array.prototype ||
        value.length > MAX_MJKKEY_CBOR_ITEMS
      ) {
        throw new TypeError("MJKKEY CBOR arrays must be bounded standard arrays");
      }
      pushArgument(out, 4, value.length);
      for (let i = 0; i < value.length; i++) {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(i));
        if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
          throw new TypeError("MJKKEY CBOR arrays cannot be sparse or accessor-backed");
        }
        encodeValue(descriptor.value, out, active, state, depth + 1);
      }
      return;
    }

    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new TypeError("MJKKEY CBOR maps must be plain objects");
    }
    const ownKeys = Reflect.ownKeys(value);
    if (ownKeys.some((key) => typeof key !== "string")) {
      throw new TypeError("MJKKEY CBOR maps cannot contain symbol keys");
    }

    const entries = (ownKeys as string[]).map((key) => {
      if (key === "__proto__" || key === "prototype") {
        throw new TypeError("MJKKEY CBOR map contains a forbidden property name");
      }
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
        throw new TypeError("MJKKEY CBOR map values must be enumerable data properties");
      }
      const keyBytes = encoder.encode(key);
      const encodedKey: number[] = [];
      pushArgument(encodedKey, 3, keyBytes.byteLength);
      for (const byte of keyBytes) encodedKey.push(byte);
      return { key, descriptor, encoded: Uint8Array.from(encodedKey) };
    });
    entries.sort(compareCanonicalKeys);

    pushArgument(out, 5, entries.length);
    for (const entry of entries) {
      for (const byte of entry.encoded) out.push(byte);
      encodeValue(entry.descriptor.value, out, active, state, depth + 1);
    }
  } finally {
    active.delete(value);
  }
}

/** Encode one bounded deterministic CBOR data item. */
export function encodeMJKKEYCBOR(value: unknown): Uint8Array {
  const output: number[] = [];
  encodeValue(value, output, new WeakSet<object>(), { items: 0 }, 0);
  if (output.length === 0 || output.length > MAX_MJKKEY_PAYLOAD_BYTES) {
    throw new TypeError(
      "MJKKEY CBOR payload exceeds the maximum supported size of " +
        MAX_MJKKEY_PAYLOAD_BYTES +
        " bytes",
    );
  }
  return Uint8Array.from(output);
}

/** Bounded decoder for the deterministic CBOR subset allowed by MJKKEY v1. */
class CBORReader {
  private offset = 0;
  private items = 0;
  private readonly decoder = new TextDecoder("utf-8", { fatal: true });

  /** @param bytes CBOR payload bytes to decode. */
  constructor(private readonly bytes: Uint8Array) {}

  /** Whether the reader consumed the entire CBOR payload. */
  get done(): boolean {
    return this.offset === this.bytes.byteLength;
  }

  private readByte(): number {
    if (this.offset >= this.bytes.byteLength) {
      throw new TypeError("Malformed MJKKEY CBOR: truncated input");
    }
    return this.bytes[this.offset++];
  }

  private readArgument(additional: number): number {
    if (additional < 24) return additional;

    let width: number;
    if (additional === 24) width = 1;
    else if (additional === 25) width = 2;
    else if (additional === 26) width = 4;
    else if (additional === 27) width = 8;
    else throw new TypeError("MJKKEY CBOR indefinite or reserved lengths are forbidden");

    if (this.offset + width > this.bytes.byteLength) {
      throw new TypeError("Malformed MJKKEY CBOR: truncated argument");
    }

    let value: number;
    if (width === 1) {
      value = this.readByte();
    } else if (width === 2) {
      value = (this.readByte() << 8) | this.readByte();
    } else if (width === 4) {
      value =
        this.readByte() * 0x1000000 +
        (this.readByte() << 16) +
        (this.readByte() << 8) +
        this.readByte();
    } else {
      const high =
        this.readByte() * 0x1000000 +
        (this.readByte() << 16) +
        (this.readByte() << 8) +
        this.readByte();
      const low =
        this.readByte() * 0x1000000 +
        (this.readByte() << 16) +
        (this.readByte() << 8) +
        this.readByte();
      value = high * 0x100000000 + low;
      if (!Number.isSafeInteger(value)) {
        throw new TypeError("MJKKEY CBOR integer exceeds the safe range");
      }
    }
    return value;
  }

  private readText(length: number): string {
    if (length > this.bytes.byteLength - this.offset) {
      throw new TypeError("Malformed MJKKEY CBOR: text length exceeds input");
    }
    const value = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;
    try {
      return this.decoder.decode(value);
    } catch (error) {
      throw new TypeError("Malformed MJKKEY CBOR: invalid UTF-8 text", {
        cause: error,
      });
    }
  }

  /** Read the next CBOR value while enforcing nesting and aggregate item limits. */
  readItem(depth = 0): unknown {
    this.items++;
    if (this.items > MAX_MJKKEY_CBOR_ITEMS) {
      throw new TypeError("MJKKEY CBOR exceeds the maximum item count");
    }
    if (depth > MAX_MJKKEY_CBOR_DEPTH) {
      throw new TypeError("MJKKEY CBOR exceeds the maximum nesting depth");
    }

    const initial = this.readByte();
    const major = initial >>> 5;
    const additional = initial & 0x1f;

    if (major === 7) {
      if (additional === 20) return false;
      if (additional === 21) return true;
      if (additional === 22) return null;
      throw new TypeError("MJKKEY CBOR simple values and floats are not supported");
    }
    if (major === 6) {
      throw new TypeError("MJKKEY CBOR semantic tags are not supported");
    }

    const length = this.readArgument(additional);
    if (major === 0) return length;
    if (major === 1) return -1 - length;

    if (major === 2) {
      if (length > this.bytes.byteLength - this.offset) {
        throw new TypeError("Malformed MJKKEY CBOR: byte-string length exceeds input");
      }
      const value = this.bytes.slice(this.offset, this.offset + length);
      this.offset += length;
      return value;
    }
    if (major === 3) return this.readText(length);

    if (major === 4) {
      if (length > MAX_MJKKEY_CBOR_ITEMS) {
        throw new TypeError("MJKKEY CBOR array exceeds the maximum item count");
      }
      const result: unknown[] = [];
      for (let i = 0; i < length; i++) result.push(this.readItem(depth + 1));
      return result;
    }

    if (major === 5) {
      if (length > Math.floor(MAX_MJKKEY_CBOR_ITEMS / 2)) {
        throw new TypeError("MJKKEY CBOR map exceeds the maximum item count");
      }
      const result: Record<string, unknown> = Object.create(null);
      for (let i = 0; i < length; i++) {
        const key = this.readItem(depth + 1);
        if (
          typeof key !== "string" ||
          key === "__proto__" ||
          key === "prototype"
        ) {
          throw new TypeError("MJKKEY CBOR map keys must be safe text strings");
        }
        if (Object.prototype.hasOwnProperty.call(result, key)) {
          throw new TypeError("MJKKEY CBOR map contains a duplicate key");
        }
        result[key] = this.readItem(depth + 1);
      }
      return result;
    }

    throw new TypeError("MJKKEY CBOR contains an unsupported major type");
  }
}

/**
 * Decode exactly one deterministic CBOR data item. Re-encoding the parsed
 * value rejects non-minimal integers, non-canonical map order and other
 * alternate encodings.
 */
export function decodeMJKKEYCBOR(input: Uint8Array | ArrayBuffer): unknown {
  const source =
    input instanceof Uint8Array ? input : new Uint8Array(input);
  if (source.byteLength === 0) {
    throw new TypeError("MJKKEY CBOR input must not be empty");
  }
  if (source.byteLength > MAX_MJKKEY_PAYLOAD_BYTES) {
    throw new TypeError("MJKKEY CBOR input exceeds the maximum supported size");
  }

  const bytes = Uint8Array.from(source);
  const reader = new CBORReader(bytes);
  const value = reader.readItem();
  if (!reader.done) {
    throw new TypeError("Malformed MJKKEY CBOR: trailing data after the top-level item");
  }

  const canonical = encodeMJKKEYCBOR(value);
  if (
    canonical.byteLength !== bytes.byteLength ||
    canonical.some((byte, index) => byte !== bytes[index])
  ) {
    throw new TypeError("MJKKEY CBOR payload is not deterministically encoded");
  }
  return value;
}
