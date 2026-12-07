/**
 * Standalone .mjkkey binary artifact.
 *
 * This class owns the container header and CBOR payload boundary. It is
 * intentionally independent of the MajikKey domain class so the file codec
 * can be reused by other runtimes and language ports.
 */
import {
  MJKKEY_CONTAINER_VERSION,
  MJKKEY_FILE_EXTENSION,
  MJKKEY_HEADER_LENGTH,
  MJKKEY_MAGIC,
  MJKKEY_MAGIC_LENGTH,
  MJKKEY_MEDIA_TYPE,
  MJKKEY_RESERVED_FLAGS,
  MAX_MJKKEY_FILE_BYTES,
  MAX_MJKKEY_PAYLOAD_BYTES,
} from "./core/mjkkey/constants.js";
import {
  decodeMJKKEYCBOR,
  encodeMJKKEYCBOR,
} from "./core/mjkkey/cbor.js";
import {
  majikKeyFromMJKKEYCBOR,
  majikKeyToMJKKEYCBOR,
} from "./core/mjkkey/cbor-wire.js";
import type { MajikKeyJSON } from "./core/types.js";
import type { MJKKEYFileLike } from "./core/mjkkey/types.js";

async function readAll(input: MJKKEYFileLike): Promise<Uint8Array> {
  if (input instanceof Uint8Array) {
    if (input.byteLength > MAX_MJKKEY_FILE_BYTES) {
      throw new TypeError("MJKKEY file exceeds the maximum supported size");
    }
    return input;
  }
  if (input instanceof ArrayBuffer) {
    if (input.byteLength > MAX_MJKKEY_FILE_BYTES) {
      throw new TypeError("MJKKEY file exceeds the maximum supported size");
    }
    return new Uint8Array(input);
  }
  if (typeof Blob !== "undefined" && input instanceof Blob) {
    if (input.size > MAX_MJKKEY_FILE_BYTES) {
      throw new TypeError("MJKKEY file exceeds the maximum supported size");
    }
    return new Uint8Array(await input.arrayBuffer());
  }
  throw new TypeError(
    "Unsupported MJKKEY input; expected Blob, File, Uint8Array or ArrayBuffer",
  );
}

function hasMagic(bytes: Uint8Array): boolean {
  if (bytes.byteLength < MJKKEY_MAGIC_LENGTH) return false;
  for (let i = 0; i < MJKKEY_MAGIC_LENGTH; i++) {
    if (bytes[i] !== MJKKEY_MAGIC[i]) return false;
  }
  return true;
}

function parseContainer(input: Uint8Array): Uint8Array {
  if (input.byteLength < MJKKEY_HEADER_LENGTH) {
    throw new TypeError("MJKKEY container is shorter than its fixed header");
  }
  if (input.byteLength > MAX_MJKKEY_FILE_BYTES) {
    throw new TypeError("MJKKEY file exceeds the maximum supported size");
  }
  if (!hasMagic(input)) {
    throw new TypeError("Invalid MJKKEY magic bytes");
  }

  const version = input[MJKKEY_MAGIC_LENGTH];
  if (version !== MJKKEY_CONTAINER_VERSION) {
    throw new TypeError("Unsupported MJKKEY container version: " + version);
  }

  const flags = input[MJKKEY_MAGIC_LENGTH + 1];
  if (flags !== MJKKEY_RESERVED_FLAGS) {
    throw new TypeError("MJKKEY reserved header byte must be zero");
  }

  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const payloadLength = view.getUint32(MJKKEY_MAGIC_LENGTH + 2, false);
  if (payloadLength === 0) {
    throw new TypeError("MJKKEY CBOR payload must not be empty");
  }
  if (payloadLength > MAX_MJKKEY_PAYLOAD_BYTES) {
    throw new TypeError("MJKKEY CBOR payload exceeds the maximum supported size");
  }

  const expectedLength = MJKKEY_HEADER_LENGTH + payloadLength;
  if (input.byteLength !== expectedLength) {
    throw new TypeError(
      "MJKKEY payload length mismatch: header declares " +
        payloadLength +
        " bytes, container contains " +
        Math.max(0, input.byteLength - MJKKEY_HEADER_LENGTH),
    );
  }
  return input.slice(MJKKEY_HEADER_LENGTH);
}

/**
 * A validated, portable MJKKEY binary artifact.
 *
 * Structural parsing does not unlock the contained account or authenticate
 * its creator. The encrypted key material can only be accessed after the
 * reconstructed MajikKey is explicitly unlocked with its passphrase.
 */
export class MajikKeyMJKKEY {
  readonly #document: MajikKeyJSON;

  private constructor(document: MajikKeyJSON) {
    this.#document = document;
  }

  /**
   * Build an artifact from an existing JSON-compatible MajikKey snapshot.
   * The input is normalized through the exact MJKKEY v1 wire validators.
   */
  static fromJSON(document: MajikKeyJSON): MajikKeyMJKKEY {
    const payload = majikKeyToMJKKEYCBOR(document);
    // Validate the resulting wire representation through the reader too.
    encodeMJKKEYCBOR(payload);
    return new MajikKeyMJKKEY(majikKeyFromMJKKEYCBOR(payload));
  }

  /** Decode a raw CBOR payload without its MJKKEY container header. */
  static fromCBOR(input: Uint8Array | ArrayBuffer): MajikKeyMJKKEY {
    const decoded = decodeMJKKEYCBOR(input);
    return new MajikKeyMJKKEY(majikKeyFromMJKKEYCBOR(decoded));
  }

  /** Parse a complete MJKKEY container from binary bytes. */
  static fromBytes(input: Uint8Array | ArrayBuffer): MajikKeyMJKKEY {
    if (input.byteLength > MAX_MJKKEY_FILE_BYTES) {
      throw new TypeError("MJKKEY file exceeds the maximum supported size");
    }
    const bytes =
      input instanceof Uint8Array
        ? Uint8Array.from(input)
        : new Uint8Array(input.slice(0));
    return MajikKeyMJKKEY.fromCBOR(parseContainer(bytes));
  }

  /** Parse a complete MJKKEY container from a Blob, File or binary buffer. */
  static async from(input: MJKKEYFileLike): Promise<MajikKeyMJKKEY> {
    return MajikKeyMJKKEY.fromBytes(await readAll(input));
  }

  /** Return a detached JSON-compatible snapshot for MajikKey.fromJSON(). */
  toJSON(): MajikKeyJSON {
    return {
      ...this.#document,
      keys: (this.#document.keys ?? []).map((entry) => ({
        ...entry,
        derivation: { ...entry.derivation },
      })),
    };
  }

  /** Encode the payload only, as one deterministic CBOR data item. */
  toCBOR(): Uint8Array {
    return encodeMJKKEYCBOR(majikKeyToMJKKEYCBOR(this.#document));
  }

  /** Encode the complete .mjkkey file, including its fixed 12-byte header. */
  toBytes(): Uint8Array {
    const payload = this.toCBOR();
    if (payload.byteLength > MAX_MJKKEY_PAYLOAD_BYTES) {
      throw new TypeError("MJKKEY CBOR payload exceeds the maximum supported size");
    }

    const output = new Uint8Array(MJKKEY_HEADER_LENGTH + payload.byteLength);
    output.set(MJKKEY_MAGIC, 0);
    output[MJKKEY_MAGIC_LENGTH] = MJKKEY_CONTAINER_VERSION;
    output[MJKKEY_MAGIC_LENGTH + 1] = MJKKEY_RESERVED_FLAGS;

    const view = new DataView(
      output.buffer,
      output.byteOffset,
      output.byteLength,
    );
    view.setUint32(MJKKEY_MAGIC_LENGTH + 2, payload.byteLength, false);
    output.set(payload, MJKKEY_HEADER_LENGTH);
    return output;
  }

  /** Wrap the complete artifact bytes in a Blob using the registered media type. */
  toBlob(): Blob {
    const bytes = this.toBytes();
    const buffer = bytes.buffer.slice(
      bytes.byteOffset,
      bytes.byteOffset + bytes.byteLength,
    ) as ArrayBuffer;
    return new Blob([buffer], { type: MJKKEY_MEDIA_TYPE });
  }

  /** Canonical file extension for a complete MJKKEY container (including the leading dot). */
  static get fileExtension(): typeof MJKKEY_FILE_EXTENSION {
    return MJKKEY_FILE_EXTENSION;
  }

  /** Media type assigned by this package when wrapping the container in a `Blob`. */
  static get mediaType(): typeof MJKKEY_MEDIA_TYPE {
    return MJKKEY_MEDIA_TYPE;
  }
}

Object.freeze(MajikKeyMJKKEY);
Object.freeze(MajikKeyMJKKEY.prototype);

export type { MJKKEYFileLike } from "./core/mjkkey/types.js";
