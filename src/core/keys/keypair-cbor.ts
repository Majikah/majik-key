import { MajikKeyError } from "../error.js";

export interface DecodedKeypairCBOR {
  id?: string;
  public: Uint8Array;
  private: Uint8Array;
}

function pushLength(out: number[], major: number, length: number): void {
  if (!Number.isSafeInteger(length) || length < 0 || length > 0xffffffff) {
    throw new MajikKeyError("CBOR value is too large");
  }

  if (length < 24) {
    out.push((major << 5) | length);
    return;
  }

  if (length <= 0xff) {
    out.push((major << 5) | 24, length);
    return;
  }

  if (length <= 0xffff) {
    out.push((major << 5) | 25, (length >>> 8) & 0xff, length & 0xff);
    return;
  }

  out.push(
    (major << 5) | 26,
    (length >>> 24) & 0xff,
    (length >>> 16) & 0xff,
    (length >>> 8) & 0xff,
    length & 0xff,
  );
}

function pushText(out: number[], value: string): void {
  const bytes = new TextEncoder().encode(value);
  pushLength(out, 3, bytes.length);
  for (const byte of bytes) out.push(byte);
}

function pushBytes(out: number[], value: Uint8Array): void {
  pushLength(out, 2, value.length);
  for (const byte of value) out.push(byte);
}

/**
 * Encodes the fixed standalone-keypair map using deterministic CBOR.
 * Canonical key ordering is: "id", "public", "private".
 */
export function encodeKeypairCBOR(
  id: string,
  publicKey: Uint8Array,
  privateKey: Uint8Array,
): Uint8Array {
  const out: number[] = [];
  pushLength(out, 5, 3);
  pushText(out, "id");
  pushText(out, id);
  pushText(out, "public");
  pushBytes(out, publicKey);
  pushText(out, "private");
  pushBytes(out, privateKey);
  return new Uint8Array(out);
}

class CBORReader {
  private offset = 0;

  constructor(private readonly bytes: Uint8Array) {}

  get done(): boolean {
    return this.offset === this.bytes.length;
  }

  private readByte(): number {
    if (this.offset >= this.bytes.length) {
      throw new MajikKeyError("Truncated standalone keypair CBOR");
    }
    return this.bytes[this.offset++];
  }

  private readLength(expectedMajor: number): number {
    const first = this.readByte();
    const major = first >>> 5;
    const additional = first & 0x1f;

    if (major !== expectedMajor) {
      throw new MajikKeyError("Invalid standalone keypair CBOR value type");
    }
    if (additional < 24) return additional;

    let value: number;
    if (additional === 24) {
      value = this.readByte();
      if (value < 24) throw new MajikKeyError("Non-canonical CBOR length");
      return value;
    }

    if (additional === 25) {
      value = (this.readByte() << 8) | this.readByte();
      if (value <= 0xff) throw new MajikKeyError("Non-canonical CBOR length");
      return value;
    }

    if (additional === 26) {
      value =
        this.readByte() * 0x1000000 +
        (this.readByte() << 16) +
        (this.readByte() << 8) +
        this.readByte();
      if (value <= 0xffff) {
        throw new MajikKeyError("Non-canonical CBOR length");
      }
      return value;
    }

    throw new MajikKeyError(
      "Unsupported CBOR length encoding in standalone keypair",
    );
  }

  readMapLength(): number {
    return this.readLength(5);
  }

  readText(): string {
    const length = this.readLength(3);
    if (length > this.bytes.length - this.offset) {
      throw new MajikKeyError("Truncated standalone keypair CBOR text");
    }

    const value = this.bytes.subarray(this.offset, this.offset + length);
    this.offset += length;

    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(value);
    } catch (error) {
      throw new MajikKeyError("Invalid UTF-8 in standalone keypair CBOR", error);
    }
  }

  readBytes(): Uint8Array {
    const length = this.readLength(2);
    if (length > this.bytes.length - this.offset) {
      throw new MajikKeyError("Truncated standalone keypair CBOR bytes");
    }

    const value = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return value;
  }
}

/**
 * Decodes the strict standalone-keypair CBOR map. An omitted id is permitted
 * so the registry validator can attempt unambiguous namespace detection.
 */
export function decodeKeypairCBOR(bytes: Uint8Array): DecodedKeypairCBOR {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    throw new MajikKeyError("Standalone keypair CBOR must be non-empty bytes");
  }

  const reader = new CBORReader(bytes);
  const entries = reader.readMapLength();
  if (entries !== 2 && entries !== 3) {
    throw new MajikKeyError(
      "Standalone keypair CBOR must contain public, private and optional id",
    );
  }

  let id: string | undefined;
  let publicKey: Uint8Array | undefined;
  let privateKey: Uint8Array | undefined;

  for (let i = 0; i < entries; i++) {
    const name = reader.readText();

    if (name === "id") {
      if (id !== undefined) {
        throw new MajikKeyError("Duplicate id field in standalone keypair CBOR");
      }
      id = reader.readText();
    } else if (name === "public") {
      if (publicKey !== undefined) {
        throw new MajikKeyError(
          "Duplicate public field in standalone keypair CBOR",
        );
      }
      publicKey = reader.readBytes();
    } else if (name === "private") {
      if (privateKey !== undefined) {
        throw new MajikKeyError(
          "Duplicate private field in standalone keypair CBOR",
        );
      }
      privateKey = reader.readBytes();
    } else {
      throw new MajikKeyError(
        `Unknown "${name}" field in standalone keypair CBOR`,
      );
    }
  }

  if (!reader.done) {
    throw new MajikKeyError("Trailing data after standalone keypair CBOR");
  }
  if (!publicKey || !privateKey) {
    throw new MajikKeyError(
      "Standalone keypair CBOR is missing public or private key material",
    );
  }

  return { id, public: publicKey, private: privateKey };
}
