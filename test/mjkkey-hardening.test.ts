import { describe, expect, it } from "vitest";
import { MajikKeyMJKKEY } from "../src/majik-key-mjkkey.js";
import {
  MJKKEY_CONTAINER_VERSION,
  MJKKEY_HEADER_LENGTH,
  MJKKEY_MAGIC,
  MJKKEY_MAGIC_LENGTH,
  MJKKEY_RESERVED_FLAGS,
  MAX_MJKKEY_PAYLOAD_BYTES,
} from "../src/core/mjkkey/constants.js";

function container(payload: Uint8Array): Uint8Array {
  const bytes = new Uint8Array(MJKKEY_HEADER_LENGTH + payload.byteLength);
  bytes.set(MJKKEY_MAGIC, 0);
  bytes[MJKKEY_MAGIC_LENGTH] = MJKKEY_CONTAINER_VERSION;
  bytes[MJKKEY_MAGIC_LENGTH + 1] = MJKKEY_RESERVED_FLAGS;
  new DataView(bytes.buffer).setUint32(
    MJKKEY_MAGIC_LENGTH + 2,
    payload.byteLength,
    false,
  );
  bytes.set(payload, MJKKEY_HEADER_LENGTH);
  return bytes;
}

describe("MJKKEY binary and CBOR hardening", () => {
  it("rejects truncated headers and incorrect magic bytes", () => {
    expect(() => MajikKeyMJKKEY.fromBytes(new Uint8Array(8))).toThrow(
      /shorter than its fixed header/i,
    );

    const bytes = container(Uint8Array.of(0xf6));
    bytes[0] ^= 0xff;
    expect(() => MajikKeyMJKKEY.fromBytes(bytes)).toThrow(/magic/i);
  });

  it("rejects unsupported container versions and nonzero reserved flags", () => {
    const unsupported = container(Uint8Array.of(0xf6));
    unsupported[MJKKEY_MAGIC_LENGTH] = 0x02;
    expect(() => MajikKeyMJKKEY.fromBytes(unsupported)).toThrow(
      /unsupported MJKKEY container version/i,
    );

    const flagged = container(Uint8Array.of(0xf6));
    flagged[MJKKEY_MAGIC_LENGTH + 1] = 0x01;
    expect(() => MajikKeyMJKKEY.fromBytes(flagged)).toThrow(
      /reserved header byte must be zero/i,
    );
  });

  it("rejects empty, oversized, truncated and trailing payload bytes", () => {
    const empty = new Uint8Array(MJKKEY_HEADER_LENGTH);
    empty.set(MJKKEY_MAGIC, 0);
    empty[MJKKEY_MAGIC_LENGTH] = MJKKEY_CONTAINER_VERSION;
    expect(() => MajikKeyMJKKEY.fromBytes(empty)).toThrow(/must not be empty/i);

    const oversized = new Uint8Array(MJKKEY_HEADER_LENGTH);
    oversized.set(MJKKEY_MAGIC, 0);
    oversized[MJKKEY_MAGIC_LENGTH] = MJKKEY_CONTAINER_VERSION;
    new DataView(oversized.buffer).setUint32(
      MJKKEY_MAGIC_LENGTH + 2,
      MAX_MJKKEY_PAYLOAD_BYTES + 1,
      false,
    );
    expect(() => MajikKeyMJKKEY.fromBytes(oversized)).toThrow(/maximum supported size/i);

    const truncated = container(Uint8Array.of(0xf6));
    new DataView(truncated.buffer).setUint32(
      MJKKEY_MAGIC_LENGTH + 2,
      2,
      false,
    );
    expect(() => MajikKeyMJKKEY.fromBytes(truncated)).toThrow(/length mismatch/i);

    const trailing = container(Uint8Array.of(0xf6));
    const withTrailing = new Uint8Array(trailing.byteLength + 1);
    withTrailing.set(trailing);
    expect(() => MajikKeyMJKKEY.fromBytes(withTrailing)).toThrow(/length mismatch/i);
  });

  it("rejects malformed, indefinite-length, tagged and multiple-item CBOR", () => {
    expect(() => MajikKeyMJKKEY.fromBytes(container(Uint8Array.of(0xff)))).toThrow(
      /simple values|truncated|break/i,
    );
    expect(() => MajikKeyMJKKEY.fromBytes(container(Uint8Array.of(0x9f, 0xff)))).toThrow();
    expect(() => MajikKeyMJKKEY.fromBytes(container(Uint8Array.of(0xc0, 0x00)))).toThrow(
      /semantic tags/i,
    );
    expect(() =>
      MajikKeyMJKKEY.fromBytes(container(Uint8Array.of(0x01, 0x02))),
    ).toThrow(/trailing data/i);
  });

  it("rejects non-deterministic CBOR lengths and duplicate map keys", () => {
    // 0x18 0x01 is a non-minimal encoding of the integer 1.
    expect(() =>
      MajikKeyMJKKEY.fromBytes(container(Uint8Array.of(0x18, 0x01))),
    ).toThrow(/deterministically encoded/i);

    // A two-entry map containing the same text key twice.
    const duplicate = Uint8Array.of(
      0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02,
    );
    expect(() => MajikKeyMJKKEY.fromBytes(container(duplicate))).toThrow(
      /duplicate key/i,
    );
  });
});
