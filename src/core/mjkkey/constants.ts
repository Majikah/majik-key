/**
 * MJKKEY v1 binary-container and CBOR payload limits.
 */
export const MJKKEY_MAGIC = Object.freeze([
  0x4d, 0x4a, 0x4b, 0x4b, 0x45, 0x59,
] as const); // "MJKKEY"

export const MJKKEY_MAGIC_LENGTH = MJKKEY_MAGIC.length;
export const MJKKEY_CONTAINER_VERSION = 0x01 as const;
export const MJKKEY_PAYLOAD_VERSION = 1 as const;
export const MJKKEY_RESERVED_FLAGS = 0x00 as const;

/** [magic(6)][container-version(1)][reserved-flags(1)][payload-length(4, BE)][CBOR] */
export const MJKKEY_HEADER_LENGTH = MJKKEY_MAGIC_LENGTH + 1 + 1 + 4;

export const MJKKEY_MEDIA_TYPE =
  "application/vnd.majikah.mjkkey" as const;
export const MJKKEY_FILE_EXTENSION = ".mjkkey" as const;

export const MAX_MJKKEY_PAYLOAD_BYTES = 16 * 1024 * 1024;
export const MAX_MJKKEY_FILE_BYTES =
  MJKKEY_HEADER_LENGTH + MAX_MJKKEY_PAYLOAD_BYTES;

export const MAX_MJKKEY_KEYS = 64;
export const MAX_MJKKEY_KEY_ID_CHARS = 128;
export const MAX_MJKKEY_PUBLIC_KEY_BYTES = 16 * 1024;
export const MAX_MJKKEY_ENCRYPTED_SECRET_BYTES = 16 * 1024;
export const MAX_MJKKEY_CBOR_DEPTH = 32;
export const MAX_MJKKEY_CBOR_ITEMS = 100_000;

export const MJKKEY_FINGERPRINT_BYTES = 32;
export const MJKKEY_SALT_BYTES = 32;
export const MJKKEY_X25519_PUBLIC_KEY_BYTES = 32;
export const MJKKEY_BACKUP_IV_BYTES = 12;
