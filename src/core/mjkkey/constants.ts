/**
 * MJKKEY v1 binary-container and CBOR payload limits.
 */
export const MJKKEY_MAGIC = Object.freeze([
  0x4d, 0x4a, 0x4b, 0x4b, 0x45, 0x59,
] as const); // "MJKKEY"

/** Number of bytes in the fixed ASCII `MJKKEY` magic prefix (6). */
export const MJKKEY_MAGIC_LENGTH = MJKKEY_MAGIC.length;
/** Supported outer binary-container version. */
export const MJKKEY_CONTAINER_VERSION = 0x01 as const;
/** Supported CBOR account-payload schema version. */
export const MJKKEY_PAYLOAD_VERSION = 1 as const;
/** Reserved header flag byte; v1 requires all bits to be zero. */
export const MJKKEY_RESERVED_FLAGS = 0x00 as const;

/** [magic(6)][container-version(1)][reserved-flags(1)][payload-length(4, BE)][CBOR] */
export const MJKKEY_HEADER_LENGTH = MJKKEY_MAGIC_LENGTH + 1 + 1 + 4;

/** Registered media type assigned to complete MJKKEY files. */
export const MJKKEY_MEDIA_TYPE =
  "application/vnd.majikah.mjkkey" as const;
/** Canonical extension for complete MJKKEY account files. */
export const MJKKEY_FILE_EXTENSION = ".mjkkey" as const;

/** Maximum CBOR payload size (16 MiB), excluding the fixed header. */
export const MAX_MJKKEY_PAYLOAD_BYTES = 16 * 1024 * 1024;
/** Maximum complete container size, including its 12-byte header. */
export const MAX_MJKKEY_FILE_BYTES =
  MJKKEY_HEADER_LENGTH + MAX_MJKKEY_PAYLOAD_BYTES;

/** Maximum number of stored key entries accepted by the v1 reader. */
export const MAX_MJKKEY_KEYS = 64;
/** Maximum key identifier length accepted by the v1 reader. */
export const MAX_MJKKEY_KEY_ID_CHARS = 128;
/** Maximum encoded public-key byte string length accepted by the v1 reader. */
export const MAX_MJKKEY_PUBLIC_KEY_BYTES = 16 * 1024;
/** Maximum encrypted-secret byte string length accepted by the v1 reader. */
export const MAX_MJKKEY_ENCRYPTED_SECRET_BYTES = 16 * 1024;
/** Maximum nested CBOR container depth accepted by the v1 reader. */
export const MAX_MJKKEY_CBOR_DEPTH = 32;
/** Maximum total CBOR data items accepted by the v1 reader. */
export const MAX_MJKKEY_CBOR_ITEMS = 100_000;

/** Required byte length of a SHA-256 account fingerprint in MJKKEY v1. */
export const MJKKEY_FINGERPRINT_BYTES = 32;
/** Required byte length of the account KDF salt in MJKKEY v1. */
export const MJKKEY_SALT_BYTES = 32;
/** Required byte length of the X25519 account identity public key. */
export const MJKKEY_X25519_PUBLIC_KEY_BYTES = 32;
/** Required AES-GCM IV length for the embedded mnemonic-verification backup. */
export const MJKKEY_BACKUP_IV_BYTES = 12;
