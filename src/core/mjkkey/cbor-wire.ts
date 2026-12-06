/**
 * MJKKEY v1 wire adapters.
 *
 * The public MajikKey model remains JSON-compatible for existing consumers.
 * This module maps its Base64 fields to native CBOR byte strings at the file
 * boundary and reconstructs the existing JSON model when reading a file.
 */
import {
  arrayToBase64,
  base64ToUint8Array,
} from "../utils.js";
import type { MajikKeyJSON } from "../types.js";
import type {
  MJKKEYBackupCBOR,
  MJKKEYKeyEntryCBOR,
  MJKKEYPayloadCBOR,
} from "./types.js";
import {
  MAX_MJKKEY_ENCRYPTED_SECRET_BYTES,
  MAX_MJKKEY_KEY_ID_CHARS,
  MAX_MJKKEY_KEYS,
  MAX_MJKKEY_PUBLIC_KEY_BYTES,
  MJKKEY_BACKUP_IV_BYTES,
  MJKKEY_FINGERPRINT_BYTES,
  MJKKEY_PAYLOAD_VERSION,
  MJKKEY_SALT_BYTES,
  MJKKEY_X25519_PUBLIC_KEY_BYTES,
} from "./constants.js";

const BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

type UnknownRecord = Record<string, unknown>;

function asRecord(value: unknown, label: string): UnknownRecord {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    (Object.getPrototypeOf(value) !== Object.prototype &&
      Object.getPrototypeOf(value) !== null)
  ) {
    throw new TypeError(label + " must be a plain object");
  }
  return value as UnknownRecord;
}

function assertOnlyKeys(
  value: UnknownRecord,
  label: string,
  allowed: readonly string[],
): void {
  const allow = new Set(allowed);
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string" || !allow.has(key)) {
      throw new TypeError(label + " contains an unsupported field");
    }
  }
}

function requiredString(
  value: unknown,
  label: string,
  maxLength: number,
  allowEmpty = false,
): string {
  if (
    typeof value !== "string" ||
    (!allowEmpty && value.length === 0) ||
    value.length > maxLength
  ) {
    throw new TypeError(label + " must be a valid string");
  }
  return value;
}

function requiredInteger(
  value: unknown,
  label: string,
  minimum = 0,
  maximum = 0xffffffff,
): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < minimum ||
    value > maximum
  ) {
    throw new TypeError(label + " must be a supported integer");
  }
  return value;
}

function decodeBase64(
  value: unknown,
  label: string,
  expectedLength?: number,
  maximumLength = 16 * 1024 * 1024,
): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > Math.ceil(maximumLength / 3) * 4 + 4 ||
    !BASE64_PATTERN.test(value)
  ) {
    throw new TypeError(label + " must be canonical Base64");
  }

  let bytes: Uint8Array;
  try {
    bytes = base64ToUint8Array(value);
  } catch (error) {
    throw new TypeError(label + " is not valid Base64", { cause: error });
  }

  if (arrayToBase64(bytes) !== value) {
    throw new TypeError(label + " must use canonical padded Base64");
  }
  if (expectedLength !== undefined && bytes.byteLength !== expectedLength) {
    throw new TypeError(
      label + " must contain exactly " + expectedLength + " bytes",
    );
  }
  if (bytes.byteLength > maximumLength) {
    throw new TypeError(label + " exceeds the maximum supported size");
  }
  return Uint8Array.from(bytes);
}

function encodeBase64(value: unknown, label: string): string {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(label + " must be a CBOR byte string");
  }
  return arrayToBase64(value);
}

function backupToCBOR(value: unknown): MJKKEYBackupCBOR {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError("backup must be a non-empty Base64-encoded backup blob");
  }

  let parsed: unknown;
  try {
    const jsonBytes = decodeBase64(value, "backup", undefined, 64 * 1024);
    const jsonText = new TextDecoder("utf-8", { fatal: true }).decode(jsonBytes);
    parsed = JSON.parse(jsonText);
  } catch (error) {
    throw new TypeError("backup is not a valid encoded mnemonic backup", {
      cause: error,
    });
  }

  const backup = asRecord(parsed, "backup");
  assertOnlyKeys(backup, "backup", [
    "id",
    "iv",
    "ciphertext",
    "publicKey",
    "fingerprint",
    "backupKdfVersion",
    "backupSaltVersion",
  ]);

  const id =
    backup.id === undefined
      ? undefined
      : decodeBase64(
          backup.id,
          "backup.id",
          MJKKEY_FINGERPRINT_BYTES,
          MJKKEY_FINGERPRINT_BYTES,
        );
  const backupKdfVersion = requiredInteger(
    backup.backupKdfVersion ?? 1,
    "backup.backupKdfVersion",
    1,
    2,
  );
  const backupSaltVersion =
    backup.backupSaltVersion === undefined
      ? undefined
      : requiredInteger(backup.backupSaltVersion, "backup.backupSaltVersion", 1, 2);

  const ciphertext = decodeBase64(
    backup.ciphertext,
    "backup.ciphertext",
    undefined,
    64 * 1024,
  );
  if (ciphertext.byteLength < 16) {
    throw new TypeError("backup.ciphertext must include an AES-GCM authentication tag");
  }

  return {
    ...(id ? { id } : {}),
    iv: decodeBase64(
      backup.iv,
      "backup.iv",
      MJKKEY_BACKUP_IV_BYTES,
      MJKKEY_BACKUP_IV_BYTES,
    ),
    ciphertext,
    publicKey: decodeBase64(
      backup.publicKey,
      "backup.publicKey",
      MJKKEY_X25519_PUBLIC_KEY_BYTES,
      MJKKEY_X25519_PUBLIC_KEY_BYTES,
    ),
    fingerprint: decodeBase64(
      backup.fingerprint,
      "backup.fingerprint",
      MJKKEY_FINGERPRINT_BYTES,
      MJKKEY_FINGERPRINT_BYTES,
    ),
    backupKdfVersion,
    ...(backupSaltVersion !== undefined ? { backupSaltVersion } : {}),
  };
}

function backupFromCBOR(value: unknown): string {
  const backup = asRecord(value, "backup");
  assertOnlyKeys(backup, "backup", [
    "id",
    "iv",
    "ciphertext",
    "publicKey",
    "fingerprint",
    "backupKdfVersion",
    "backupSaltVersion",
  ]);

  const id =
    backup.id === undefined
      ? undefined
      : encodeBase64(backup.id, "backup.id");
  if (
    !(backup.iv instanceof Uint8Array) ||
    backup.iv.byteLength !== MJKKEY_BACKUP_IV_BYTES
  ) {
    throw new TypeError("backup.iv must be a 12-byte CBOR byte string");
  }
  if (
    !(backup.ciphertext instanceof Uint8Array) ||
    backup.ciphertext.byteLength < 16 ||
    backup.ciphertext.byteLength > 64 * 1024
  ) {
    throw new TypeError("backup.ciphertext must be a bounded authenticated CBOR byte string");
  }
  if (
    !(backup.publicKey instanceof Uint8Array) ||
    backup.publicKey.byteLength !== MJKKEY_X25519_PUBLIC_KEY_BYTES
  ) {
    throw new TypeError("backup.publicKey must be a 32-byte CBOR byte string");
  }
  if (
    !(backup.fingerprint instanceof Uint8Array) ||
    backup.fingerprint.byteLength !== MJKKEY_FINGERPRINT_BYTES
  ) {
    throw new TypeError("backup.fingerprint must be a 32-byte CBOR byte string");
  }
  const json = {
    ...(id ? { id } : {}),
    iv: encodeBase64(backup.iv, "backup.iv"),
    ciphertext: encodeBase64(backup.ciphertext, "backup.ciphertext"),
    publicKey: encodeBase64(backup.publicKey, "backup.publicKey"),
    fingerprint: encodeBase64(backup.fingerprint, "backup.fingerprint"),
    backupKdfVersion: requiredInteger(
      backup.backupKdfVersion,
      "backup.backupKdfVersion",
      1,
      2,
    ),
    ...(backup.backupSaltVersion !== undefined
      ? {
          backupSaltVersion: requiredInteger(
            backup.backupSaltVersion,
            "backup.backupSaltVersion",
            1,
            2,
          ),
        }
      : {}),
  };

  return arrayToBase64(new TextEncoder().encode(JSON.stringify(json)));
}

function keyEntryToCBOR(value: unknown, index: number): MJKKEYKeyEntryCBOR {
  const label = "keys[" + index + "]";
  const entry = asRecord(value, label);
  assertOnlyKeys(entry, label, [
    "id",
    "publicKey",
    "encryptedSecretKey",
    "derivation",
    "createdAt",
  ]);

  const id = requiredString(
    entry.id,
    label + ".id",
    MAX_MJKKEY_KEY_ID_CHARS,
  );
  const publicKey = decodeBase64(
    entry.publicKey,
    label + ".publicKey",
    undefined,
    MAX_MJKKEY_PUBLIC_KEY_BYTES,
  );
  if (publicKey.byteLength === 0) {
    throw new TypeError(label + ".publicKey must not be empty");
  }

  let encryptedSecretKey: Uint8Array | undefined;
  if (entry.encryptedSecretKey !== undefined) {
    encryptedSecretKey = decodeBase64(
      entry.encryptedSecretKey,
      label + ".encryptedSecretKey",
      undefined,
      MAX_MJKKEY_ENCRYPTED_SECRET_BYTES,
    );
    // AES-GCM blob = 12-byte IV + ciphertext + 16-byte authentication tag.
    if (encryptedSecretKey.byteLength < 28) {
      throw new TypeError(label + ".encryptedSecretKey is too short");
    }
  }

  const derivation = asRecord(entry.derivation, label + ".derivation");
  assertOnlyKeys(derivation, label + ".derivation", [
    "scheme",
    "version",
    "info",
    "path",
    "note",
  ]);

  const result: MJKKEYKeyEntryCBOR = {
    id,
    publicKey,
    ...(encryptedSecretKey ? { encryptedSecretKey } : {}),
    derivation: {
      scheme: requiredString(
        derivation.scheme,
        label + ".derivation.scheme",
        256,
      ),
      version: requiredInteger(
        derivation.version,
        label + ".derivation.version",
        1,
      ),
      ...(derivation.info !== undefined
        ? { info: requiredString(derivation.info, label + ".derivation.info", 1024, true) }
        : {}),
      ...(derivation.path !== undefined
        ? { path: requiredString(derivation.path, label + ".derivation.path", 1024, true) }
        : {}),
      ...(derivation.note !== undefined
        ? { note: requiredString(derivation.note, label + ".derivation.note", 1024, true) }
        : {}),
    },
    ...(entry.createdAt !== undefined
      ? { createdAt: requiredString(entry.createdAt, label + ".createdAt", 64) }
      : {}),
  };
  return result;
}

function keyEntryFromCBOR(value: unknown, index: number): UnknownRecord {
  const label = "keys[" + index + "]";
  const entry = asRecord(value, label);
  assertOnlyKeys(entry, label, [
    "id",
    "publicKey",
    "encryptedSecretKey",
    "derivation",
    "createdAt",
  ]);

  const publicKey = entry.publicKey;
  if (
    !(publicKey instanceof Uint8Array) ||
    publicKey.byteLength === 0 ||
    publicKey.byteLength > MAX_MJKKEY_PUBLIC_KEY_BYTES
  ) {
    throw new TypeError(label + ".publicKey must be a bounded CBOR byte string");
  }

  let encryptedSecretKey: string | undefined;
  if (entry.encryptedSecretKey !== undefined) {
    if (
      !(entry.encryptedSecretKey instanceof Uint8Array) ||
      entry.encryptedSecretKey.byteLength < 28 ||
      entry.encryptedSecretKey.byteLength > MAX_MJKKEY_ENCRYPTED_SECRET_BYTES
    ) {
      throw new TypeError(label + ".encryptedSecretKey must be a valid CBOR byte string");
    }
    encryptedSecretKey = encodeBase64(
      entry.encryptedSecretKey,
      label + ".encryptedSecretKey",
    );
  }

  const derivation = asRecord(entry.derivation, label + ".derivation");
  assertOnlyKeys(derivation, label + ".derivation", [
    "scheme",
    "version",
    "info",
    "path",
    "note",
  ]);

  return {
    id: requiredString(entry.id, label + ".id", MAX_MJKKEY_KEY_ID_CHARS),
    publicKey: encodeBase64(publicKey, label + ".publicKey"),
    ...(encryptedSecretKey !== undefined ? { encryptedSecretKey } : {}),
    derivation: {
      scheme: requiredString(
        derivation.scheme,
        label + ".derivation.scheme",
        256,
      ),
      version: requiredInteger(
        derivation.version,
        label + ".derivation.version",
        1,
      ),
      ...(derivation.info !== undefined
        ? { info: requiredString(derivation.info, label + ".derivation.info", 1024, true) }
        : {}),
      ...(derivation.path !== undefined
        ? { path: requiredString(derivation.path, label + ".derivation.path", 1024, true) }
        : {}),
      ...(derivation.note !== undefined
        ? { note: requiredString(derivation.note, label + ".derivation.note", 1024, true) }
        : {}),
    },
    ...(entry.createdAt !== undefined
      ? { createdAt: requiredString(entry.createdAt, label + ".createdAt", 64) }
      : {}),
  };
}

/** Convert an existing MajikKey JSON snapshot into the MJKKEY CBOR-native map. */
export function majikKeyToMJKKEYCBOR(
  input: MajikKeyJSON,
): MJKKEYPayloadCBOR {
  const document = asRecord(input, "MajikKey JSON");
  assertOnlyKeys(document, "MajikKey JSON", [
    "id",
    "label",
    "publicKey",
    "fingerprint",
    "encryptedPrivateKey",
    "salt",
    "backup",
    "timestamp",
    "kdfVersion",
    "mnemonicLanguage",
    "keysVersion",
    "keys",
  ]);

  if (!Array.isArray(document.keys) || document.keys.length === 0) {
    throw new TypeError("MajikKey JSON must contain a non-empty key registry");
  }
  if (document.keys.length > MAX_MJKKEY_KEYS) {
    throw new TypeError("MajikKey contains too many key entries for MJKKEY");
  }

  const keys = document.keys.map(keyEntryToCBOR);
  const ids = new Set<string>();
  for (const key of keys) {
    if (ids.has(key.id)) throw new TypeError('Duplicate key entry "' + key.id + '"');
    ids.add(key.id);
  }

  const x25519 = keys.find((key) => key.id === "classic:x25519");
  if (!x25519) {
    throw new TypeError("MJKKEY requires a classic:x25519 key entry");
  }
  if (x25519.publicKey.byteLength !== MJKKEY_X25519_PUBLIC_KEY_BYTES) {
    throw new TypeError("classic:x25519 public key must contain exactly 32 bytes");
  }

  if (document.publicKey !== undefined) {
    const publicKey = decodeBase64(
      document.publicKey,
      "publicKey",
      MJKKEY_X25519_PUBLIC_KEY_BYTES,
      MJKKEY_X25519_PUBLIC_KEY_BYTES,
    );
    if (publicKey.some((byte, index) => byte !== x25519.publicKey[index])) {
      throw new TypeError("publicKey does not match the classic:x25519 registry entry");
    }
  }
  if (document.encryptedPrivateKey !== undefined && x25519.encryptedSecretKey) {
    const encrypted = decodeBase64(
      document.encryptedPrivateKey,
      "encryptedPrivateKey",
      undefined,
      MAX_MJKKEY_ENCRYPTED_SECRET_BYTES,
    );
    if (
      encrypted.byteLength !== x25519.encryptedSecretKey.byteLength ||
      encrypted.some((byte, index) => byte !== x25519.encryptedSecretKey![index])
    ) {
      throw new TypeError(
        "encryptedPrivateKey does not match the classic:x25519 registry entry",
      );
    }
  }

  const id = decodeBase64(
    document.id,
    "id",
    MJKKEY_FINGERPRINT_BYTES,
    MJKKEY_FINGERPRINT_BYTES,
  );
  const fingerprint = decodeBase64(
    document.fingerprint,
    "fingerprint",
    MJKKEY_FINGERPRINT_BYTES,
    MJKKEY_FINGERPRINT_BYTES,
  );
  const salt = decodeBase64(
    document.salt,
    "salt",
    MJKKEY_SALT_BYTES,
    MJKKEY_SALT_BYTES,
  );
  const backup = backupToCBOR(document.backup);
  if (
    backup.fingerprint.some((byte, index) => byte !== fingerprint[index]) ||
    backup.publicKey.some((byte, index) => byte !== x25519.publicKey[index])
  ) {
    throw new TypeError("Mnemonic backup does not match the MajikKey identity");
  }

  const kdfVersion = requiredInteger(document.kdfVersion, "kdfVersion", 1, 2);
  const keysVersion = requiredInteger(document.keysVersion, "keysVersion", 1, 1);

  return {
    version: MJKKEY_PAYLOAD_VERSION,
    id,
    fingerprint,
    label: requiredString(document.label, "label", 256, true),
    salt,
    backup,
    timestamp: requiredString(document.timestamp, "timestamp", 64),
    kdfVersion,
    mnemonicLanguage: requiredString(
      document.mnemonicLanguage,
      "mnemonicLanguage",
      16,
    ),
    keysVersion,
    keys,
  };
}

/** Convert a decoded MJKKEY CBOR map back into the existing MajikKey JSON model. */
export function majikKeyFromMJKKEYCBOR(input: unknown): MajikKeyJSON {
  const payload = asRecord(input, "MJKKEY payload");
  assertOnlyKeys(payload, "MJKKEY payload", [
    "version",
    "id",
    "fingerprint",
    "label",
    "salt",
    "backup",
    "timestamp",
    "kdfVersion",
    "mnemonicLanguage",
    "keysVersion",
    "keys",
  ]);

  if (payload.version !== MJKKEY_PAYLOAD_VERSION) {
    throw new TypeError("Unsupported MJKKEY payload version");
  }
  if (!Array.isArray(payload.keys) || payload.keys.length === 0) {
    throw new TypeError("MJKKEY payload must contain a non-empty key registry");
  }
  if (payload.keys.length > MAX_MJKKEY_KEYS) {
    throw new TypeError("MJKKEY payload contains too many key entries");
  }

  const keys = payload.keys.map(keyEntryFromCBOR);
  const ids = new Set<string>();
  for (const key of keys) {
    const id = key.id as string;
    if (ids.has(id)) throw new TypeError('Duplicate key entry "' + id + '"');
    ids.add(id);
  }

  const x25519 = keys.find((key) => key.id === "classic:x25519");
  if (!x25519) {
    throw new TypeError("MJKKEY requires a classic:x25519 key entry");
  }
  const x25519Public = base64ToUint8Array(x25519.publicKey as string);
  if (x25519Public.byteLength !== MJKKEY_X25519_PUBLIC_KEY_BYTES) {
    throw new TypeError("classic:x25519 public key must contain exactly 32 bytes");
  }

  const fingerprintBytes = payload.fingerprint;
  if (
    !(fingerprintBytes instanceof Uint8Array) ||
    fingerprintBytes.byteLength !== MJKKEY_FINGERPRINT_BYTES
  ) {
    throw new TypeError("fingerprint must be a 32-byte CBOR byte string");
  }
  const idBytes = payload.id;
  if (!(idBytes instanceof Uint8Array) || idBytes.byteLength !== MJKKEY_FINGERPRINT_BYTES) {
    throw new TypeError("id must be a 32-byte CBOR byte string");
  }
  const salt = payload.salt;
  if (!(salt instanceof Uint8Array) || salt.byteLength !== MJKKEY_SALT_BYTES) {
    throw new TypeError("salt must be a 32-byte CBOR byte string");
  }

  const backup = asRecord(payload.backup, "backup");
  const backupFingerprint = backup.fingerprint;
  const backupPublic = backup.publicKey;
  if (
    !(backupFingerprint instanceof Uint8Array) ||
    backupFingerprint.byteLength !== MJKKEY_FINGERPRINT_BYTES ||
    backupFingerprint.some((byte, index) => byte !== fingerprintBytes[index])
  ) {
    throw new TypeError("backup fingerprint does not match MJKKEY fingerprint");
  }
  if (
    !(backupPublic instanceof Uint8Array) ||
    backupPublic.byteLength !== MJKKEY_X25519_PUBLIC_KEY_BYTES ||
    backupPublic.some((byte, index) => byte !== x25519Public[index])
  ) {
    throw new TypeError("backup public key does not match the classic:x25519 key");
  }

  const backupJSON = backupFromCBOR(backup);
  const x25519Encrypted = x25519.encryptedSecretKey;

  return {
    id: encodeBase64(idBytes, "id"),
    label: requiredString(payload.label, "label", 256, true),
    publicKey: encodeBase64(x25519Public, "publicKey"),
    fingerprint: encodeBase64(fingerprintBytes, "fingerprint"),
    // This legacy projection is ignored when the registry keys field exists.
    encryptedPrivateKey:
      typeof x25519Encrypted === "string" ? x25519Encrypted : "",
    salt: encodeBase64(salt, "salt"),
    backup: backupJSON,
    timestamp: requiredString(payload.timestamp, "timestamp", 64),
    kdfVersion: requiredInteger(payload.kdfVersion, "kdfVersion", 1, 2),
    mnemonicLanguage: requiredString(
      payload.mnemonicLanguage,
      "mnemonicLanguage",
      16,
    ) as MajikKeyJSON["mnemonicLanguage"],
    keysVersion: requiredInteger(payload.keysVersion, "keysVersion", 1, 1),
    keys: keys as unknown as MajikKeyJSON["keys"],
  };
}
