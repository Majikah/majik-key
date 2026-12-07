import { MnemonicJSON } from "../types.js";
import { InvalidBackupJSONError } from "./error.js";

/**
 * Single source of truth for "is this a structurally valid
 * MnemonicJSON". Called by `create`, `fromJSON`, `fromPNG` (post-decode),
 * and `fromZIP` — never reimplemented at any entry point (DRY validation:
 * one validator, many callers).
 *
 * Throws InvalidBackupJSONError with a specific reason on failure;
 * narrows `input` to MnemonicJSON on success.
 */
const VALID_SEED_WORD_COUNTS = new Set([12, 15, 18, 21, 24]);
// MnemonicJSON.id carries the encrypted recovery-backup blob, not an account fingerprint.
const MAX_BACKUP_ID_CHARS = 64 * 1024;
const MAX_BACKUP_WORD_CHARS = 64;
const MAX_BACKUP_PHRASE_CHARS = 1024;
const MAX_BACKUP_LANGUAGE_CHARS = 32;

/**
 * Validate only bounded, plain data. This validator intentionally does not
 * perform BIP-39 checksum validation; the account constructor does that when
 * the phrase is used to derive keys.
 */
export function validateMnemonicJSONShape(
  input: unknown,
): asserts input is MnemonicJSON {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new InvalidBackupJSONError("payload is not a plain object");
  }

  let descriptors: PropertyDescriptorMap;
  try {
    const prototype = Object.getPrototypeOf(input);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new InvalidBackupJSONError("payload must be a plain data object");
    }
    descriptors = Object.getOwnPropertyDescriptors(input);
  } catch (error) {
    if (error instanceof InvalidBackupJSONError) throw error;
    throw new InvalidBackupJSONError("payload cannot be inspected safely");
  }

  const read = (name: string): unknown => {
    const descriptor = descriptors[name];
    if (descriptor && !("value" in descriptor)) {
      throw new InvalidBackupJSONError(`"${name}" must be a data property, not an accessor`);
    }
    return descriptor?.value;
  };

  const id = read("id");
  if (
    typeof id !== "string" ||
    id.trim().length === 0 ||
    id.length > MAX_BACKUP_ID_CHARS
  ) {
    throw new InvalidBackupJSONError("`id` must be a non-empty string within the size limit");
  }

  const seed = read("seed");
  if (
    !Array.isArray(seed) ||
    Object.getPrototypeOf(seed) !== Array.prototype ||
    !VALID_SEED_WORD_COUNTS.has(seed.length)
  ) {
    throw new InvalidBackupJSONError(
      "`seed` must contain 12, 15, 18, 21 or 24 words",
    );
  }

  for (let i = 0; i < seed.length; i++) {
    const word = Object.getOwnPropertyDescriptor(seed, String(i));
    if (
      !word ||
      !("value" in word) ||
      typeof word.value !== "string" ||
      word.value.trim().length === 0 ||
      word.value.length > MAX_BACKUP_WORD_CHARS ||
      /\s/.test(word.value)
    ) {
      throw new InvalidBackupJSONError(
        "`seed` must be a dense array of bounded, non-empty words",
      );
    }
  }

  const phrase = read("phrase");
  if (
    phrase !== undefined &&
    (typeof phrase !== "string" || phrase.length > MAX_BACKUP_PHRASE_CHARS)
  ) {
    throw new InvalidBackupJSONError("`phrase` must be a bounded string when present");
  }

  const language = read("language");
  if (
    language !== undefined &&
    (typeof language !== "string" ||
      language.length === 0 ||
      language.length > MAX_BACKUP_LANGUAGE_CHARS)
  ) {
    throw new InvalidBackupJSONError("`language` must be a bounded string when present");
  }

  const version = read("version");
  if (
    version !== undefined &&
    (!Number.isSafeInteger(version) || (version as number) < 1)
  ) {
    throw new InvalidBackupJSONError("`version` must be a positive safe integer when present");
  }
}
