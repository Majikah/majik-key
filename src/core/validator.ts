/* -------------------------------
 * Validators
 * ------------------------------- */

import { MajikKeyError } from "./error.js";
import { MajikKeyJSON } from "./types.js";

const MAX_MNEMONIC_CHARS = 4096;
const MAX_PASSPHRASE_CHARS = 4096;
const MAX_LABEL_CHARS = 256;
const VALID_MNEMONIC_WORD_COUNTS = new Set([12, 15, 18, 21, 24]);

/** Shared input and serialized-boundary checks used by the public account API. */
export class MajikKeyValidator {
  /** Validate that a mnemonic is a non-empty BIP-39-sized word sequence.
   * @throws {MajikKeyError} If the input is empty, oversized, or has an invalid word count.
   */
  static validateMnemonic(mnemonic: string): void {
    if (!mnemonic || typeof mnemonic !== "string") {
      throw new MajikKeyError("Mnemonic must be a non-empty string");
    }

    if (mnemonic.length > MAX_MNEMONIC_CHARS) {
      throw new MajikKeyError("Mnemonic exceeds the maximum input length");
    }

    const trimmed = mnemonic.trim();
    if (!trimmed) {
      throw new MajikKeyError("Mnemonic cannot be empty or whitespace");
    }
    const words = trimmed.split(/\s+/);
    if (!VALID_MNEMONIC_WORD_COUNTS.has(words.length)) {
      throw new MajikKeyError(
        "Mnemonic must contain 12, 15, 18, 21 or 24 words",
      );
    }
  }

  /** Validate a vault passphrase without changing or normalizing its contents.
   * @param passphrase Candidate passphrase.
   * @param fieldName Field label used in error messages.
   * @throws {MajikKeyError} If the value is empty, whitespace-only, or oversized.
   */
  static validatePassphrase(
    passphrase: string,
    fieldName = "Passphrase",
  ): void {
    if (!passphrase || typeof passphrase !== "string") {
      throw new MajikKeyError(`${fieldName} must be a non-empty string`);
    }

    if (passphrase.length > MAX_PASSPHRASE_CHARS) {
      throw new MajikKeyError(`${fieldName} exceeds the maximum input length`);
    }
    if (!passphrase.trim()) {
      throw new MajikKeyError(`${fieldName} cannot be empty or whitespace`);
    }
  }

  /** Validate an optional human-readable account label.
   * @throws {MajikKeyError} If the label is not a string or exceeds 256 characters.
   */
  static validateLabel(label: string | undefined): void {
    if (label !== undefined && typeof label !== "string") {
      throw new MajikKeyError("Label must be a string if provided");
    }
    if (label !== undefined && label.length > MAX_LABEL_CHARS) {
      throw new MajikKeyError("Label exceeds the 256-character limit");
    }
  }

  /** Validate a bounded, non-empty account identifier string.
   * @throws {MajikKeyError} If the id is empty, whitespace-only, or oversized.
   */
  static validateId(id: string): void {
    if (!id || typeof id !== "string") {
      throw new MajikKeyError("ID must be a non-empty string");
    }

    if (!id.trim()) {
      throw new MajikKeyError("ID cannot be empty or whitespace");
    }
    if (id.length > 256) {
      throw new MajikKeyError("ID exceeds the 256-character limit");
    }
  }

  /**
   * Inspect account objects without invoking attacker-controlled getters.
   * Registry entries are bounded here before KeyStore decodes their material.
   */
  static validateObjectBoundary(json: unknown): Record<string, unknown> {
    const inspect = (value: unknown, label: string): PropertyDescriptorMap => {
      if (
        typeof value !== "object" ||
        value === null ||
        Array.isArray(value) ||
        (Object.getPrototypeOf(value) !== Object.prototype &&
          Object.getPrototypeOf(value) !== null)
      ) {
        throw new MajikKeyError(`Invalid JSON: ${label} must be a plain object`);
      }

      const descriptors = Object.getOwnPropertyDescriptors(value);
      for (const key of Reflect.ownKeys(descriptors)) {
        if (typeof key !== "string") {
          throw new MajikKeyError(`Invalid JSON: ${label} contains a symbol property`);
        }
        const descriptor = descriptors[key];
        if (!descriptor || !("value" in descriptor)) {
          throw new MajikKeyError(
            `Invalid JSON: ${label}.${key} must be a data property, not an accessor`,
          );
        }
      }
      return descriptors;
    };

    let descriptors: PropertyDescriptorMap;
    try {
      descriptors = inspect(json, "account");
    } catch (error) {
      if (error instanceof MajikKeyError) throw error;
      throw new MajikKeyError("Invalid JSON: account object cannot be inspected safely", error);
    }

    const stringLimits: Record<string, number> = {
      id: 256,
      label: 256,
      publicKey: 256 * 1024,
      fingerprint: 256,
      encryptedPrivateKey: 256 * 1024,
      salt: 256,
      backup: 64 * 1024,
      timestamp: 64,
      mnemonicLanguage: 32,
    };

    for (const [field, maxLength] of Object.entries(stringLimits)) {
      const value = descriptors[field]?.value;
      if (value !== undefined && (
        typeof value !== "string" ||
        (value.length === 0 && field !== "label") ||
        value.length > maxLength
      )) {
        throw new MajikKeyError(
          `Invalid JSON: "${field}" must be a non-empty string within its size limit`,
        );
      }
    }

    const keys = descriptors.keys?.value;
    if (keys !== undefined) {
      if (
        !Array.isArray(keys) ||
        Object.getPrototypeOf(keys) !== Array.prototype ||
        keys.length > 64
      ) {
        throw new MajikKeyError('Invalid JSON: "keys" must contain no more than 64 entries');
      }
      for (let i = 0; i < keys.length; i++) {
        const element = Object.getOwnPropertyDescriptor(keys, String(i));
        if (!element || !("value" in element)) {
          throw new MajikKeyError("Invalid JSON: key registry must be a dense data array");
        }
        const entryDescriptors = inspect(element.value, `keys[${i}]`);
        const id = entryDescriptors.id?.value;
        const publicKey = entryDescriptors.publicKey?.value;
        const encrypted = entryDescriptors.encryptedSecretKey?.value;
        if (
          typeof id !== "string" || id.length === 0 || id.length > 128 ||
          typeof publicKey !== "string" || publicKey.length === 0 || publicKey.length > 64 * 1024 ||
          (encrypted !== undefined &&
            (typeof encrypted !== "string" || encrypted.length === 0 || encrypted.length > 64 * 1024))
        ) {
          throw new MajikKeyError(`Invalid JSON: keys[${i}] has invalid or oversized key material`);
        }

        const derivation = entryDescriptors.derivation?.value;
        const derivationDescriptors = inspect(derivation, `keys[${i}].derivation`);
        const scheme = derivationDescriptors.scheme?.value;
        const version = derivationDescriptors.version?.value;
        if (
          typeof scheme !== "string" ||
          scheme.length === 0 ||
          scheme.length > 128 ||
          typeof version !== "number" ||
          !Number.isSafeInteger(version) ||
          version < 1
        ) {
          throw new MajikKeyError(`Invalid JSON: keys[${i}] has invalid derivation metadata`);
        }
        for (const field of ["info", "path", "note"]) {
          const value = derivationDescriptors[field]?.value;
          if (value !== undefined &&
            (typeof value !== "string" || value.length > 1024)) {
            throw new MajikKeyError(
              `Invalid JSON: keys[${i}].derivation.${field} exceeds its size limit`,
            );
          }
        }
        const createdAt = entryDescriptors.createdAt?.value;
        if (createdAt !== undefined &&
          (typeof createdAt !== "string" || createdAt.length > 64)) {
          throw new MajikKeyError(`Invalid JSON: keys[${i}].createdAt exceeds its size limit`);
        }
      }
    }

    return json as Record<string, unknown>;
  }

  /** Validate a legacy flat account JSON object after safe boundary inspection.
   * @returns The validated legacy account shape.
   * @throws {MajikKeyError} If a required field or value is invalid.
   */
  static validateJSON(json: unknown): MajikKeyJSON {
    const obj = this.validateObjectBoundary(json);

    for (const field of [
      "id",
      "publicKey",
      "fingerprint",
      "encryptedPrivateKey",
      "salt",
      "backup",
      "timestamp",
    ] as const) {
      if (typeof obj[field] !== "string" || !obj[field]) {
        throw new MajikKeyError(
          `Invalid JSON: missing or invalid '${field}' field`,
        );
      }
    }

    if (obj.label !== undefined && typeof obj.label !== "string") {
      throw new MajikKeyError(
        "Invalid JSON: 'label' must be a string if provided",
      );
    }

    return obj as unknown as MajikKeyJSON;
  }

  /** Throw an ordinary `Error` when a condition is not truthy.
   * @param condition Value to assert.
   * @param message Error message.
   */
  static assert(condition: unknown, message: string): asserts condition {
    if (!condition) throw new Error(message);
  }

  /** Assert that a value is a non-empty, non-whitespace string.
   * @param value Value to validate.
   * @param field Field name included in the error message.
   */
  static assertString(value: unknown, field: string): asserts value is string {
    this.assert(
      typeof value === "string" && value.trim().length > 0,
      `${field} must be a non-empty string`,
    );
  }
}

Object.freeze(MajikKeyValidator);
Object.freeze(MajikKeyValidator.prototype);
