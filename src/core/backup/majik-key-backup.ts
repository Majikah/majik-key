import type { MnemonicLanguage } from "../crypto/wordlist.js";

import { validateMnemonicJSONShape } from "./validator.js";
import {
  InvalidBackupJSONError,
  InvalidBackupPNGError,
  InvalidBackupZipError,
  BackupIntegrityMismatchError,
} from "./error.js";
import {
  getJSZip,
  getMajikBytes,
  looksLikePNG,
  toSafeFileName,
  buildReadmeText,
} from "./utils.js";
import { MnemonicJSON } from "../types.js";
import {
  BACKUP_FORMAT_VERSION,
  CreateBackupParams,
  ToZipOptions,
} from "./types.js";
import { base64ToUtf8, utf8ToBase64 } from "../utils.js";

const BACKUP_JSON_FILENAME = "backup.json";
const BACKUP_PNG_FILENAME = "backup.png";
const README_FILENAME = "IMPORTANT README.txt";

const MAX_BACKUP_JSON_BYTES = 128 * 1024;
const MAX_BACKUP_PNG_BYTES = 8 * 1024 * 1024;
const MAX_BACKUP_ZIP_BYTES = 16 * 1024 * 1024;
const MAX_ZIP_ENTRIES = 32;
const MAX_ZIP_ENTRY_BYTES = 8 * 1024 * 1024;
const MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES = 16 * 1024 * 1024;
const MAX_ZIP_COMPRESSION_RATIO = 100;

function snapshotBackup(input: MnemonicJSON): Readonly<MnemonicJSON> {
  const snapshot: MnemonicJSON = {
    id: input.id,
    seed: [...input.seed],
    phrase: input.phrase,
    language: input.language,
    version: input.version,
  };
  Object.freeze(snapshot.seed);
  return Object.freeze(snapshot);
}

function inputByteLength(input: File | Blob | Uint8Array): number {
  return input instanceof Uint8Array ? input.byteLength : input.size;
}

/** Validate ZIP end-of-central-directory metadata before JSZip creates entries. */
function validateZipDirectory(bytes: Uint8Array): void {
  if (bytes.length < 22) {
    throw new InvalidBackupZipError("archive is truncated");
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const minSearch = Math.max(0, bytes.length - 22 - 0xffff);
  let eocd = -1;

  for (let offset = bytes.length - 22; offset >= minSearch; offset--) {
    if (view.getUint32(offset, true) === 0x06054b50) {
      const commentLength = view.getUint16(offset + 20, true);
      if (offset + 22 + commentLength === bytes.length) {
        eocd = offset;
        break;
      }
    }
  }
  if (eocd < 0) {
    throw new InvalidBackupZipError("archive has no valid end-of-central-directory record");
  }

  const diskNumber = view.getUint16(eocd + 4, true);
  const centralDisk = view.getUint16(eocd + 6, true);
  const diskEntries = view.getUint16(eocd + 8, true);
  const entryCount = view.getUint16(eocd + 10, true);
  const centralSize = view.getUint32(eocd + 12, true);
  const centralOffset = view.getUint32(eocd + 16, true);

  if (
    diskNumber !== 0 ||
    centralDisk !== 0 ||
    diskEntries !== entryCount ||
    entryCount === 0xffff ||
    centralSize === 0xffffffff ||
    centralOffset === 0xffffffff
  ) {
    throw new InvalidBackupZipError("multi-disk and ZIP64 archives are not supported");
  }
  if (entryCount > MAX_ZIP_ENTRIES) {
    throw new InvalidBackupZipError(`archive exceeds the ${MAX_ZIP_ENTRIES}-entry limit`);
  }
  if (
    centralOffset + centralSize > eocd ||
    centralOffset + centralSize < centralOffset
  ) {
    throw new InvalidBackupZipError("archive central directory is out of bounds");
  }

  let offset = centralOffset;
  const centralEnd = centralOffset + centralSize;
  let totalUncompressed = 0;
  const names = new Set<string>();

  for (let i = 0; i < entryCount; i++) {
    if (offset + 46 > centralEnd || view.getUint32(offset, true) !== 0x02014b50) {
      throw new InvalidBackupZipError("archive contains a malformed central-directory entry");
    }
    const flags = view.getUint16(offset + 8, true);
    const compressed = view.getUint32(offset + 20, true);
    const uncompressed = view.getUint32(offset + 24, true);
    const nameLength = view.getUint16(offset + 28, true);
    const extraLength = view.getUint16(offset + 30, true);
    const commentLength = view.getUint16(offset + 32, true);
    const next = offset + 46 + nameLength + extraLength + commentLength;

    if (
      next > centralEnd ||
      nameLength === 0 ||
      nameLength > 1024 ||
      compressed === 0xffffffff ||
      uncompressed === 0xffffffff ||
      (flags & 0x0001) !== 0
    ) {
      throw new InvalidBackupZipError("archive contains an unsupported or oversized entry");
    }

    const nameBytes = bytes.subarray(offset + 46, offset + 46 + nameLength);
    let name: string;
    try {
      name = new TextDecoder("utf-8", { fatal: true }).decode(nameBytes);
    } catch {
      throw new InvalidBackupZipError("archive contains an invalid UTF-8 entry name");
    }
    if (names.has(name)) {
      throw new InvalidBackupZipError("archive contains duplicate entry names");
    }
    names.add(name);

    if (
      uncompressed > MAX_ZIP_ENTRY_BYTES ||
      totalUncompressed + uncompressed > MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES ||
      (uncompressed > 0 &&
        (compressed === 0 || uncompressed / compressed > MAX_ZIP_COMPRESSION_RATIO))
    ) {
      throw new InvalidBackupZipError("archive exceeds its decompressed-size or compression-ratio limit");
    }
    totalUncompressed += uncompressed;
    offset = next;
  }

  if (offset !== centralEnd) {
    throw new InvalidBackupZipError("archive central-directory size does not match its entries");
  }
}

/**
 * A validated Majik Key backup payload, and the single place that knows
 * how to read/write it as JSON, a MajikByte PNG, or a .zip archive
 * containing both plus a README.
 *
 * Every construction path (create, fromJSON, fromPNG, fromZIP) funnels
 * through the same shape validator, so there is exactly one definition
 * of "valid backup" anywhere in the app.
 */
function extractZipEntryBounded(
  entry: any,
  maxBytes: number,
): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    if (typeof entry.internalStream !== "function") {
      reject(new InvalidBackupZipError("ZIP reader does not support bounded streaming"));
      return;
    }

    const worker = entry.internalStream("uint8array");
    const chunks: Uint8Array[] = [];
    let total = 0;
    let settled = false;

    const discard = () => {
      for (const chunk of chunks) chunk.fill(0);
      chunks.length = 0;
    };

    worker.on("data", (chunk: Uint8Array) => {
      if (settled) return;
      total += chunk.byteLength;
      if (total > maxBytes) {
        settled = true;
        worker.pause();
        chunk.fill(0);
        discard();
        reject(
          new InvalidBackupZipError(
            `decompressed archive data exceeds the ${maxBytes}-byte safety limit`,
          ),
        );
        return;
      }
      chunks.push(new Uint8Array(chunk));
    });
    worker.on("error", (error: unknown) => {
      if (settled) return;
      settled = true;
      discard();
      reject(
        new InvalidBackupZipError(
          `could not decompress archive entry (${error instanceof Error ? error.message : String(error)})`,
        ),
      );
    });
    worker.on("end", () => {
      if (settled) return;
      settled = true;
      const output = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        output.set(chunk, offset);
        offset += chunk.length;
      }
      discard();
      resolve(output);
    });
    worker.resume();
  });
}

/**
 * Validated in-memory backup document with JSON, PNG, and ZIP serializers.
 * The `seed` and `seedPhrase` accessors expose the plaintext recovery phrase;
 * treat this instance and every export as a credential-bearing secret.
 */
export class MajikKeyBackup {
  private constructor(private readonly data: Readonly<MnemonicJSON>) {}

  // ────────────────────────────────────────────────────────────────
  // Static constructors
  // ────────────────────────────────────────────────────────────────

  /** Builds a fresh backup from a newly generated seed. Pure — no I/O. */
  static create(params: CreateBackupParams): MajikKeyBackup {
    let seedArray: string[];
    if (Array.isArray(params.seed)) {
      seedArray = params.seed;
    } else if (typeof params.seed === "string") {
      if (params.seed.length > MAX_BACKUP_JSON_BYTES) {
        throw new InvalidBackupJSONError("recovery phrase exceeds the backup input size limit");
      }
      seedArray = params.seed.trim().split(/\s+/);
    } else {
      throw new InvalidBackupJSONError("recovery phrase must be a string or word array");
    }

    const json: MnemonicJSON = {
      id: params.id,
      seed: seedArray,
      language: params.language,
      phrase: params.phrase,
      version: BACKUP_FORMAT_VERSION,
    };

    validateMnemonicJSONShape(json);
    return new MajikKeyBackup(snapshotBackup(json));
  }

  /** Validates and wraps an already-parsed JSON payload (e.g. a bare .json file the user dropped, no zip/PNG involved). */
  static fromJSON(input: unknown): MajikKeyBackup {
    validateMnemonicJSONShape(input);
    return new MajikKeyBackup(snapshotBackup(input));
  }

  /** Decodes a MajikByte PNG backup and validates the embedded payload. */
  static async fromPNG(file: File | Blob): Promise<MajikKeyBackup> {
    if (file.size > MAX_BACKUP_PNG_BYTES) {
      throw new InvalidBackupPNGError(
        `PNG backup exceeds the ${MAX_BACKUP_PNG_BYTES}-byte input limit`,
      );
    }
    const { MajikBytes } = await getMajikBytes();

    const check = await MajikBytes.isValidPNG(file);
    if (!check?.isValid) {
      throw new InvalidBackupPNGError("not a recognized MajikByte PNG");
    }

    let decoded: unknown;
    try {
      const mbyte = await MajikBytes.fromPNG(file);
      const base64 = mbyte.toStringValue();
      if (typeof base64 !== "string" || base64.length > Math.ceil(MAX_BACKUP_JSON_BYTES * 4 / 3) + 8) {
        throw new Error("embedded backup payload exceeds the size limit");
      }
      const json = base64ToUtf8(base64);
      if (json.length > MAX_BACKUP_JSON_BYTES) {
        throw new Error("embedded backup JSON exceeds the size limit");
      }
      decoded = JSON.parse(json);
    } catch (err) {
      throw new InvalidBackupPNGError(
        `could not decode embedded payload (${(err as Error)?.message ?? err})`,
      );
    }

    validateMnemonicJSONShape(decoded);
    return new MajikKeyBackup(snapshotBackup(decoded));
  }

  /**
   * Parses a `.zip` backup archive. Walks every file entry — JSZip
   * already flattens nested folders into full relative paths in
   * `archive.files`, so no manual recursion is needed even for a zip
   * re-created one folder level deeper than expected.
   *
   * Classification is by magic bytes, not filename/extension, so a
   * renamed or oddly-cased file is still found.
   *
   * PNG wins when both a valid PNG and a valid JSON backup are present
   * (harder to tamper with — carries the MajikByte integrity check).
   * Falls back to JSON only if no valid PNG is found anywhere in the
   * archive. If both are present but describe different accounts,
   * that's a real integrity problem and is surfaced as one, not
   * silently resolved by picking a winner.
   */
  static async fromZIP(
    file: File | Blob | Uint8Array,
  ): Promise<MajikKeyBackup> {
    const inputSize = inputByteLength(file);
    if (inputSize <= 0 || inputSize > MAX_BACKUP_ZIP_BYTES) {
      throw new InvalidBackupZipError(
        `ZIP backup must be non-empty and no larger than ${MAX_BACKUP_ZIP_BYTES} bytes`,
      );
    }

    const archiveBytes =
      file instanceof Uint8Array ? new Uint8Array(file) : new Uint8Array(await file.arrayBuffer());
    let archive: any;
    try {
      validateZipDirectory(archiveBytes);
      const JSZip = await getJSZip();
      try {
        archive = await JSZip.loadAsync(archiveBytes);
      } catch (err) {
        throw new InvalidBackupZipError(
          `could not open archive (${(err as Error)?.message ?? err})`,
        );
      }

      let pngResult: MajikKeyBackup | null = null;
      let pngError: unknown = null;
      let jsonResult: MajikKeyBackup | null = null;
      let actualUncompressedBytes = 0;

      for (const relativePath of Object.keys(archive.files)) {
        const entry = archive.files[relativePath];
        if (entry.dir) continue;

        const remainingBudget =
          MAX_ZIP_TOTAL_UNCOMPRESSED_BYTES - actualUncompressedBytes;
        const entryBudget = Math.min(MAX_ZIP_ENTRY_BYTES, remainingBudget);
        if (entryBudget <= 0) {
          throw new InvalidBackupZipError(
            "archive exceeds the aggregate decompressed-size limit",
          );
        }
        const bytes: Uint8Array = await extractZipEntryBounded(entry, entryBudget);
        actualUncompressedBytes += bytes.length;
        try {
          if (!pngResult && looksLikePNG(bytes)) {
            try {
              const blob = new Blob([bytes as BlobPart], { type: "image/png" });
              pngResult = await MajikKeyBackup.fromPNG(blob);
            } catch (err) {
              pngError = pngError ?? err;
            }
            continue;
          }

          // Backups are tiny JSON documents. Do not parse arbitrary or
          // oversized archive members as JSON.
          if (!jsonResult && bytes.length <= MAX_BACKUP_JSON_BYTES) {
            let first = 0;
            while (first < bytes.length && (bytes[first] === 0x20 || bytes[first] === 0x09 || bytes[first] === 0x0a || bytes[first] === 0x0d)) first++;
            if (bytes[first] === 0x7b) {
              try {
                const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
                jsonResult = MajikKeyBackup.fromJSON(JSON.parse(text));
              } catch {
                // Non-backup JSON entries are ignored; the archive is rejected
                // below unless a valid PNG or JSON backup is present.
              }
            }
          }
        } finally {
          // Each decompressed entry may contain the plaintext recovery phrase.
          bytes.fill(0);
        }
      }

      if (pngResult && jsonResult) {
        const idsMatch = pngResult.id === jsonResult.id;
        const seedsMatch = pngResult.seed.join(" ") === jsonResult.seed.join(" ");

        if (!idsMatch || !seedsMatch) {
          throw new BackupIntegrityMismatchError(
            "the PNG and JSON backups inside this archive do not describe the same account",
          );
        }
      }

      if (pngResult) return pngResult;
      if (jsonResult) return jsonResult;

      const reason = pngError
        ? `a PNG-shaped file was found but is invalid (${(pngError as Error)?.message ?? pngError})`
        : "no valid backup.png or backup.json found inside the archive";
      throw new InvalidBackupZipError(reason);
    } finally {
      // The compressed ZIP bytes may themselves contain plaintext backup data.
      archiveBytes.fill(0);
    }
  }

  // ────────────────────────────────────────────────────────────────
  // Instance accessors
  // ────────────────────────────────────────────────────────────────

  /** Return a detached JSON-compatible backup document.
   * **Sensitive:** includes the plaintext mnemonic word array.
   */
  toJSON(): MnemonicJSON {
    return { ...this.data, seed: [...this.data.seed] };
  }

  /** Encrypted mnemonic-verification backup blob used as the import identifier. */
  get id(): string {
    return this.data.id;
  }

  /** Return a defensive copy of the plaintext BIP-39 mnemonic words. */
  get seed(): string[] {
    return [...this.data.seed];
  }

  /** Return the plaintext BIP-39 mnemonic as a space-separated phrase. */
  get seedPhrase(): string {
    return this.data.seed.join(" ");
  }

  /** BIP-39 wordlist language recorded in the backup, when present. */
  get language(): MnemonicLanguage | undefined {
    return this.data.language;
  }

  /** Backup schema version; undefined represents the legacy unversioned form. */
  get formatVersion(): number | undefined {
    return this.data.version;
  }

  // ────────────────────────────────────────────────────────────────
  // Instance serializers
  // ────────────────────────────────────────────────────────────────

  /**
   * Encode the backup as a MajikBytes PNG image.
   * Requires the optional `@majikah/majik-bytes` peer dependency.
   * @returns A PNG `Blob` containing the serialized backup.
   * @throws {Error} If the optional package cannot be resolved or PNG encoding fails.
   */
  async toPNG(): Promise<Blob> {
    const { MajikBytes } = await getMajikBytes();
    const base64 = utf8ToBase64(JSON.stringify(this.toJSON()));
    const mbyte = await MajikBytes.create(base64);
    return mbyte.toPNG();
  }

  /**
   * Create a ZIP archive containing the backup JSON, PNG representation, and recovery notes.
   * Requires the optional `jszip` and `@majikah/majik-bytes` peer dependencies.
   * @param _opts Reserved for future archive options.
   * @returns A compressed ZIP `Blob`.
   * @throws {Error} If an optional package cannot be resolved or archive serialization fails.
   */
  async toZIP(_opts: ToZipOptions = {}): Promise<Blob> {
    const JSZip = await getJSZip();

    const json = this.toJSON();
    const pngBlob = await this.toPNG();
    const pngBuffer = await pngBlob.arrayBuffer();

    const zip = new JSZip();
    zip.file(BACKUP_JSON_FILENAME, JSON.stringify(json));
    zip.file(BACKUP_PNG_FILENAME, pngBuffer, { binary: true });
    zip.file(README_FILENAME, buildReadmeText(new Date()));

    return zip.generateAsync({
      type: "blob",
      compression: "DEFLATE",
      compressionOptions: { level: 9 },
    });
  }

  /** Convenience for callers building a native `save()` dialog default path. */
  suggestedFileName(label?: string): string {
    return toSafeFileName(
      `${label ?? "Majik Key"} - ${this.data.id} - SEED KEY - ${new Date().toISOString()}`,
    );
  }
}

// Freeze static methods (e.g., MajikKey.create, MajikKey.fromJSON)
Object.freeze(MajikKeyBackup);

// Freeze instance methods (e.g., this.lock, this.unlock)
Object.freeze(MajikKeyBackup.prototype);
