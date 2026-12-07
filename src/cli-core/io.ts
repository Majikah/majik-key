/**
 * src/cli-core/io.ts
 *
 * Node.js filesystem + stdin helpers for the Majik Key CLI.
 *
 * Every file this CLI writes can contain key material, so writes are created
 * with owner-only permissions (0600) and never replace an existing file unless
 * the caller explicitly opts in.
 */

import { mkdir, open, rename, stat, rm } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { basename, dirname, extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

import { CliError } from "./errors.js";

/** Maximum size accepted for a file or binary account input by CLI readers (32 MiB). */
export const MAX_CLI_INPUT_BYTES = 32 * 1024 * 1024;
const MAX_STDIN_LINE_BYTES = 16 * 1024;

/** Resolve a CLI-supplied path relative to the process working directory. */
export function resolveCliPath(path: string): string {
  return resolve(process.cwd(), path);
}

export async function pathExists(path: string): Promise<boolean> {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
}

export async function isDirectory(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isDirectory();
  } catch {
    return false;
  }
}

export async function readBytes(
  path: string,
  maxBytes = MAX_CLI_INPUT_BYTES,
): Promise<Uint8Array> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0 || maxBytes > MAX_CLI_INPUT_BYTES) {
    throw new CliError("Invalid file input size limit");
  }
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(path, "r");
    const info = await handle.stat();
    if (!info.isFile()) {
      throw new CliError(`Cannot read "${path}": expected a regular file`);
    }
    if (!Number.isSafeInteger(info.size) || info.size < 0 || info.size > maxBytes) {
      throw new CliError(
        `Cannot read "${path}": file exceeds the ${maxBytes}-byte input limit`,
      );
    }

    // Read no more than the size observed by fstat. A file that grows while
    // being read cannot make this operation allocate beyond the fixed cap.
    const data = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < info.size) {
      const result = await handle.read(data, offset, info.size - offset, offset);
      if (result.bytesRead === 0) break;
      offset += result.bytesRead;
    }
    return new Uint8Array(data.subarray(0, offset));
  } catch (error) {
    if (error instanceof CliError) throw error;
    throw new CliError(
      `Cannot read "${path}": ${
        (error as NodeJS.ErrnoException).code === "ENOENT"
          ? "file not found"
          : error instanceof Error
            ? error.message
            : String(error)
      }`,
    );
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

export async function readText(
  path: string,
  maxBytes = MAX_CLI_INPUT_BYTES,
): Promise<string> {
  return new TextDecoder("utf-8").decode(await readBytes(path, maxBytes));
}

export async function readJsonFile<T = unknown>(
  path: string,
  maxBytes = MAX_CLI_INPUT_BYTES,
): Promise<T> {
  const text = await readText(path, maxBytes);

  try {
    return JSON.parse(text) as T;
  } catch (error) {
    throw new CliError(
      `Invalid JSON in "${path}": ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
}

/**
 * Write a file with owner-only permissions.
 *
 * - `overwrite: false` uses exclusive creation, so an existing file is never
 *   touched (and there is no check-then-write race).
 * - `overwrite: true` writes a sibling temp file and renames it into place, so
 *   a crash mid-write cannot leave a truncated key file behind.
 */
export async function writeSecureFile(
  path: string,
  data: string | Uint8Array,
  overwrite: boolean,
): Promise<void> {
  await mkdir(dirname(path), { recursive: true });

  if (!overwrite) {
    let handle: Awaited<ReturnType<typeof open>> | undefined;
    let created = false;
    try {
      // O_EXCL prevents replacing an existing file or following a symlink.
      handle = await open(path, "wx", 0o600);
      created = true;
      await handle.writeFile(data);
      await handle.sync();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") {
        throw new CliError(
          `Output already exists: "${path}". Use --overwrite to replace it.`,
        );
      }
      if (created) await rm(path, { force: true }).catch(() => undefined);
      throw error;
    } finally {
      await handle?.close().catch(() => undefined);
    }
    return;
  }

  // A cryptographically random sibling name plus exclusive open prevents a
  // pre-created symlink/temp-file from redirecting sensitive output.
  const temp = resolve(dirname(path), `.${basename(path)}.${randomUUID()}.tmp`);
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    handle = await open(temp, "wx", 0o600);
    await handle.writeFile(data);
    await handle.sync();
    await handle.close();
    handle = undefined;
    await rename(temp, path);
  } catch (error) {
    await handle?.close().catch(() => undefined);
    await rm(temp, { force: true }).catch(() => undefined);
    throw error;
  }
}

export async function writeJsonSecure(
  path: string,
  value: unknown,
  overwrite: boolean,
): Promise<void> {
  await writeSecureFile(path, JSON.stringify(value, null, 2) + "\n", overwrite);
}

/**
 * Turn `--output` into a concrete file path.
 *
 *  - not provided                    → <cwd>/<defaultName>
 *  - existing directory, or ends "/" → <that dir>/<defaultName>
 *  - anything else                   → treated as a file path
 *                                      (".json" appended if it has no extension)
 */
export async function resolveOutputPath(
  output: string | undefined,
  defaultName: string,
): Promise<string> {
  if (!output) {
    return resolve(process.cwd(), defaultName);
  }

  const resolved = resolveCliPath(output);
  const endsWithSeparator = output.endsWith("/") || output.endsWith(sep);

  if (endsWithSeparator || (await isDirectory(resolved))) {
    return resolve(resolved, defaultName);
  }

  return extname(resolved) === "" ? `${resolved}.json` : resolved;
}

/** Filesystem-safe fragment: letters, digits, dash, underscore. */
export function slugify(value: string, max = 40): string {
  return value
    .normalize("NFKD")
    .replace(/[^A-Za-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, max);
}

/** Short filename-safe piece of a base64 fingerprint. */
export function shortFingerprint(fingerprint: string, length = 8): string {
  return fingerprint.replace(/[^A-Za-z0-9]/g, "").slice(0, length);
}

/**
 * Read the first line of stdin. Used by `--passphrase-stdin` so a passphrase
 * can be piped in without touching shell history or the process list.
 */
export async function readStdinLine(): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    const newline = buffer.indexOf(0x0a);
    const linePart = newline >= 0 ? buffer.subarray(0, newline) : buffer;
    total += linePart.length;

    if (total > MAX_STDIN_LINE_BYTES) {
      throw new CliError(
        `Standard input line exceeds the ${MAX_STDIN_LINE_BYTES}-byte limit.`,
      );
    }

    if (linePart.length > 0) chunks.push(linePart);
    if (newline >= 0) break;
  }

  // Concatenate only once; never repeatedly copy an attacker-controlled stream.
  return Buffer.concat(chunks, total).toString("utf8").replace(/\r$/, "");
}

export async function getPackageVersion(): Promise<string> {
  /**
   * dist/cli-core/io.js  →  ../../package.json  (package root)
   * src/cli-core/io.ts   →  ../../package.json  (same, when run from source)
   */
  const packageJsonPath = resolve(
    dirname(fileURLToPath(import.meta.url)),
    "../../package.json",
  );

  try {
    const packageJson = await readJsonFile<{ version?: string }>(
      packageJsonPath,
    );
    return packageJson.version ?? "unknown";
  } catch {
    return "unknown";
  }
}

/** Return the final path component for concise CLI display. */
export function fileLabel(path: string): string {
  return basename(path);
}
