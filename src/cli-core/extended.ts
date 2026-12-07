/**
 * Additional CLI workflows for the MJKKEY container, standalone keypairs,
 * account validation/status, and an in-memory interactive session.
 *
 * Private-key exports are always treated as dangerous plaintext operations.
 */
import { createInterface } from "node:readline";
import type { Interface } from "node:readline";
import { basename, extname } from "node:path";

import { MajikKey } from "../majik-key.js";
import { MajikKeypair } from "../core/keys/keypair-handle.js";
import { MAX_KEYPAIR_CBOR_BYTES } from "../core/keys/keypair-cbor.js";
import type { KeyId } from "../core/keys/key-id.js";
import { KEY_ALGORITHMS } from "../core/keys/registry.js";

import { CliError, UsageError, errorMessage } from "./errors.js";
import {
  readBytes,
  resolveCliPath,
  resolveOutputPath,
  shortFingerprint,
  writeJsonSecure,
  writeSecureFile,
} from "./io.js";
import {
  defaultKeyFileName,
  describeKey,
  loadKeyFile,
  lockKey,
  parseKeyIds,
  unlockKey,
} from "./key.js";
import {
  ENV_PASSPHRASE,
  getPassphrase,
  isInteractive,
  readHidden,
} from "./prompt.js";
import { readMnemonicInput } from "./operations.js";

interface OutputOptions {
  output?: string;
  overwrite: boolean;
  json: boolean;
}
interface AccountExportOptions extends OutputOptions {
  input: string;
  stdout: boolean;
  format: "mjkkey";
  contact: boolean;
  dangerous: boolean;
}
interface AccountRestoreOptions extends OutputOptions {
  input: string;
  format: "json" | "mjkkey";
}
interface KeypairFileOptions {
  input: string;
  format?: "json" | "cbor";
}
interface KeypairExportOptions extends OutputOptions {
  input: string;
  id: string;
  format: "json" | "base64" | "cbor";
  stdout: boolean;
  passphraseStdin: boolean;
  iUnderstandTheRisk: boolean;
  yes: boolean;
}
interface KeypairImportOptions extends OutputOptions {
  input: string;
  keypair: string;
  format?: "json" | "cbor";
  mnemonicFile?: string;
  passphraseStdin: boolean;
}

function hasMJKKEYMagic(bytes: Uint8Array): boolean {
  return bytes.length >= 6 &&
    bytes[0] === 0x4d && bytes[1] === 0x4a && bytes[2] === 0x4b &&
    bytes[3] === 0x4b && bytes[4] === 0x45 && bytes[5] === 0x59;
}

function accountFormatName(key: MajikKey, format: "json" | "mjkkey"): string {
  return defaultKeyFileName(key, false).replace(
    /\.json$/i,
    format === "mjkkey" ? ".mjkkey" : ".json",
  );
}

export async function runAccountExport(
  options: AccountExportOptions,
): Promise<import("./types.js").CliResult> {
  if (options.json && options.stdout) {
    throw new UsageError("--json cannot be combined with --stdout.");
  }
  if (options.output && options.stdout) {
    throw new UsageError("--output cannot be combined with --stdout.");
  }
  if (options.contact || options.dangerous) {
    throw new UsageError("--format mjkkey cannot be combined with --contact or --dangerous.");
  }
  const loaded = await loadKeyFile(options.input);
  try {
    if (loaded.dangerous) {
      throw new UsageError(
        "MJKKEY export requires a passphrase-encrypted account file; dangerous JSON contains plaintext private keys.",
      );
    }
    const bytes = loaded.key.toMJKKEYBytes();
    const file = options.stdout
      ? undefined
      : await resolveOutputPath(options.output, accountFormatName(loaded.key, "mjkkey"));
    if (options.stdout) {
      process.stdout.write(Buffer.from(bytes));
    } else {
      await writeSecureFile(file!, bytes, options.overwrite);
    }
    return {
      ok: true,
      command: "export",
      message: options.stdout ? "Exported MJKKEY container to stdout." : "Exported MJKKEY account.",
      format: "application/vnd.majikah.mjkkey",
      file,
      fingerprint: loaded.key.fingerprint,
      locked: loaded.key.isLocked,
    };
  } finally {
    lockKey(loaded.key);
  }
}

export async function runAccountRestore(
  options: AccountRestoreOptions,
): Promise<import("./types.js").CliResult> {
  const inputPath = resolveCliPath(options.input);
  const bytes = await readBytes(inputPath);
  if (!hasMJKKEYMagic(bytes)) {
    bytes.fill(0);
    throw new UsageError(
      "The supplied file is not an MJKKEY container. Use import for mnemonic JSON/PNG/ZIP backups.",
    );
  }
  let key: MajikKey | undefined;
  try {
    key = await MajikKey.fromMJKKEY(bytes);
    const file = await resolveOutputPath(options.output, accountFormatName(key, options.format));
    if (options.format === "mjkkey") {
      await writeSecureFile(file, key.toMJKKEYBytes(), options.overwrite);
    } else {
      await writeJsonSecure(file, key.toJSON(), options.overwrite);
      lockKey(key);
    }
    return {
      ok: true,
      command: "import",
      message: "Restored MJKKEY account. The imported account remains locked.",
      file,
      format: options.format,
      fingerprint: key.fingerprint,
      locked: true,
    };
  } catch (error) {
    if (error instanceof CliError || error instanceof UsageError) throw error;
    throw new CliError("Failed to restore MJKKEY account: " + errorMessage(error));
  } finally {
    if (key) lockKey(key);
    bytes.fill(0);
  }
}

export async function runValidateAccount(
  input: string,
): Promise<import("./types.js").CliResult> {
  const loaded = await loadKeyFile(input);
  try {
    return {
      ok: true,
      command: "validate",
      message: "Majik Key account structure is valid.",
      file: loaded.path,
      format: extname(loaded.path).toLowerCase() === ".mjkkey" ? "mjkkey" : "json",
      fingerprint: loaded.key.fingerprint,
      coreComplete: loaded.key.isCoreComplete,
      locked: loaded.key.isLocked,
      containsRawPrivateKeys: loaded.dangerous || undefined,
    };
  } finally {
    lockKey(loaded.key);
  }
}

export async function runStatus(
  input: string,
): Promise<import("./types.js").CliResult> {
  const loaded = await loadKeyFile(input);
  try {
    const wasUnlocked = loaded.key.isUnlocked;
    return {
      ok: true,
      command: "status",
      message: wasUnlocked ? "Account is currently unlocked in this process." : "Account is locked.",
      file: loaded.path,
      fingerprint: loaded.key.fingerprint,
      locked: !wasUnlocked,
      kdf: loaded.key.isArgon2id ? "argon2id" : "pbkdf2",
      coreComplete: loaded.key.isCoreComplete,
      keys: loaded.key.availableKeys(),
      containsRawPrivateKeys: loaded.dangerous || undefined,
    };
  } finally {
    lockKey(loaded.key);
  }
}

async function parseKeypairFile(options: KeypairFileOptions): Promise<MajikKeypair> {
  const path = resolveCliPath(options.input);
  const format = options.format ??
    (extname(path).toLowerCase() === ".cbor" ? "cbor" : "json");
  const maxBytes = format === "cbor" ? MAX_KEYPAIR_CBOR_BYTES : 1024 * 1024;
  const bytes = await readBytes(path, maxBytes);
  try {
    if (format === "cbor") return MajikKeypair.fromCBOR(bytes);
    return MajikKeypair.fromJSON(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } finally {
    bytes.fill(0);
  }
}

function describeKeypair(pair: MajikKeypair): Record<string, unknown> {
  const privateKey = pair.private;
  const details = {
    id: pair.id,
    algorithm: pair.algorithm,
    family: pair.family,
    purpose: pair.purpose,
    status: pair.status,
    publicKeyBytes: pair.public.length,
    privateKeyBytes: privateKey.length,
    validated: true,
  };
  privateKey.fill(0);
  return details;
}

export async function runKeypairInspect(
  options: KeypairFileOptions,
): Promise<import("./types.js").CliResult> {
  const pair = await parseKeypairFile(options);
  try {
    return {
      ok: true,
      command: "keypair inspect",
      message: "Standalone keypair parsed and validated.",
      ...describeKeypair(pair),
    };
  } finally {
    try { pair.private.fill(0); } catch { /* Best-effort secret cleanup. */ }
  }
}

export async function runKeypairValidate(
  options: KeypairFileOptions,
): Promise<import("./types.js").CliResult> {
  const pair = await parseKeypairFile(options);
  try {
    return {
      ok: true,
      command: "keypair validate",
      message: "Standalone keypair is structurally valid and its public/private material matches.",
      ...describeKeypair(pair),
    };
  } finally {
    try { pair.private.fill(0); } catch { /* Best-effort secret cleanup. */ }
  }
}

async function confirmPrivateKeyExport(
  fingerprint: string,
  acknowledged: boolean,
  yes: boolean,
): Promise<void> {
  if (!acknowledged) {
    throw new UsageError(
      "Standalone keypair exports contain PLAINTEXT private keys. Add --i-understand-the-risk to acknowledge this.",
    );
  }
  if (yes) return;
  if (!isInteractive()) {
    throw new UsageError(
      "Keypair export needs interactive confirmation or --yes for non-interactive use.",
    );
  }
  const suffix = fingerprint.slice(-8);
  process.stderr.write(
    "\nWARNING: this export contains an unencrypted private key.\n" +
    "Anyone who obtains it can use that keypair.\n" +
    "Fingerprint: " + fingerprint + "\n",
  );
  const typed = await readHidden(
    "Type the last 8 fingerprint characters (" + suffix + ") to confirm: ",
  );
  if (typed.trim() !== suffix) {
    throw new CliError("Confirmation did not match; no keypair was exported.");
  }
}

export async function runKeypairExport(
  options: KeypairExportOptions,
): Promise<import("./types.js").CliResult> {
  if (options.json && options.stdout) {
    throw new UsageError("--json cannot be combined with --stdout.");
  }
  if (options.output && options.stdout) {
    throw new UsageError("--output cannot be combined with --stdout.");
  }
  const loaded = await loadKeyFile(options.input);
  try {
    const id = parseKeyIds([options.id])[0] as KeyId | undefined;
    if (!id) throw new UsageError("Provide a supported keypair identifier.");
    const definition = KEY_ALGORITHMS[id];
    if (!definition || definition.kind !== "stored") {
      throw new UsageError(
        "Only independently stored keypairs can be exported. Derived views cannot be exported as standalone keypairs.",
      );
    }
    if (!loaded.key.hasKey(id)) {
      throw new UsageError("The account does not contain " + id + ".");
    }
    if (!loaded.key.isUnlocked) {
      await unlockKey(loaded.key, {
        stdin: options.passphraseStdin,
        envVar: ENV_PASSPHRASE,
      });
    }
    await confirmPrivateKeyExport(
      loaded.key.fingerprint,
      options.iUnderstandTheRisk,
      options.yes,
    );

    const pair = loaded.key.getKeypair(id);
    try {
      let data: string | Uint8Array;
      let extension: string;
      if (options.format === "cbor") {
        data = pair.toCBOR();
        extension = ".cbor";
      } else if (options.format === "base64") {
        data = JSON.stringify(pair.toJSONBase64(), null, 2) + "\n";
        extension = ".json";
      } else {
        data = JSON.stringify(pair.toJSON(), null, 2) + "\n";
        extension = ".json";
      }
      const defaultName =
        "majik-keypair-" + id.replace(/[^a-z0-9]+/gi, "-") + "-" +
        shortFingerprint(loaded.key.fingerprint) + extension;
      const file = options.stdout
        ? undefined
        : await resolveOutputPath(options.output, defaultName);
      if (options.stdout) {
        process.stdout.write(typeof data === "string" ? data : Buffer.from(data));
      } else {
        await writeSecureFile(file!, data, options.overwrite);
      }
      return {
        ok: true,
        command: "keypair export",
        message: options.stdout ? "Exported standalone keypair to stdout." : "Exported standalone keypair.",
        id,
        format: options.format,
        file,
        fingerprint: loaded.key.fingerprint,
        warning: "The export contains plaintext private key material. Protect it as a secret.",
      };
    } finally {
      try { pair.private.fill(0); } catch { /* Account lock below clears the store. */ }
    }
  } finally {
    lockKey(loaded.key);
  }
}

async function persistAccount(
  loaded: Awaited<ReturnType<typeof loadKeyFile>>,
  options: OutputOptions,
): Promise<string> {
  const target = options.output
    ? await resolveOutputPath(options.output, basename(loaded.path))
    : loaded.path;
  const overwrite = options.overwrite || target === loaded.path;
  if (extname(target).toLowerCase() === ".mjkkey") {
    await writeSecureFile(target, loaded.key.toMJKKEYBytes(), overwrite);
  } else {
    await writeJsonSecure(target, loaded.key.toJSON(), overwrite);
  }
  return target;
}

export async function runKeypairImport(
  options: KeypairImportOptions,
): Promise<import("./types.js").CliResult> {
  const loaded = await loadKeyFile(options.input);
  let pair: MajikKeypair | undefined;
  try {
    if (loaded.dangerous) {
      throw new UsageError(
        "Import keypairs into a passphrase-encrypted account, not a dangerous plaintext export.",
      );
    }
    pair = await parseKeypairFile({
      input: options.keypair,
      format: options.format,
    });
    const { mnemonic } = await readMnemonicInput(options.mnemonicFile);
    const passphrase = await getPassphrase({
      stdin: options.passphraseStdin,
      envVar: ENV_PASSPHRASE,
    });
    if (!(await loaded.key.verify(passphrase))) {
      throw new CliError("Incorrect destination account passphrase.");
    }
    const migrated = !loaded.key.isArgon2id;
    if (migrated) await loaded.key.migrate(passphrase);
    const id = await loaded.key.addKeypair(pair, mnemonic, passphrase);
    const file = await persistAccount(loaded, options);
    return {
      ok: true,
      command: "keypair import",
      message: "Imported standalone keypair into the account.",
      id,
      file,
      migratedToArgon2id: migrated || undefined,
      locked: true,
    };
  } catch (error) {
    if (error instanceof CliError || error instanceof UsageError) throw error;
    throw new CliError("Failed to import standalone keypair: " + errorMessage(error));
  } finally {
    if (pair) {
      try { pair.private.fill(0); } catch { /* Best-effort imported key cleanup. */ }
    }
    lockKey(loaded.key);
  }
}

function createSessionReadline(): Interface {
  const rl = createInterface({
    input: process.stdin,
    output: process.stdout,
    terminal: true,
  });
  rl.on("SIGINT", () => {
    process.stdout.write("\n");
    rl.close();
  });
  return rl;
}

function askSession(rl: Interface): Promise<string> {
  return new Promise((resolve) => {
    let answered = false;
    rl.question("majik-key> ", (answer) => {
      answered = true;
      resolve(answer);
    });
    rl.once("close", () => {
      if (!answered) resolve("");
    });
  });
}

function sessionTokens(line: string): string[] {
  return (line.match(/"(?:[^"\\]|\\.)*"|'[^']*'|[^\s]+/g) ?? []).map((token) =>
    token.replace(/^["']|["']$/g, ""),
  );
}

export async function runSession(
  input: string,
): Promise<import("./types.js").CliResult> {
  if (!isInteractive() || !process.stdout.isTTY) {
    throw new UsageError("The session command requires an interactive terminal.");
  }
  const loaded = await loadKeyFile(input);
  if (loaded.dangerous) {
    lockKey(loaded.key);
    throw new UsageError("Interactive sessions require a passphrase-encrypted JSON or MJKKEY account, not dangerous plaintext JSON.");
  }
  lockKey(loaded.key);
  let rl: Interface | undefined = createSessionReadline();
  process.stdout.write(
    "\nMajik Key session — " + loaded.key.fingerprint + "\n" +
    "Type help for commands. The account is locked automatically when the session ends.\n\n",
  );

  try {
    let running = true;
    while (running && rl) {
      const line = await askSession(rl);
      const [command, ...args] = sessionTokens(line.trim());
      if (!command) break;
      try {
        switch (command.toLowerCase()) {
          case "help":
            process.stdout.write("Commands: status, unlock, lock, info, keys, export <path> [json|mjkkey], exit\n");
            break;
          case "status":
            process.stdout.write(JSON.stringify({
              fingerprint: loaded.key.fingerprint,
              locked: loaded.key.isLocked,
              kdf: loaded.key.isArgon2id ? "argon2id" : "pbkdf2",
              keys: loaded.key.availableKeys(),
            }, null, 2) + "\n");
            break;
          case "unlock":
            if (!loaded.key.isLocked) {
              process.stdout.write("Account is already unlocked.\n");
              break;
            }
            rl.close();
            rl = undefined;
            try {
              await unlockKey(loaded.key, { envVar: ENV_PASSPHRASE });
              process.stdout.write("Account unlocked in this session.\n");
            } finally {
              rl = createSessionReadline();
            }
            break;
          case "lock":
            loaded.key.lock();
            process.stdout.write("Account locked; in-memory secret buffers were cleared.\n");
            break;
          case "info":
            process.stdout.write(JSON.stringify(describeKey(loaded.key), null, 2) + "\n");
            break;
          case "keys":
            process.stdout.write(JSON.stringify(loaded.key.listKeys(), null, 2) + "\n");
            break;
          case "export": {
            if (!args[0]) {
              process.stdout.write("Usage: export <path> [json|mjkkey]\n");
              break;
            }
            const format = (args[1] ?? "mjkkey").toLowerCase();
            const target = resolveCliPath(args[0]);
            if (format === "json") {
              await writeJsonSecure(target, loaded.key.toJSON(), false);
            } else if (format === "mjkkey") {
              await writeSecureFile(target, loaded.key.toMJKKEYBytes(), false);
            } else {
              throw new UsageError("Session export format must be json or mjkkey.");
            }
            process.stdout.write("Exported " + format + " account to " + target + ".\n");
            break;
          }
          case "exit":
          case "quit":
            running = false;
            break;
          default:
            process.stdout.write("Unknown command. Type help for available commands.\n");
        }
      } catch (error) {
        process.stderr.write((error instanceof Error ? error.message : String(error)) + "\n");
      }
    }
    return {
      ok: true,
      command: "session",
      message: "Session ended. Account locked and in-memory private key material cleared.",
      fingerprint: loaded.key.fingerprint,
      locked: true,
    };
  } finally {
    rl?.close();
    lockKey(loaded.key);
  }
}
