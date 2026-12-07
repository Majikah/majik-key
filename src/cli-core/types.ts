/**
 * src/cli-core/types.ts
 *
 * CLI intent types. src/cli.ts parses argv into these shapes and the
 * operation layer translates them into MajikKey calls.
 */

export interface CliResult {
  ok: boolean;
  command: string;
  message: string;

  [key: string]: unknown;
}

/** Where a secret (passphrase) may come from besides the interactive prompt. */
export interface PassphraseSourceOptions {
  /** Read the passphrase from the first line of stdin. */
  passphraseStdin: boolean;
}

/** Shared by every command that writes a file. */
export interface WriteOptions {
  /** Output file, or output directory. Defaults to the current directory. */
  output?: string;
  /** Allow replacing an existing file. */
  overwrite: boolean;
}

/** Shared by commands that can emit a Majik Key JSON file. */
export interface SaveFormatOptions {
  /** Save raw, UNENCRYPTED private keys instead of the passphrase-encrypted JSON. */
  dangerous: boolean;
  iUnderstandTheRisk: boolean;
  /** Skip the typed confirmation for --dangerous (required when non-interactive). */
  yes: boolean;
  /** Omit the pre-registry flat fields from normal JSON. */
  registryOnly: boolean;
}

/** Shared flag controlling machine-readable JSON output. */
export interface JsonOption {
  json: boolean;
}

/** Common options for creating a new account from a phrase or generated entropy. */
export interface NewKeyOptions
  extends WriteOptions,
    SaveFormatOptions,
    PassphraseSourceOptions,
    JsonOption {
  label?: string;
  language?: string;
  /** Extra keypairs on top of the core four. Raw CSV items, e.g. ["btc", "web3:eth"]. */
  keys: string[];
  /**
   * Also write the mnemonic as plaintext MnemonicJSON.
   * `true` = default file name in the output directory, string = explicit path.
   */
  mnemonicOut?: boolean | string;
}

/** Options parsed for the `generate` CLI command. */
export interface GenerateCliOptions extends NewKeyOptions {
  /** Mnemonic length in words: 12 or 24. */
  size: number;
  /** Skip the "type back 3 words" write-it-down check. */
  skipConfirm: boolean;
}

/** Options parsed for the `create` command, which uses a caller-supplied recovery phrase. */
export interface CreateCliOptions extends NewKeyOptions {
  /** Plain-text mnemonic file or MnemonicJSON file. Otherwise: env var, then hidden prompt. */
  mnemonicFile?: string;
}

/** Options parsed for importing and re-encrypting a mnemonic backup. */
export interface ImportCliOptions extends NewKeyOptions {
  /** Mnemonic backup: .json, .png or .zip. */
  backup: string;
}

/** Options parsed for the non-secret account `info` command. */
export interface InfoCliOptions extends JsonOption {
  input: string;
}

/** Options parsed for listing account keys or the algorithms supported by this version. */
export interface KeysCliOptions extends JsonOption {
  input?: string;
  supported: boolean;
  full: boolean;
}

/** Options parsed for checking an existing account passphrase. */
export interface VerifyCliOptions extends PassphraseSourceOptions, JsonOption {
  input: string;
}

/** Options parsed for reading or updating an account label. */
export interface LabelCliOptions extends WriteOptions, JsonOption {
  input: string;
  /** When omitted, the current label is reported and nothing is written. */
  label?: string;
}

/** Options parsed for re-encrypting an account under a replacement passphrase. */
export interface PassphraseCliOptions extends WriteOptions, JsonOption {
  input: string;
}

/** Options parsed for migrating a legacy PBKDF2 account to Argon2id. */
export interface MigrateCliOptions
  extends WriteOptions,
    PassphraseSourceOptions,
    JsonOption {
  input: string;
}

/** Options parsed for adding deterministically derived keys to an existing account. */
export interface AddKeysCliOptions extends WriteOptions, JsonOption {
  input: string;
  keys: string[];
  mnemonicFile?: string;
}

/** Output formats supported by the CLI recovery-backup command. */
export type BackupFormat = "json" | "png" | "zip";

/** Options parsed for exporting a mnemonic recovery backup. */
export interface BackupCliOptions extends WriteOptions, JsonOption {
  input: string;
  format: BackupFormat;
  mnemonicFile?: string;
}

/** Options parsed for exporting account JSON, public contact JSON, or stdout data. */
export interface ExportCliOptions
  extends WriteOptions,
    SaveFormatOptions,
    PassphraseSourceOptions,
    JsonOption {
  input: string;
  /** Export the PUBLIC contact JSON instead of the key file. */
  contact: boolean;
  /** Print to stdout instead of writing a file. */
  stdout: boolean;
}
