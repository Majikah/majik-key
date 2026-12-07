/** Typed errors raised while validating, reading, or writing mnemonic backups. */
export class MajikKeyBackupError extends Error {
  /** @param message Specific reason the backup operation failed. */
  constructor(message: string) {
    super(message);
    this.name = this.constructor.name;
  }
}

/** An optional peer dependency required by the requested backup feature is unavailable. */
export class MissingOptionalDependencyError extends MajikKeyBackupError {
  /**
   * @param pkg Missing package name.
   * @param feature Backup operation that requires the package.
   */
  constructor(pkg: string, feature: string) {
    super(
      `"${pkg}" is required to ${feature}. Install it with \`npm install ${pkg}\`.`,
    );
  }
}

/** A JSON payload (bare or decoded from a PNG/ZIP archive) failed schema validation. */
export class InvalidBackupJSONError extends MajikKeyBackupError {
  /** @param reason Specific JSON validation failure. */
  constructor(reason: string) {
    super(`Invalid backup JSON: ${reason}`);
  }
}

/** A PNG is not a valid MajikBytes image or does not contain a valid backup payload. */
export class InvalidBackupPNGError extends MajikKeyBackupError {
  /** @param reason Specific PNG parsing or validation failure. */
  constructor(reason: string) {
    super(`Invalid backup PNG: ${reason}`);
  }
}

/** A ZIP archive does not contain a valid backup PNG or JSON payload. */
export class InvalidBackupZipError extends MajikKeyBackupError {
  /** @param reason Specific archive validation failure. */
  constructor(reason: string) {
    super(`Invalid backup archive: ${reason}`);
  }
}

/** A ZIP contains valid PNG and JSON backups that identify different accounts. */
export class BackupIntegrityMismatchError extends MajikKeyBackupError {
  /** @param details Description of the conflicting backup payloads. */
  constructor(details: string) {
    super(`Backup archive contains conflicting payloads: ${details}`);
  }
}
