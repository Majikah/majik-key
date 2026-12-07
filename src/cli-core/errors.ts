/**
 * src/cli-core/errors.ts
 *
 * Error types for the Majik Key CLI. Operations throw; the command wrapper in
 * src/cli.ts is the only place that turns an error into output + exit code.
 *
 * Exit codes:
 *   0   success
 *   1   operation failed (wrong passphrase, bad file, ...)
 *   2   usage error (bad flag combination, invalid value)
 *   130 cancelled by the user (Ctrl-C at a prompt)
 */

/** Error carrying the CLI process exit status alongside a user-facing message. */
export class CliError extends Error {
  /** Exit status returned by the CLI entry point. */
  readonly exitCode: number;

  /** @param message User-facing error message.
   * @param exitCode Process exit status (defaults to 1 for command failure).
   */
  constructor(message: string, exitCode = 1) {
    super(message);
    this.name = "CliError";
    this.exitCode = exitCode;
  }
}

/** CLI argument or option error; uses exit status 2. */
export class UsageError extends CliError {
  /** @param message Explanation of the invalid command usage. */
  constructor(message: string) {
    super(message, 2);
    this.name = "UsageError";
  }
}

/** Convert any thrown value into a stable displayable error message. */
export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
