/* -------------------------------
 * Errors
 * ------------------------------- */

/** Typed error raised for invalid Majik Key inputs, state transitions, or cryptographic operations. */
export class MajikKeyError extends Error {
  cause?: unknown;
  /**
   * @param message Human-readable failure reason.
   * @param cause Optional underlying error retained for diagnostics.
   */
  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "MajikKeyError";
    this.cause = cause;
  }
}
