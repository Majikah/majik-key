import { describe, expect, it } from "vitest";
import { MajikKeyValidator } from "../../src/core/validator.js";

describe("account JSON boundary validation", () => {
  it("preserves the supported empty-label account representation", () => {
    expect(() =>
      MajikKeyValidator.validateObjectBoundary({
        id: "account-id",
        label: "",
        publicKey: "cHVibGlj",
        fingerprint: "fingerprint",
        encryptedPrivateKey: "ZW5jcnlwdGVk",
        salt: "c2FsdA==",
        backup: "ZW5jcnlwdGVkLWJhY2t1cA==",
        timestamp: "2026-12-07T00:00:00.000Z",
        mnemonicLanguage: "en",
      }),
    ).not.toThrow();
  });

  it("still enforces bounded non-empty account identity fields", () => {
    expect(() =>
      MajikKeyValidator.validateObjectBoundary({
        id: "",
        label: "",
      }),
    ).toThrow(/id/i);
  });
});
