import { describe, expect, it } from "vitest";
import { toSafeFileName } from "../../src/core/backup/utils";

describe("toSafeFileName", () => {
  it("replaces every Windows-reserved filename character", () => {
    expect(toSafeFileName('< > : " / \\ | ? *')).toBe("- - - - - - - - -");
  });

  it("replaces C0 control characters before whitespace normalization", () => {
    const controls = Array.from({ length: 0x20 }, (_, index) =>
      String.fromCharCode(index),
    ).join("");

    expect(toSafeFileName(controls)).toBe("-".repeat(0x20));
    expect(toSafeFileName("line\tbreak\nnext")).toBe("line-break-next");
  });

  it("collapses and trims ECMAScript whitespace", () => {
    expect(toSafeFileName("  \u00a0Alpha\u2003\u3000Beta\u2028 ")).toBe(
      "Alpha Beta",
    );
  });

  it("removes trailing periods and spaces, including spaces before periods", () => {
    expect(toSafeFileName("backup...   ")).toBe("backup");
    expect(toSafeFileName("backup . . ")).toBe("backup");
    expect(toSafeFileName("...")).toBe("");
  });

  it("preserves safe characters and non-trailing periods", () => {
    expect(toSafeFileName(".backup.v1.json")).toBe(".backup.v1.json");
    expect(toSafeFileName("Majik Key - account_01")).toBe(
      "Majik Key - account_01",
    );
  });

  it("handles long attacker-controlled whitespace and trailing-dot runs linearly", () => {
    const input =
      " ".repeat(100_000) +
      "safe" +
      " ".repeat(100_000) +
      ".".repeat(100_000);

    expect(toSafeFileName(input)).toBe("safe");
  });
});
