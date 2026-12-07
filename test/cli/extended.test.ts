import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { createProgram, runProgram } from "../../src/cli.js";

const PASS = "correct horse battery staple";
let dir: string;
let stdout = "";
let stderr = "";

async function run(...args: string[]): Promise<number> {
  process.exitCode = undefined;
  stdout = "";
  stderr = "";
  const out = vi.spyOn(process.stdout, "write").mockImplementation((chunk: any) => {
    stdout += String(chunk);
    return true;
  });
  const err = vi.spyOn(process.stderr, "write").mockImplementation((chunk: any) => {
    stderr += String(chunk);
    return true;
  });
  try {
    await runProgram(createProgram("test"), ["node", "majik-key", ...args]);
    return Number(process.exitCode ?? 0);
  } finally {
    out.mockRestore();
    err.mockRestore();
    process.exitCode = undefined;
  }
}

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "majik-key-cli-extended-"));
  process.env.MAJIK_KEY_PASSPHRASE = PASS;
});

afterEach(async () => {
  delete process.env.MAJIK_KEY_PASSPHRASE;
  delete process.env.MAJIK_KEY_NEW_PASSPHRASE;
  delete process.env.MAJIK_KEY_MNEMONIC;
  await rm(dir, { recursive: true, force: true });
});

describe("extended Majik Key CLI", () => {
  it("exports, validates, inspects and restores native MJKKEY accounts", async () => {
    const jsonFile = join(dir, "source.json");
    expect(await run("generate", "--size", "12", "-o", jsonFile, "--json")).toBe(0);

    const binaryFile = join(dir, "source.mjkkey");
    expect(await run("export", jsonFile, "--format", "mjkkey", "-o", binaryFile, "--json")).toBe(0);
    const binary = new Uint8Array(await readFile(binaryFile));
    expect(new TextDecoder().decode(binary.subarray(0, 6))).toBe("MJKKEY");

    expect(await run("validate", binaryFile, "--json")).toBe(0);
    expect(JSON.parse(stdout).format).toBe("mjkkey");

    expect(await run("status", binaryFile, "--json")).toBe(0);
    expect(JSON.parse(stdout).locked).toBe(true);

    expect(await run("import", binaryFile, "--format", "json", "-o", join(dir, "restored.json"), "--json")).toBe(0);
    const restored = JSON.parse(stdout);
    expect(restored.locked).toBe(true);

    expect(await run("info", jsonFile, "--json")).toBe(0);
    const originalFingerprint = JSON.parse(stdout).fingerprint;
    expect(restored.fingerprint).toBe(originalFingerprint);
  }, 180_000);

  it("exports, validates and imports standalone CBOR keypairs", async () => {
    const source = join(dir, "source.json");
    expect(
      await run(
        "generate", "--size", "12", "--keys", "ml-kem-512",
        "--mnemonic-out", "-o", source, "--json",
      ),
    ).toBe(0);
    const generated = JSON.parse(stdout);
    const destination = join(dir, "destination.json");
    expect(await run("create", "--mnemonic-file", generated.mnemonicFile, "-o", destination, "--json")).toBe(0);

    const keypairFile = join(dir, "ml-kem-512.cbor");
    expect(
      await run(
        "keypair", "export", source, "pq:ml-kem-512",
        "--format", "cbor", "--i-understand-the-risk", "--yes",
        "-o", keypairFile, "--json",
      ),
    ).toBe(0);

    expect(await run("keypair", "validate", keypairFile, "--json")).toBe(0);
    expect(JSON.parse(stdout).id).toBe("pq:ml-kem-512");

    expect(
      await run(
        "keypair", "import", destination, keypairFile,
        "--mnemonic-file", generated.mnemonicFile, "--json",
      ),
    ).toBe(0);
    expect(await run("keys", destination, "--json")).toBe(0);
    expect(JSON.parse(stdout).keys.map((entry: any) => entry.id)).toContain("pq:ml-kem-512");
  }, 300_000);

  it("rejects standalone keypair imports from a different recovery phrase", async () => {
    const destination = join(dir, "destination.json");
    const destinationMnemonic = join(dir, "destination.mnemonic.json");
    expect(
      await run(
        "generate", "--size", "12", "--mnemonic-out", destinationMnemonic,
        "-o", destination, "--json",
      ),
    ).toBe(0);

    const foreign = join(dir, "foreign.json");
    const foreignMnemonic = join(dir, "foreign.mnemonic.json");
    expect(
      await run(
        "generate", "--size", "12", "--keys", "ml-kem-512",
        "--mnemonic-out", foreignMnemonic, "-o", foreign, "--json",
      ),
    ).toBe(0);

    const pairFile = join(dir, "foreign-ml-kem-512.cbor");
    expect(
      await run(
        "keypair", "export", foreign, "pq:ml-kem-512",
        "--format", "cbor", "--i-understand-the-risk", "--yes",
        "-o", pairFile, "--json",
      ),
    ).toBe(0);

    expect(
      await run(
        "keypair", "import", destination, pairFile,
        "--mnemonic-file", destinationMnemonic, "--json",
      ),
    ).toBe(2);

    expect(await run("keys", destination, "--json")).toBe(0);
    expect(JSON.parse(stdout).keys.map((entry: any) => entry.id)).not.toContain("pq:ml-kem-512");
  }, 360_000);

  it("keeps interactive sessions unavailable in non-TTY execution", async () => {
    const source = join(dir, "source.json");
    expect(await run("generate", "--size", "12", "-o", source, "--json")).toBe(0);
    expect(await run("session", source)).toBe(2);
  }, 120_000);
});
