import { mkdtemp, readFile, rm, truncate, symlink, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { CliError } from "../../src/cli-core/errors.js";
import {
  MAX_CLI_INPUT_BYTES,
  readBytes,
  writeSecureFile,
} from "../../src/cli-core/io.js";
import { normalizeMnemonic } from "../../src/cli-core/prompt.js";

let dir = "";

afterEach(async () => {
  if (dir) await rm(dir, { recursive: true, force: true });
  dir = "";
});

describe("CLI filesystem hardening", () => {
  it("bounds recovery phrase strings before normalization", () => {
    expect(() => normalizeMnemonic("A".repeat(4097))).toThrow(/input limit/i);
  });

  it("rejects oversized inputs before allocating the full file", async () => {
    dir = await mkdtemp(join(tmpdir(), "majik-key-io-"));
    const large = join(dir, "oversized.bin");
    await writeFile(large, "");
    await truncate(large, MAX_CLI_INPUT_BYTES + 1);

    await expect(readBytes(large)).rejects.toThrow(CliError);
    await expect(readBytes(large)).rejects.toThrow(/input limit/i);
  });

  it("creates sensitive outputs with owner-only POSIX permissions", async () => {
    dir = await mkdtemp(join(tmpdir(), "majik-key-io-"));
    const target = join(dir, "private.json");

    await writeSecureFile(target, '{"secret":true}', false);

    const info = await stat(target);
    expect(info.isFile()).toBe(true);
    expect(await readFile(target, "utf8")).toBe('{"secret":true}');

    // Node's Windows filesystem backend does not expose POSIX ACL permissions
    // through stat().mode. The 0600 guarantee is asserted on POSIX platforms;
    // Windows files inherit the ACL of the containing directory.
    if (process.platform !== "win32") {
      expect(info.mode & 0o777).toBe(0o600);
    }
  });

  it("does not follow a pre-existing symlink when atomically overwriting", async () => {
    dir = await mkdtemp(join(tmpdir(), "majik-key-io-"));
    const victim = join(dir, "victim.txt");
    const link = join(dir, "output.txt");
    await writeSecureFile(victim, "original", false);
    await symlink(victim, link);

    await writeSecureFile(link, "replacement", true);

    expect(await readFile(link, "utf8")).toBe("replacement");
    expect(await readFile(victim, "utf8")).toBe("original");
  });

  it("refuses to replace an existing output without overwrite", async () => {
    dir = await mkdtemp(join(tmpdir(), "majik-key-io-"));
    const target = join(dir, "existing.txt");
    await writeSecureFile(target, "first", false);

    await expect(writeSecureFile(target, "second", false)).rejects.toThrow(/already exists/i);
    expect(await readFile(target, "utf8")).toBe("first");
  });
});
