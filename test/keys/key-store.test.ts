import { describe, it, expect } from "vitest";
import { mnemonicToSeedSync } from "@scure/bip39";
import { hash } from "@stablelib/sha256";
import { KeyId } from "../../src/core/keys/key-id";
import { deriveKeys } from "../../src/core/keys/key-impls";
import { KeyStore } from "../../src/core/keys/key-store";
import { KEY_ALGORITHMS } from "../../src/core/keys/registry";
import V from "../../vectors/legacy-v1.vectors.json";

const b64 = (u: Uint8Array) => Buffer.from(u).toString("base64");
const sha = (u: Uint8Array) => b64(hash(u));
const IDS = [
  KeyId.X25519,
  KeyId.ED25519,
  KeyId.ML_KEM_768,
  KeyId.ML_DSA_87,
  KeyId.BTC,
];
const rnd = () => crypto.getRandomValues(new Uint8Array(32));

function fresh(aes: Uint8Array) {
  return KeyStore.fromDerived(
    deriveKeys(new Uint8Array(mnemonicToSeedSync(V.mnemonic)), IDS),
    aes,
  );
}

describe("KeyStore", () => {
  it("fromDerived is unlocked and entries → fromEntries → unlock reproduces pinned secrets", () => {
    const aes = rnd();
    const a = fresh(aes);
    expect(a.isUnlocked).toBe(true);
    const b = KeyStore.fromEntries(JSON.parse(JSON.stringify(a.toEntries())));
    expect(b.isUnlocked).toBe(false);
    expect(() => b.getSecretKey(KeyId.ED25519)).toThrow(/locked/);
    b.unlock(() => aes);
    expect(sha(b.getSecretKey(KeyId.X25519))).toBe(
      V[KeyId.X25519].secretKeySha256,
    );
    expect(sha(b.getSecretKey(KeyId.ED25519))).toBe(
      V[KeyId.ED25519].secretKeySha256,
    );
    expect(sha(b.getSecretKey(KeyId.ML_KEM_768))).toBe(
      V[KeyId.ML_KEM_768].secretKeySha256,
    );
    expect(sha(b.getSecretKey(KeyId.ML_DSA_87))).toBe(
      V[KeyId.ML_DSA_87].secretKeySha256,
    );
    expect(sha(b.getSecretKey(KeyId.BTC))).toBe(V[KeyId.BTC].secretKeySha256);
  });

  it("rejects a substituted public key even when the encrypted secret is unchanged", () => {
    const aes = rnd();
    const entries = fresh(aes).toEntries();
    const target = entries.find((entry) => entry.id === KeyId.X25519)!;
    const substituted = Uint8Array.from(Buffer.from(target.publicKey, "base64"));
    substituted[0] ^= 0x01;
    target.publicKey = b64(substituted);

    const store = KeyStore.fromEntries(entries);
    expect(() => store.unlock(() => aes)).toThrow(/does not match its stored public key/);
    expect(store.isUnlocked).toBe(false);
    for (const id of IDS) {
      expect(() => store.getSecretKey(id)).toThrow(/locked/);
    }
  });

  it("attachSecrets validates keypair correspondence atomically", () => {
    const original = fresh(rnd());
    const locked = KeyStore.fromEntries(original.toEntries());
    const unrelated = new Map<KeyId, Uint8Array>();
    for (const [id, secret] of original.exportSecrets()) {
      unrelated.set(id, secret.slice());
    }

    // The store factory uses a pinned mnemonic, so a second factory call would
    // produce the same keypairs. X25519 clamps the low three bits of byte 0;
    // flip a bit in byte 1 to create a genuine public/private mismatch.
    unrelated.get(KeyId.X25519)![1] ^= 0x01;

    expect(() => locked.attachSecrets(unrelated)).toThrow(/does not match namespace/);
    expect(locked.isUnlocked).toBe(false);
    for (const id of IDS) {
      expect(() => locked.getSecretKey(id)).toThrow(/locked/);
    }
    for (const secret of unrelated.values()) secret.fill(0);
  });

  it("unlock is atomic: a wrong key leaves the store fully locked", () => {
    const aes = rnd();
    const b = KeyStore.fromEntries(fresh(aes).toEntries());
    const good = aes,
      bad = rnd();
    // right key for X25519, wrong key for the rest → must fail and stay locked
    expect(() => b.unlock((s) => (s.id === KeyId.X25519 ? good : bad))).toThrow(
      /Failed to decrypt/,
    );
    expect(b.isUnlocked).toBe(false);
    for (const id of IDS) expect(() => b.getSecretKey(id)).toThrow(/locked/);
  });

  it("returns detached slot snapshots including detached secret buffers", () => {
    const store = fresh(rnd());
    const before = JSON.stringify(store.toEntries());
    const originalSecret = store.getSecretKey(KeyId.X25519);
    const snapshot = store.slot(KeyId.X25519)!;

    expect(snapshot.secretKey).toEqual(originalSecret);
    expect(snapshot.secretKey).not.toBe(originalSecret);
    snapshot.publicKey.fill(0);
    snapshot.encryptedSecretKey!.fill(0);
    snapshot.secretKey!.fill(0);
    snapshot.derivation.scheme = "attacker-controlled";

    expect(JSON.stringify(store.toEntries())).toBe(before);
    expect(store.getSecretKey(KeyId.X25519)).toEqual(originalSecret);
    snapshot.secretKey!.fill(0);
    store.lock();
  });

  it("copies caller-owned keypairs when constructing from derived material", () => {
    const aes = rnd();
    const seed = new Uint8Array(mnemonicToSeedSync(V.mnemonic));
    const derived = deriveKeys(seed, IDS);
    const x25519 = derived.get(KeyId.X25519)!;
    const expectedPublic = x25519.publicKey.slice();
    const expectedSecret = x25519.secretKey.slice();

    const store = KeyStore.fromDerived(derived, aes);
    x25519.publicKey.fill(0);
    x25519.secretKey.fill(0);

    expect(store.getPublicKey(KeyId.X25519)).toEqual(expectedPublic);
    expect(store.getSecretKey(KeyId.X25519)).toEqual(expectedSecret);

    store.lock();
    expectedPublic.fill(0);
    expectedSecret.fill(0);
    for (const pair of derived.values()) {
      pair.publicKey.fill(0);
      pair.secretKey.fill(0);
    }
    seed.fill(0);
  });

  it("copies and validates slots admitted through add()", () => {
    const aes = rnd();
    const seed = new Uint8Array(mnemonicToSeedSync(V.mnemonic));
    const derived = deriveKeys(seed, [KeyId.ETH]);
    const addition = KeyStore.fromDerived(derived, aes);
    const incoming = addition.slot(KeyId.ETH)!;
    incoming.secretKey = addition.getSecretKey(KeyId.ETH).slice();
    const expectedPublic = incoming.publicKey.slice();
    const expectedSecret = incoming.secretKey.slice();

    const destination = new KeyStore();
    destination.add(incoming);

    incoming.publicKey.fill(0);
    incoming.encryptedSecretKey!.fill(0);
    incoming.secretKey.fill(0);
    incoming.derivation.scheme = "mutated-after-admission";

    destination.unlock(() => aes);
    expect(destination.getPublicKey(KeyId.ETH)).toEqual(expectedPublic);
    expect(destination.getSecretKey(KeyId.ETH)).toEqual(expectedSecret);

    destination.lock();
    addition.lock();
    expectedPublic.fill(0);
    expectedSecret.fill(0);
    for (const pair of derived.values()) {
      pair.publicKey.fill(0);
      pair.secretKey.fill(0);
    }
    seed.fill(0);
  });

  it("rejects unsupported derivation metadata for a known key id", () => {
    const entries = fresh(rnd()).toEntries();
    entries[0].derivation = {
      ...entries[0].derivation,
      version: entries[0].derivation.version + 1,
    };
    expect(() => KeyStore.fromEntries(entries)).toThrow(/Unsupported derivation scheme\/version/);
  });

  it("keeps key store internals inaccessible as ordinary JavaScript properties", () => {
    const store = fresh(rnd());
    expect((store as any).slots).toBeUndefined();
    expect((store as any).opaque).toBeUndefined();
    expect((store as any)._unlocked).toBeUndefined();
  });

  it("freezes the exported algorithm registry and nested derivation definitions", () => {
    expect(Object.isFrozen(KEY_ALGORITHMS)).toBe(true);
    expect(Object.isFrozen(KEY_ALGORITHMS[KeyId.X25519])).toBe(true);
    expect(Object.isFrozen(KEY_ALGORITHMS[KeyId.X25519].derivation)).toBe(true);
  });

  it("returns defensive copies of public keys", () => {
    const store = fresh(rnd());
    const publicKey = store.getPublicKey(KeyId.X25519);
    publicKey.fill(0);
    expect(store.getPublicKey(KeyId.X25519)).not.toEqual(publicKey);
  });

  it("lock() zeroizes secrets in place", () => {
    const s = fresh(rnd());
    const ref = s.getSecretKey(KeyId.ML_DSA_87);
    s.lock();
    expect(ref.every((x) => x === 0)).toBe(true);
    expect(s.isUnlocked).toBe(false);
  });

  it("ids() is canonical order; has/missing/hasAll work", () => {
    const s = fresh(rnd());
    expect(s.ids()).toEqual([
      KeyId.X25519,
      KeyId.ED25519,
      KeyId.ML_KEM_768,
      KeyId.ML_DSA_87,
      KeyId.BTC,
    ]);
    expect(s.has(KeyId.BTC)).toBe(true);
    expect(s.has(KeyId.ML_KEM_1024)).toBe(false);
    expect(s.missing([KeyId.ED25519, KeyId.ML_KEM_1024])).toEqual([
      KeyId.ML_KEM_1024,
    ]);
    expect(s.hasAll([KeyId.ED25519, "pq:nope"])).toBe(false);
  });

  it("legacy JSON ⇄ store round trip (Tier 1 migration + legacy export)", () => {
    const a = fresh(rnd());
    const legacy = a.toLegacyJSON();
    expect(Object.keys(legacy).sort()).toEqual([
      "btcPublicKey",
      "edPublicKey",
      "encryptedBtcSecretKey",
      "encryptedEdSecretKey",
      "encryptedMlDsaSecretKey",
      "encryptedMlKemSecretKey",
      "encryptedPrivateKey",
      "mlDsaPublicKey",
      "mlKemPublicKey",
      "publicKey",
    ]);
    expect(legacy.publicKey).toBe(V[KeyId.X25519].publicKey);
    const migrated = KeyStore.fromLegacyJSON(legacy);
    expect(migrated.toEntries()).toEqual(
      a
        .toEntries()
        .map((e) => ({ ...e, createdAt: undefined }))
        .map(({ createdAt, ...r }) => r),
    );
    expect(migrated.toLegacyJSON()).toEqual(legacy);
  });

  it("legacy account missing optional keys migrates; missing X25519 is rejected", () => {
    const a = fresh(rnd()).toLegacyJSON();
    const minimal = KeyStore.fromLegacyJSON({
      publicKey: a.publicKey,
      encryptedPrivateKey: a.encryptedPrivateKey,
    });
    expect(minimal.ids()).toEqual([KeyId.X25519]);
    expect(
      minimal.missing([KeyId.ED25519, KeyId.ML_DSA_87, KeyId.ML_KEM_768]),
    ).toHaveLength(3);
    expect(() => KeyStore.fromLegacyJSON({ publicKey: "" } as any)).toThrow(
      /X25519/,
    );
  });

  it("re-seal: new blobs open only with the new key, nothing mutated until commit", () => {
    const oldK = rnd(),
      newK = rnd();
    const s = KeyStore.fromEntries(fresh(oldK).toEntries());
    const before = JSON.stringify(s.toEntries());
    const blobs = s.prepareReseal(() => oldK, newK);
    expect(JSON.stringify(s.toEntries())).toBe(before);
    s.commitReseal(blobs);
    expect(() => s.unlock(() => oldK)).toThrow();
    s.unlock(() => newK);
    expect(sha(s.getSecretKey(KeyId.ED25519))).toBe(
      V[KeyId.ED25519].secretKeySha256,
    );
  });

  it("rejects incomplete reseal commits without changing any ciphertext", () => {
    const oldKey = rnd();
    const newKey = rnd();
    const store = KeyStore.fromEntries(fresh(oldKey).toEntries());
    const before = JSON.stringify(store.toEntries());
    const blobs = store.prepareReseal(() => oldKey, newKey);
    blobs.delete(KeyId.BTC);

    expect(() => store.commitReseal(blobs)).toThrow(/every encrypted key/);
    expect(JSON.stringify(store.toEntries())).toBe(before);
    store.unlock(() => oldKey);
    expect(store.isUnlocked).toBe(true);

    for (const blob of blobs.values()) blob.fill(0);
  });

  it("rejects non-canonical base64 and malformed public-key sizes at import boundaries", () => {
    const entries = fresh(rnd()).toEntries();
    entries[0].publicKey = "!!!!";
    expect(() => KeyStore.fromEntries(entries)).toThrow(/base64/i);

    const wrongSize = fresh(rnd()).toEntries();
    wrongSize[0].publicKey = Buffer.alloc(31).toString("base64");
    expect(() => KeyStore.fromEntries(wrongSize)).toThrow(/exactly 32 bytes/);

    expect(() =>
      KeyStore.fromLegacyJSON({ publicKey: "not base64" }),
    ).toThrow(/base64/i);

    const legacyWrongSize = {
      publicKey: Buffer.alloc(31).toString("base64"),
    };
    expect(() => KeyStore.fromLegacyJSON(legacyWrongSize)).toThrow(/exactly 32 bytes/);

    const accessor = Object.defineProperty({}, "publicKey", {
      enumerable: true,
      get: () => "AAAA",
    });
    expect(() => KeyStore.fromLegacyJSON(accessor as any)).toThrow(/accessors/i);
  });

  it("keeps currently reserved namespaces opaque instead of breaking supported-key unlock", () => {
    const aes = rnd();
    const entries = fresh(aes).toEntries();
    entries.push({
      id: KeyId.FN_DSA_512,
      publicKey: "AAAA",
      encryptedSecretKey: Buffer.alloc(28, 0x7b).toString("base64"),
      derivation: { ...KEY_ALGORITHMS[KeyId.FN_DSA_512].derivation },
    } as any);

    const store = KeyStore.fromEntries(entries);
    expect(store.ids()).not.toContain(KeyId.FN_DSA_512);
    expect(store.hasOpaqueSecrets).toBe(true);
    store.unlock(() => aes);
    expect(store.isUnlocked).toBe(true);
    expect(() => store.prepareReseal(() => aes, rnd())).toThrow(/newer library version/);
  });

  it("unknown (newer-version) entries round-trip untouched and block re-seal", () => {
    const aes = rnd();
    const entries = fresh(aes).toEntries();
    const future = {
      id: "pq:future-kem-9000",
      publicKey: "AAAA",
      encryptedSecretKey: Buffer.alloc(28, 0x5a).toString("base64"),
      derivation: {
        scheme: "x",
        version: 9,
        futureMetadata: { nested: ["derivation-extension", 3] },
      },
      newEntryField: { preserve: true, metadata: ["opaque", 2] },
    } as any;
    const s = KeyStore.fromEntries([...entries, future]);
    expect(s.toEntries().at(-1)).toEqual(future);
    const exposed = s.toEntries().at(-1)! as any;
    exposed.newEntryField.metadata[0] = "mutated";
    exposed.derivation.futureMetadata.nested[0] = "mutated";
    const roundTripped = s.toEntries().at(-1)! as any;
    expect(roundTripped.newEntryField.metadata[0]).toBe("opaque");
    expect(roundTripped.derivation.futureMetadata.nested[0]).toBe("derivation-extension");
    expect(s.ids()).not.toContain("pq:future-kem-9000" as any);
    expect(() => s.prepareReseal(() => aes, rnd())).toThrow(
      /newer library version/,
    );
    s.unlock(() => aes); // known keys still unlock fine
    expect(s.isUnlocked).toBe(true);
  });

  it("rejects duplicate and malformed entries", () => {
    const e = fresh(rnd()).toEntries();
    expect(() => KeyStore.fromEntries([e[0], e[0]])).toThrow(/Duplicate/);
    expect(() => KeyStore.fromEntries([{ id: 5 } as any])).toThrow(
      /Invalid key entry/,
    );
  });
});

describe("KeyStore: peek / attach / export", () => {
  it("peekSecretKey is non-throwing and respects lock state", () => {
    const s = fresh(rnd());
    expect(s.peekSecretKey(KeyId.ED25519)).toBeDefined();
    expect(s.peekSecretKey("pq:nope")).toBeUndefined();
    s.lock();
    expect(s.peekSecretKey(KeyId.ED25519)).toBeUndefined();
  });
  it("does not mark a store unlocked when an encrypted key secret is omitted", () => {
    const original = fresh(rnd());
    const locked = KeyStore.fromEntries(original.toEntries());
    const partial = new Map<KeyId, Uint8Array>([
      [KeyId.X25519, original.getSecretKey(KeyId.X25519).slice()],
    ]);

    expect(() => locked.attachSecrets(partial)).toThrow(/every encrypted key/);
    expect(locked.isUnlocked).toBe(false);
    for (const secret of partial.values()) secret.fill(0);
  });

  it("attachSecrets unlocks a public-only store; exportSecrets returns them", () => {
    const a = fresh(rnd());
    const secrets = new Map(
      [...a.exportSecrets()].map(([k, v]) => [k, v.slice()]),
    );
    const b = KeyStore.fromEntries(a.toEntries());
    b.attachSecrets(secrets);
    expect(b.isUnlocked).toBe(true);
    expect(sha(b.getSecretKey(KeyId.ML_DSA_87))).toBe(
      V[KeyId.ML_DSA_87].secretKeySha256,
    );
    expect([...b.exportSecrets().keys()].sort()).toEqual(
      [...secrets.keys()].sort(),
    );
    expect(() =>
      b.attachSecrets(new Map([["pq:nope", new Uint8Array(1)]])),
    ).toThrow(/unknown key/);
    b.lock();
    expect(() => b.exportSecrets()).toThrow(/locked/);
  });
});
