/**
 * key-impls.ts — Phase 2b: derivation implementations for registry keys.
 *
 * Every function here takes the 64-byte BIP-39 seed and returns a keypair.
 * The "legacy-v1" recipes are FROZEN and deliberately inlined (domain strings,
 * paths) instead of imported from constants files, so a refactor of a
 * constants module can never silently change a derivation. They are pinned by
 * vectors/legacy-v1.vectors.json (test/key-impls.test.ts + test-vectors.test.ts).
 *
 * New algorithms (phase 4) register here with the "hkdf-sha512-v1" recipe.
 * Derived views (web3:sol) are NOT stored keys and are not listed here.
 */
import * as ed25519 from "@stablelib/ed25519";
import { p256 } from "@noble/curves/nist.js";
import ed2curve from "ed2curve";
import { hash } from "@stablelib/sha256";
import {
  ml_kem512,
  ml_kem768,
  ml_kem1024,
} from "@noble/post-quantum/ml-kem.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  slh_dsa_sha2_128s,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_256s,
  slh_dsa_sha2_256f,
  slh_dsa_shake_128s,
  slh_dsa_shake_128f,
  slh_dsa_shake_192s,
  slh_dsa_shake_192f,
  slh_dsa_shake_256s,
  slh_dsa_shake_256f,
} from "@noble/post-quantum/slh-dsa.js";
import { falcon512, falcon1024 } from "@noble/post-quantum/falcon.js";
import { deriveSeedHkdf, deriveSeedHkdfWithInfo } from "./hkdf-recipe.js";
import { HDKey } from "@scure/bip32";
import { MajikKeyError } from "../error.js";
import { KeyId } from "./key-id.js";
import { CLASSICAL_KEY_IMPLS } from "./classical-key-impls.js";

/** Raw public/secret byte pair produced by one registered algorithm implementation. */
export interface DerivedKeypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}
/** Deterministic key derivation adapter for one stored algorithm id. */
export interface KeyImpl {
  id: KeyId;
  /** Derive the keypair from the BIP-39 seed or algorithm-specific HKDF expansion. */
  derive(seed64: Uint8Array): DerivedKeypair;
}

// ── frozen legacy-v1 recipe constants (do not "tidy" these) ──
const LEGACY_DSA_DOMAIN = "MajikSignatureSeedDSA";
const LEGACY_BTC_PATH = "m/84'/1971'/0'/0/0";
// Standard Ethereum path (SLIP-44 coin 60): MetaMask / Ledger / Trezor compatible.
const ETH_STANDARD_PATH = "m/44'/60'/0'/0/0";

function assertSeed(seed64: Uint8Array) {
  if (seed64.length !== 64)
    throw new MajikKeyError(
      `Expected the 64-byte BIP-39 seed, got ${seed64.length} bytes`,
    );
}

/** Ed25519 from seed[0..32]; X25519 is converted from this same keypair. */
function edFromSeed(seed64: Uint8Array) {
  const seed32 = new Uint8Array(seed64.subarray(0, 32));
  try {
    return ed25519.generateKeyPairFromSeed(seed32);
  } finally {
    seed32.fill(0);
  }
}

const x25519Impl: KeyImpl = {
  id: KeyId.X25519,
  derive(seed64) {
    assertSeed(seed64);
    const ed = edFromSeed(seed64);
    let convertedSecret: Uint8Array | null = null;
    try {
      const pk = ed2curve.convertPublicKey(ed.publicKey);
      convertedSecret = ed2curve.convertSecretKey(ed.secretKey);
      if (!pk || !convertedSecret)
        throw new MajikKeyError(
          "Failed to convert derived Ed25519 keys to Curve25519",
        );
      return {
        publicKey: new Uint8Array(pk),
        secretKey: new Uint8Array(convertedSecret),
      };
    } finally {
      ed.secretKey.fill(0);
      if (convertedSecret) convertedSecret.fill(0);
    }
  },
};

const ed25519Impl: KeyImpl = {
  id: KeyId.ED25519,
  derive(seed64) {
    assertSeed(seed64);
    const ed = edFromSeed(seed64);
    return { publicKey: ed.publicKey, secretKey: ed.secretKey }; // 32 / 64 bytes
  },
};

const mlKem768Impl: KeyImpl = {
  id: KeyId.ML_KEM_768,
  derive(seed64) {
    assertSeed(seed64);
    return ml_kem768.keygen(seed64); // full 64-byte seed (legacy-v1)
  },
};

const mlDsa87Impl: KeyImpl = {
  id: KeyId.ML_DSA_87,
  derive(seed64) {
    assertSeed(seed64);
    const domain = new TextEncoder().encode(LEGACY_DSA_DOMAIN);
    const input = new Uint8Array(seed64.length + domain.length);
    input.set(seed64, 0);
    input.set(domain, seed64.length);
    const derivedSeed = hash(input);
    try {
      return ml_dsa87.keygen(derivedSeed); // sha256(seed64 || domain) → 32-byte seed
    } finally {
      derivedSeed.fill(0);
      input.fill(0);
      domain.fill(0);
    }
  },
};

/**
 * RFC 10073 composite ML-DSA-65 + Ed25519 keypair.
 *
 * The stored private material is the two 32-byte component seeds. Separate
 * HKDF info labels ensure the components are independent from one another
 * and from the standalone ML-DSA-65 / Ed25519 account keys.
 */
/**
 * RFC 10073 ML-DSA-44 + Ed25519 composite keypair.
 * Both 32-byte component seeds use independent composite-only HKDF labels.
 * Neither component is reused from a standalone key slot.
 */
const compositeMlDsa44Ed25519Impl: KeyImpl = {
  id: KeyId.COMPOSITE_ML_DSA_44_ED25519,
  derive(seed64) {
    assertSeed(seed64);
    const id = KeyId.COMPOSITE_ML_DSA_44_ED25519;
    const mlDsaSeed = deriveSeedHkdfWithInfo(
      seed64,
      "majik/v1/" + id + "/component/ml-dsa-44",
      32,
    );
    const ed25519Seed = deriveSeedHkdfWithInfo(
      seed64,
      "majik/v1/" + id + "/component/ed25519",
      32,
    );
    let mlDsaSecret: Uint8Array | undefined;
    let ed25519Secret: Uint8Array | undefined;
    try {
      const mlDsa = ml_dsa44.keygen(mlDsaSeed);
      mlDsaSecret = mlDsa.secretKey;
      const classical = ed25519.generateKeyPairFromSeed(ed25519Seed);
      ed25519Secret = classical.secretKey;
      const publicKey = new Uint8Array(1312 + 32);
      publicKey.set(mlDsa.publicKey, 0);
      publicKey.set(classical.publicKey, 1312);
      const secretKey = new Uint8Array(64);
      secretKey.set(mlDsaSeed, 0);
      secretKey.set(ed25519Seed, 32);
      return { publicKey, secretKey };
    } finally {
      mlDsaSeed.fill(0);
      ed25519Seed.fill(0);
      mlDsaSecret?.fill(0);
      ed25519Secret?.fill(0);
    }
  },
};
const compositeMlDsa65Ed25519Impl: KeyImpl = {
  id: KeyId.COMPOSITE_ML_DSA_65_ED25519,
  derive(seed64) {
    assertSeed(seed64);
    const id = KeyId.COMPOSITE_ML_DSA_65_ED25519;
    const mlDsaSeed = deriveSeedHkdfWithInfo(
      seed64,
      "majik/v1/" + id + "/component/ml-dsa-65",
      32,
    );
    const ed25519Seed = deriveSeedHkdfWithInfo(
      seed64,
      "majik/v1/" + id + "/component/ed25519",
      32,
    );
    let mlDsaSecret: Uint8Array | undefined;
    let ed25519Secret: Uint8Array | undefined;
    try {
      const mlDsa = ml_dsa65.keygen(mlDsaSeed);
      mlDsaSecret = mlDsa.secretKey;
      const classical = ed25519.generateKeyPairFromSeed(ed25519Seed);
      ed25519Secret = classical.secretKey;
      const publicKey = new Uint8Array(1952 + 32);
      publicKey.set(mlDsa.publicKey, 0);
      publicKey.set(classical.publicKey, 1952);
      const secretKey = new Uint8Array(64);
      secretKey.set(mlDsaSeed, 0);
      secretKey.set(ed25519Seed, 32);
      return { publicKey, secretKey };
    } finally {
      mlDsaSeed.fill(0);
      ed25519Seed.fill(0);
      mlDsaSecret?.fill(0);
      ed25519Secret?.fill(0);
    }
  },
};

/**
 * RFC 10073 ML-DSA-65 + ECDSA secp256r1 composite keypair.
 *
 * The account store keeps the interoperable ML-DSA seed followed by the raw
 * 32-byte P-256 scalar. The private material is internal to Majik Key; an
 * external RFC 10073 private-key serialization must encode the traditional
 * component in the representation required by its target protocol.
 */
const compositeMlDsa65EcdsaP256Impl: KeyImpl = {
  id: KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
  derive(seed64) {
    assertSeed(seed64);
    const id = KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256;
    const mlDsaSeed = deriveSeedHkdfWithInfo(
      seed64,
      "majik/v1/" + id + "/component/ml-dsa-65",
      32,
    );
    let p256Secret: Uint8Array | undefined;
    let mlDsaSecret: Uint8Array | undefined;
    try {
      for (let attempt = 0; attempt < 256; attempt += 1) {
        const candidate = deriveSeedHkdfWithInfo(
          seed64,
          "majik/v1/" + id + "/component/ecdsa-p256/" + attempt,
          32,
        );
        if (p256.utils.isValidSecretKey(candidate)) {
          p256Secret = candidate;
          break;
        }
        candidate.fill(0);
      }
      if (!p256Secret) {
        throw new MajikKeyError("Unable to derive a valid P-256 scalar from the composite account seed");
      }
      const mlDsa = ml_dsa65.keygen(mlDsaSeed);
      mlDsaSecret = mlDsa.secretKey;
      const classicalPublicKey = p256.getPublicKey(p256Secret, false);
      const publicKey = new Uint8Array(1952 + 65);
      publicKey.set(mlDsa.publicKey, 0);
      publicKey.set(classicalPublicKey, 1952);
      const secretKey = new Uint8Array(64);
      secretKey.set(mlDsaSeed, 0);
      secretKey.set(p256Secret, 32);
      classicalPublicKey.fill(0);
      return { publicKey, secretKey };
    } finally {
      mlDsaSeed.fill(0);
      p256Secret?.fill(0);
      mlDsaSecret?.fill(0);
    }
  },
};

const btcImpl: KeyImpl = {
  id: KeyId.BTC,
  derive(seed64) {
    assertSeed(seed64);
    const child = HDKey.fromMasterSeed(seed64).derive(LEGACY_BTC_PATH);
    if (!child.privateKey || !child.publicKey)
      throw new MajikKeyError("Failed to derive Bitcoin keypair from seed");
    return {
      publicKey: child.publicKey.slice(),
      secretKey: child.privateKey.slice(),
    };
  },
};

const ethImpl: KeyImpl = {
  id: KeyId.ETH,
  derive(seed64) {
    assertSeed(seed64);
    const child = HDKey.fromMasterSeed(seed64).derive(ETH_STANDARD_PATH);
    if (!child.privateKey || !child.publicKey)
      throw new MajikKeyError("Failed to derive Ethereum keypair from seed");
    return {
      publicKey: child.publicKey.slice(),
      secretKey: child.privateKey.slice(),
    }; // 33 / 32 bytes
  },
};

// ── hkdf-sha512-v1 recipe (phase 4+) ─────────────────────────────────────────
// `seedLength` is FROZEN here on purpose (not read from the library): if a
// future noble release changed an algorithm's seed size, derivation would
// silently change. The guard below turns that into a loud error instead.
interface Keygen {
  lengths: { seed?: number };
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
}
function hkdfImpl(id: KeyId, algo: Keygen, seedLength: number): KeyImpl {
  return {
    id,
    derive(seed64) {
      assertSeed(seed64);
      if (algo.lengths.seed !== seedLength)
        throw new MajikKeyError(
          `${id}: library seed length is ${algo.lengths.seed}, recipe expects ${seedLength}. Refusing to derive.`,
        );
      const seed = deriveSeedHkdf(seed64, id, seedLength);
      try {
        return algo.keygen(seed);
      } finally {
        seed.fill(0);
      }
    },
  };
}

const HKDF_IMPLS: KeyImpl[] = [
  hkdfImpl(KeyId.ML_KEM_512, ml_kem512 as unknown as Keygen, 64),
  hkdfImpl(KeyId.ML_KEM_1024, ml_kem1024 as unknown as Keygen, 64),
  hkdfImpl(KeyId.ML_DSA_44, ml_dsa44 as unknown as Keygen, 32),
  hkdfImpl(KeyId.ML_DSA_65, ml_dsa65 as unknown as Keygen, 32),
  hkdfImpl(KeyId.SLH_DSA_SHA2_128S, slh_dsa_sha2_128s as unknown as Keygen, 48),
  hkdfImpl(KeyId.SLH_DSA_SHA2_128F, slh_dsa_sha2_128f as unknown as Keygen, 48),
  hkdfImpl(KeyId.SLH_DSA_SHA2_192S, slh_dsa_sha2_192s as unknown as Keygen, 72),
  hkdfImpl(KeyId.SLH_DSA_SHA2_192F, slh_dsa_sha2_192f as unknown as Keygen, 72),
  hkdfImpl(KeyId.SLH_DSA_SHA2_256S, slh_dsa_sha2_256s as unknown as Keygen, 96),
  hkdfImpl(KeyId.SLH_DSA_SHA2_256F, slh_dsa_sha2_256f as unknown as Keygen, 96),
  hkdfImpl(
    KeyId.SLH_DSA_SHAKE_128S,
    slh_dsa_shake_128s as unknown as Keygen,
    48,
  ),
  hkdfImpl(
    KeyId.SLH_DSA_SHAKE_128F,
    slh_dsa_shake_128f as unknown as Keygen,
    48,
  ),
  hkdfImpl(
    KeyId.SLH_DSA_SHAKE_192S,
    slh_dsa_shake_192s as unknown as Keygen,
    72,
  ),
  hkdfImpl(
    KeyId.SLH_DSA_SHAKE_192F,
    slh_dsa_shake_192f as unknown as Keygen,
    72,
  ),
  hkdfImpl(
    KeyId.SLH_DSA_SHAKE_256S,
    slh_dsa_shake_256s as unknown as Keygen,
    96,
  ),
  hkdfImpl(
    KeyId.SLH_DSA_SHAKE_256F,
    slh_dsa_shake_256f as unknown as Keygen,
    96,
  ),
  // Falcon Round 3 (NOT FIPS 206) — experimental; ids are pq:falcon-*, not pq:fn-dsa-*
  hkdfImpl(KeyId.FALCON_512, falcon512 as unknown as Keygen, 48),
  hkdfImpl(KeyId.FALCON_1024, falcon1024 as unknown as Keygen, 48),
];

const KEY_IMPLS_MUTABLE: Partial<Record<KeyId, KeyImpl>> = {
  [KeyId.X25519]: x25519Impl,
  [KeyId.ED25519]: ed25519Impl,
  [KeyId.ML_KEM_768]: mlKem768Impl,
  [KeyId.ML_DSA_87]: mlDsa87Impl,
  [KeyId.COMPOSITE_ML_DSA_44_ED25519]: compositeMlDsa44Ed25519Impl,
  [KeyId.COMPOSITE_ML_DSA_65_ED25519]: compositeMlDsa65Ed25519Impl,
  [KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256]: compositeMlDsa65EcdsaP256Impl,
  ...Object.fromEntries(CLASSICAL_KEY_IMPLS.map((implementation) => [implementation.id, implementation])),
  [KeyId.BTC]: btcImpl,
  [KeyId.ETH]: ethImpl,
  ...Object.fromEntries(HKDF_IMPLS.map((i) => [i.id, i])),
};

for (const implementation of Object.values(KEY_IMPLS_MUTABLE)) {
  if (implementation) Object.freeze(implementation);
}

/** Frozen derivation implementations available for stored key identifiers. */
export const KEY_IMPLS: Readonly<Partial<Record<KeyId, KeyImpl>>> =
  Object.freeze(KEY_IMPLS_MUTABLE);

/** Derive the requested STORED keys from one BIP-39 seed. Caller zeroizes the seed. */
export function deriveKeys(
  seed64: Uint8Array,
  ids: readonly KeyId[],
): Map<KeyId, DerivedKeypair> {
  const out = new Map<KeyId, DerivedKeypair>();
  try {
    for (const id of ids) {
      const impl = KEY_IMPLS[id];
      if (!impl)
        throw new MajikKeyError(
          `No derivation implementation registered for "${id}"`,
        );
      out.set(id, impl.derive(seed64));
    }
    return out;
  } catch (error) {
    for (const pair of out.values()) pair.secretKey.fill(0);
    throw error;
  }
}
