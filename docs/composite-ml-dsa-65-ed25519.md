# Composite ML-DSA-65 + Ed25519 key material

Majik Key exposes the RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite as
`KeyId.COMPOSITE_ML_DSA_65_ED25519` (`pq:composite-ml-dsa-65-ed25519`).

## Key layout

The public key is the RFC 10073 concatenation, in order:

- ML-DSA-65 public key: 1,952 bytes.
- Ed25519 public key: 32 bytes.
- Composite public key: 1,984 bytes.

The protected private material held by the account store is the two 32-byte
component seeds in matching order (64 bytes total). It is not an exported
PKCS#8 structure. Callers should use the account-backed key provider and avoid
exporting unencrypted private material.

## Independent component derivation

The two seeds are expanded from the account seed with HKDF-SHA-512 using
separate component-specific info labels:

- `majik/v1/pq:composite-ml-dsa-65-ed25519/component/ml-dsa-65`
- `majik/v1/pq:composite-ml-dsa-65-ed25519/component/ed25519`

These derivations are independent of each other and of the standalone
`pq:ml-dsa-65` and `classic:ed25519` key entries. The composite keypair
validator re-derives both public components and rejects mismatched input.
Existing key identifiers and derivation recipes are unchanged.

## Usage

```ts
import { MajikKey, KeyId } from "@majikah/majik-key";

const account = await MajikKey.create(mnemonic, passphrase, "en", {
  keys: [KeyId.COMPOSITE_ML_DSA_65_ED25519],
});
const compositeKeypair = account.getKeypair(
  KeyId.COMPOSITE_ML_DSA_65_ED25519,
);
// Pass an account-backed reference to a composite-aware signing provider.
// Do not split/reuse these component keys as independent signers.
```

The signing provider must implement RFC 10073's composite message construction
and require both component verifications to succeed. The key record alone does
not imply that a CMS/PAdES implementation or a third-party validator supports
the composite algorithm.

## PAdES-recommended ECDSA P-256 composite

Majik Key also supports the RFC 10073
`id-MLDSA65-ECDSA-P256-SHA512` identifier
(`1.3.6.1.5.5.7.6.45`) under
`KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256`.

The composite public key is ML-DSA-65 (1,952 bytes) followed by the
uncompressed secp256r1 point (65 bytes), for 2,017 bytes total. Account-store
private material is the ML-DSA-65 seed (32 bytes) followed by the raw P-256
scalar (32 bytes). The raw scalar is an internal representation; export into
an RFC 10073-compatible external private-key structure must apply the target
protocol's prescribed EC private-key encoding.

Distinct HKDF-SHA-512 labels derive the ML-DSA seed and P-256 scalar, with
rejection sampling for invalid P-256 scalar candidates. The composite keypair
validator re-derives the complete public value and rejects invalid scalars or
mismatched key material. No standalone P-256 key is exposed from these
composite-specific bytes.

ETSI TS 119 312 V2.2.1 Table 3.3 recommends ECDSA P-256/P-384 with ML-DSA-65
for CAdES/XAdES/PAdES. The Ed25519 + ML-DSA-65 construction remains available
as the separate general-purpose composite profile; it must not be confused
with the PAdES-recommended ECDSA P-256 combination.

## ML-DSA-44 + Ed25519 general-purpose composite

Majik Key also supports RFC 10073 `id-MLDSA44-Ed25519-SHA512` (OID
`1.3.6.1.5.5.7.6.39`) as
`KeyId.COMPOSITE_ML_DSA_44_ED25519`.

The composite public key is ML-DSA-44 (1,312 bytes) followed by Ed25519
(32 bytes), for 1,344 bytes total. Its private material is the two
32-byte component seeds (64 bytes total). The composite signature is
2,484 bytes. RFC 10073 defines the label
`COMPSIG-MLDSA44-Ed25519-SHA512` and SHA-512 pre-hashing.

The two seeds are derived from the account seed with independent
HKDF-SHA-512 labels:
- `majik/v1/pq:composite-ml-dsa-44-ed25519/component/ml-dsa-44`
- `majik/v1/pq:composite-ml-dsa-44-ed25519/component/ed25519`

Neither component is reused from the standalone ML-DSA-44 or Ed25519 slots.
RFC 10073 recommends this pairing for performance- and bandwidth-sensitive
applications. It remains a general-purpose composite and is not enabled as
a PAdES signing profile under the pinned ETSI algorithm policy.
