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
