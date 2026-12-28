# RFC 10073 Composite ML-DSA Key Material

Majik Key provides three dedicated composite signing-key identities defined by
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html). Each composite
identifier represents one logical algorithm-level keypair. It is not a
reference to, or a wrapper around, the account's standalone component keys.

## Supported composite identities

| KeyId | RFC 10073 algorithm | OID | Public-key encoding | Internal private material |
|---|---|---|---|---|
| `COMPOSITE_ML_DSA_44_ED25519` | `id-MLDSA44-Ed25519-SHA512` | `1.3.6.1.5.5.7.6.39` | ML-DSA-44 public key (1,312 bytes) || Ed25519 public key (32 bytes); 1,344 bytes | ML-DSA-44 seed (32 bytes) || Ed25519 seed (32 bytes); 64 bytes |
| `COMPOSITE_ML_DSA_65_ED25519` | `id-MLDSA65-Ed25519-SHA512` | `1.3.6.1.5.5.7.6.48` | ML-DSA-65 public key (1,952 bytes) || Ed25519 public key (32 bytes); 1,984 bytes | ML-DSA-65 seed (32 bytes) || Ed25519 seed (32 bytes); 64 bytes |
| `COMPOSITE_ML_DSA_65_ECDSA_P256` | `id-MLDSA65-ECDSA-P256-SHA512` | `1.3.6.1.5.5.7.6.45` | ML-DSA-65 public key (1,952 bytes) || uncompressed secp256r1 point (65 bytes); 2,017 bytes | ML-DSA-65 seed (32 bytes) || P-256 scalar (32 bytes); 64 bytes |

The public component order follows RFC 10073: ML-DSA first, followed by the
classical component. The ML-DSA-44 + Ed25519 signature is 2,484 bytes; the
ML-DSA-65 + Ed25519 signature is 3,373 bytes. The ECDSA P-256 composite
signature is variable-length because its ECDSA component is a DER
`Ecdsa-Sig-Value`.

## Independent component derivation and non-reuse

Each profile has its own permanent `KeyId` and domain-separated derivation
labels. Its component seeds are independently HKDF-SHA-512-expanded from the
account seed. The component material is therefore distinct from:

- The standalone `KeyId.ML_DSA_44`, `KeyId.ML_DSA_65`, and
  `KeyId.ED25519` key slots.
- The same mathematical component used by another composite profile
  (for example, ML-DSA-65 in the `.45` and `.48` composites).
- Any other composite profile's component keys.

A composite key is stored as one registry slot. Creating or adding
`COMPOSITE_ML_DSA_65_ED25519` does not add `ML_DSA_65` as a standalone slot,
and does not replace or reuse the account's core Ed25519 key. The same rule
applies to the other composite identities. Selecting standalone component
identifiers separately creates separate standalone keypairs; it does not
create a composite identity.

## Create or add a composite key

New accounts can request one or more composite identifiers:

```ts
import { MajikKey, KeyId } from "@majikah/majik-key";

const account = await MajikKey.create(mnemonic, passphrase, "Signing identity", {
  keys: [
    KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
    KeyId.COMPOSITE_ML_DSA_65_ED25519,
  ],
});

const compositePublicKey = account.getPublicKey(
  KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
);
```

An existing Argon2id account can add composite identifiers with the original
recovery phrase and current vault passphrase:

```ts
await account.addKeys(
  [KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256],
  mnemonic,
  passphrase,
);
```

Use `hasKey()`, `availableKeys()`, or `listKeys()` to inspect composite
identities. The account registry reports each composite as one key entry.

## Account-store representation is not PKCS#8

The 64-byte private representation described above is an **internal
Majik Key account-store representation**. For the Ed25519 profiles it is
`ML-DSA seed || Ed25519 seed`; for the P-256 profile it is
`ML-DSA seed || raw P-256 scalar`.

It is not a DER `PrivateKeyInfo` or `OneAsymmetricKey`, and it must not be
copied into an external PKCS#8 structure as-is. Any standards-defined private
key export or protocol-specific key wrapping must construct the exact RFC 10073
encoding required by that protocol. Likewise, a 64-byte account-store value
must not be interpreted as an ordinary standalone Ed25519 private key.

Majik Key owns the account key lifecycle and custody. It does not issue X.509
certificates, generate CSRs, or implement CMS/PAdES encoding. Those are
responsibilities of the consuming PKI and signature layers.

## Private-material handling

- Temporary component seeds and expanded component private keys created during
  derivation are wiped in `finally` blocks.
- `addKeys()` stages new key material, seals it into the vault, and wipes its
  temporary derived secret buffers before returning.
- `lock()` wipes store-owned decrypted secret buffers where the JavaScript
  runtime permits. A handle acquired before locking stops exposing the private
  key after the account is locked.
- JavaScript cannot guarantee forensic erasure of copies made by application
  code, garbage-collected copies, or engine/runtime internals.
- `getPrivateKey(id)` and `getKeypair(id).private` expose live secret bytes
  while unlocked. Do not retain or log them. `MajikKeypair.toJSON()`,
  `toJSONBase64()`, and `toCBOR()` produce unencrypted private-key exports.

Prefer a short, scoped operation and lock the account when the operation ends:

```ts
const signature = await MajikKey.withAutoLock(account, async (unlocked) => {
  const compositePrivate = unlocked.getPrivateKey(
    KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
  );
  return compositeAwareSigner.sign(message, compositePrivate);
});
```

Do not return the secret bytes or a handle that retains them from the callback.
The consuming signer must apply the exact RFC 10073 message construction,
context, component algorithms, and composite serialization.

## Validation boundary

A valid account keypair proves that the composite public and private material
correspond. It does not establish that a particular CSR, X.509 certificate,
CMS implementation, PAdES profile, or third-party validator supports the
composite algorithm. Those layers must independently implement and test the
corresponding RFC 10073/RFC 10082 rules.
