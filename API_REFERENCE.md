# Majik Key API Reference

This guide maps the public exports in `src/index.ts` and the package export map in `package.json`. Installed TypeScript declarations are authoritative for exact overloads and types. For end-to-end examples, see [INSTALLATION_GUIDE.md](./INSTALLATION_GUIDE.md).

## Package entry points

| Import | Contents |
|---|---|
| `@majikah/majik-key` | `MajikKey`, key identifiers/registry, `MajikKeypair`, backup APIs, MJKKEY codec, public types, validators, and Web3 types |
| `@majikah/majik-key/backup` | `MajikKeyBackup`, backup types, format version, utilities, and errors |
| `@majikah/majik-key/web3` | Web3 integration types |
| `@majikah/majik-key/cli` | CLI entry point |

## `MajikKey`

A `MajikKey` is an account with public-key registry entries and passphrase-encrypted private-key material. The mnemonic is used to derive keys but is not retained by the account.

### Static methods

| API | Description |
|---|---|
| `generateMnemonic(strength?, language?)` | Generate a BIP-39 phrase. Strength 128 creates 12 words; 256 creates 24. Defaults to 128 and English. |
| `validateMnemonic(mnemonic)` | Check basic mnemonic shape. Full checksum/wordlist validation occurs during create/import. |
| `supportedKeys()` | List identifiers this package version can actually create or enable. |
| `create(mnemonic, passphrase, label?, options?)` | Create a new account; returns unlocked. Always includes the four core keys. |
| `fromJSON(json)` | Parse safe account JSON or JSON text; returns locked. Reads legacy flat JSON too. |
| `fromMJKKEY(input)` | Parse a complete MJKKEY file; returns locked. Accepts Blob, Uint8Array, or ArrayBuffer. |
| `fromDangerousJSON(json)` | Reconstruct from raw, unencrypted private-key material; returns unlocked. |
| `fromMnemonicJSON(data, passphrase, label?, options?)` | Re-create an account from a plaintext mnemonic document; returns unlocked. |
| `importFromMnemonicBackup(backup, mnemonic, passphrase, label?, options?)` | Verify the mnemonic against an encrypted backup and derive a fresh account. |
| `deriveStandardBitcoinFromMnemonic(mnemonic, options?)` | Derive Bitcoin key material using the standard Bitcoin derivation path. |

`MajikKeyCreateOptions` includes `mnemonicLanguage` and `keys`. The legacy `deriveBitcoin` option is deprecated; use `keys: [KeyId.BTC]`.

### State and metadata

| Getter / method | Description |
|---|---|
| `id`, `fingerprint` | Stable account identity anchored to the X25519 public key. |
| `publicKey`, `publicKeyBase64` | X25519 public key in raw and Base64 forms. |
| `label`, `timestamp`, `mnemonicLanguage` | Non-secret account metadata. |
| `backup` | Encrypted mnemonic-verification backup carried by the account. |
| `kdfVersion`, `isArgon2id`, `isFullyUpgraded` | KDF and upgrade state. |
| `isLocked`, `isUnlocked` | Current in-memory secret state. |
| `isCoreComplete` | Whether the four core keys are present. |
| `metadata` | Lightweight non-secret account summary. |
| `updateLabel(newLabel)` | Change the non-secret account label. |
| `updatePassphrase(current, replacement)` | Re-encrypt stored private keys under a new passphrase and fresh salt. Requires unlocked state; remains unlocked. |
| `migrate(passphrase)` | Migrate legacy PBKDF2 account to Argon2id without changing its passphrase. |
| `lock()` | Wipe store-owned decrypted secrets where runtime permits and mark locked. |
| `unlock(passphrase)` | Decrypt and validate every stored secret atomically; failure leaves account locked. |
| `verify(passphrase)` | Check a passphrase without unlocking or retaining decrypted secrets. |

### Key registry methods

| API | Description |
|---|---|
| `hasKey(id)` | Check whether a key is stored or available as a derived view. |
| `hasKeys(ids)` | Check whether every requested identifier is available. |
| `missingKeys(ids?)` | List missing identifiers; defaults to core keys. |
| `availableKeys(options?)` | List identifiers, optionally filtered by `family`. |
| `listKeys()` | List non-secret metadata for each available key. |
| `getPublicKey(id)` | Return a detached public-key byte array. |
| `getPrivateKey(id?)` | Return private-key bytes while unlocked; no-argument overload is legacy X25519 access. |
| `getKeypair(id)` | Return a live account-backed `MajikKeypair` handle. Private access stops after account lock. |
| `composeKeypair(ids)` | Package 2–16 unique, existing keypairs with non-wallet purposes in input order as a disposable MJKC bundle. Mixed purposes are allowed and reported through `purposes` / `purpose: "mixed"`. Requires an unlocked account; not a standardized cryptographic composite. |
| `addKeys(ids, mnemonic, passphrase)` | Add optional/missing keys. Requires original mnemonic, current passphrase, and Argon2id. Existing keys are skipped. |
| `addKeypair(input, mnemonic, passphrase)` | Add a standalone pair only after verifying its mnemonic provenance and vault authorization. |

### Scoped auto-lock

`MajikKey.withAutoLock(key, operation)` requires an already-unlocked account, awaits the callback, and calls `lock()` in a `finally` block, even if the callback throws. It returns the callback result. Do not return secret buffers or handles that retain access to them.

### Serialization and export

| API | Description / security |
|---|---|
| `toJSON(options?)` | Safe encrypted-at-rest account object. Legacy flat fields are included by default in this release; use `{ legacy: false }` for registry-only JSON. |
| `toString(pretty?)` | JSON text from `toJSON()`; includes encrypted blobs, not decrypted keys. |
| `toMJKKEY()` | Return complete MJKKEY Blob. Locks source account before serialization. |
| `toMJKKEYBytes()` | Return complete MJKKEY bytes. Also locks source account before serialization. |
| `toDangerousJSON()` | **Dangerous:** export raw, unencrypted private keys; requires unlocked state. |
| `toMnemonicJSON(mnemonic, passphrase?)` | **Sensitive:** exports plaintext recovery words; optional passphrase is plaintext too. |
| `exportMnemonicBackup(mnemonic)` | Export encrypted mnemonic-verification backup; requires unlocked state. |
| `toContact(...)` | Build a Majik Contact public identity projection. |
| `toKeyIdentity()` | Legacy in-memory identity projection; prefer registry accessors. |
| `toSerializedIdentity()` | Compact identity projection for integrations. |
| `toMajikMessageIdentity(...)` | Build a Majik Message identity object. |
| `getPrivateKeyBase64()` | Deprecated X25519 accessor; prefer `getPrivateKey(KeyId.X25519)`. |

### Web3 methods (experimental)

The following integration methods are annotated `@experimental`; the registry status of an identifier is a separate property.

| API | Description |
|---|---|
| `web3` | Return the Web3 namespace when the account is unlocked and its Solana source key is available; otherwise `undefined`. |
| `hasBitcoinKeypair`, `hasBitcoin` | Bitcoin-key presence / unlocked-material checks. |
| `getBitcoinKeypairMaterial(options?)` | Return raw stored Bitcoin keypair material; requires unlocked state. Standard BIP-84 derivation is a separate mnemonic-based operation. |
| `getBitcoinWIF(options?)` | Export the stored Bitcoin key as WIF. This is private-key material. |
| `deriveStandardBitcoinFromMnemonic(mnemonic, language?)` | Static helper for the standard BIP-84 Bitcoin keypair. Returns raw private-key material. |
| `hasEthereum` | Check whether the account has an Ethereum key. |
| `getEthereumAddress()` | Return the EIP-55 address; public-only and works while locked. |
| `getEthereumKeypairMaterial()` | Return raw Ethereum keypair material; requires unlocked state. |
| `getEthereumPrivateKeyHex()` | Export the private key as 0x-prefixed hex. |
| `hasSolanaKeypair` | Check whether unlocked Ed25519 material is available for the Solana view. |
| `getSolanaKeypairMaterial(options?)` | Return derived Solana material; `reuseMessageKey: true` reuses the Ed25519 key. |
| `getSolanaKeypair(options?)` | Create a native `@solana/kit` keypair (optional peer dependency). |
| `getSolanaAddress(options?)` | Return the Base58 address without requiring `@solana/kit`. |

See [Installation Guide](./INSTALLATION_GUIDE.md) for usage and optional peer dependencies. These APIs are experimental and are not a wallet security certification.

## Registry exports

- `KeyId`: permanent namespaced identifiers across classic, PQ, and Web3 families. An identifier can be reserved or unsupported.
- `KeyFamily`: `CLASSIC`, `PQ`, and `WEB3`.
- `MajikCompositeKeypair` / `CompositeKeypair`: disposable MJKC v1 container for ordered, independent keypairs; it is not an X.509 composite algorithm.
- `CORE_KEYS`: X25519, Ed25519, ML-KEM-768, and ML-DSA-87.
- `KEY_ALGORITHMS`: immutable metadata for all known identifiers.
- `getAlgorithm(id)`: return registry definition or undefined.
- `knownKeyIds(family?)`: list known identifiers, including reserved/unsupported.
- `enableableKeyIds()`: list implemented stable/experimental identifiers.
- `keyFamilyOf(id)`: return family prefix.

Use `MajikKey.supportedKeys()` at runtime. The [README algorithm matrix](./README.md#algorithms-you-can-combine) is the human-readable registry table.

## RFC 10073 composite signature keys

The following `KeyId` members are registered as dedicated, stored composite
identities:

| KeyId | Algorithm | OID |
|---|---|---|
| `COMPOSITE_ML_DSA_44_ED25519` | ML-DSA-44 + Ed25519 | `1.3.6.1.5.5.7.6.39` |
| `COMPOSITE_ML_DSA_65_ED25519` | ML-DSA-65 + Ed25519 | `1.3.6.1.5.5.7.6.48` |
| `COMPOSITE_ML_DSA_65_ECDSA_P256` | ML-DSA-65 + ECDSA P-256 | `1.3.6.1.5.5.7.6.45` |

Each identifier represents one composite keypair in the account registry.
Component seeds/scalars are derived with profile- and component-specific
HKDF-SHA-512 labels. They are distinct from standalone Ed25519/ML-DSA slots
and from the same component in another composite profile. A composite
identifier does not implicitly create any standalone component slot.

The current 64-byte private representation is internal to the encrypted
Majik Key account store:

- Ed25519 composites: 32-byte ML-DSA seed followed by 32-byte Ed25519 seed.
- ECDSA P-256 composite: 32-byte ML-DSA seed followed by a 32-byte P-256 scalar.

This is not an external PKCS#8 `PrivateKeyInfo`/`OneAsymmetricKey`
serialization. Do not wrap the 64 bytes directly as an RFC 10073 private-key
export. A protocol adapter must construct the encoding required by its
applicable standard.

`getPrivateKey(id)` and `getKeypair(id).private` expose live secret buffers
while the account is unlocked. `lock()` wipes store-owned secret buffers
where the runtime permits and invalidates account-backed handles, but cannot
erase application-created copies. `MajikKeypair.toJSON()`,
`toJSONBase64()`, and `toCBOR()` contain unencrypted private material. Prefer
short scoped operations with `MajikKey.withAutoLock()`; never return secret
bytes or secret-retaining handles from its callback.

See [Composite ML-DSA Key Material](./docs/composite-ml-dsa-65-ed25519.md)
for public/private layouts, lifecycle examples, and security boundaries.

## `MajikKeypair`

A live handle returned by `getKeypair()` or a validated standalone keypair.

- Getters: `id`, `algorithm`, `family`, `purpose`, `status`, `isUnlocked`, `public`, `publicBase64`, `private`.
- `toJSON()`: byte-array JSON with plaintext private key.
- `toJSONBase64()`: Base64 JSON with plaintext private key.
- `toCBOR()`: deterministic CBOR with plaintext private key.
- `MajikKeypair.fromJSON(input)`: import byte-array/Base64 JSON or JSON text.
- `MajikKeypair.fromCBOR(bytes)`: import deterministic CBOR bytes.

Standalone exports are unencrypted. An imported pair passed to `addKeypair()` must match the destination account's original mnemonic-derived key.

## `MajikKeyBackup`

Available from the main entry point or `@majikah/majik-key/backup`.

- `create({ seed, id, language, phrase? })`: create and validate a backup document.
- `fromJSON(input)`: parse JSON backup.
- `fromPNG(file)`: decode MajikByte PNG backup.
- `fromZIP(file)`: locate and validate JSON/PNG backup in ZIP.
- `toJSON()`: return mnemonic backup object.
- `toPNG()`: create PNG backup.
- `toZIP(options?)`: create ZIP backup.
- `suggestedFileName(label?)`: return filename hint.

The seed in these backup formats is plaintext. PNG requires optional `@majikah/majik-bytes`; ZIP requires optional `jszip`.

## `MajikKeyMJKKEY`

- `fromJSON(document)`: validate safe account JSON.
- `fromCBOR(bytes)`: decode CBOR payload without outer header.
- `fromBytes(bytes)`: decode complete MJKKEY container.
- `from(input)`: asynchronously parse Blob/File-like or binary input.
- `toJSON()`: return detached safe account snapshot.
- `toCBOR()`: encode deterministic CBOR payload only.
- `toBytes()`: encode complete binary container.
- `toBlob()`: create Blob with registered media type.
- Static `fileExtension` and `mediaType`: format metadata.

MJKKEY contains encrypted private-key blobs, not plaintext private keys or the mnemonic. See [MJKKEY_SPEC.md](./MJKKEY_SPEC.md).

## Important public types and errors

Account types: `MajikKeyCreateOptions`, `MajikKeyToJSONOptions`, `MajikKeyJSON`, `MajikKeyDangerousJSON`, `MajikKeyMetadata`, `MnemonicJSON`, `MajikKeyIdentity`, `MajikKeyDerivedIdentity`, and `SerializedIdentity`.

Registry types: `KeyId`, `KeyFamily`, `KeyPurpose`, `KeyStatus`, `KeyDerivation`, `KeyEntryJSON`, `KeyAlgorithmDefinition`, and `KeyInfo`.

Keypair types: `MajikKeypairInput`, `MajikKeypairJSON`, `MajikKeypairBase64JSON`, `MajikKeypairJSONInput`, and `MajikKeypairBytesInput`.

Backup types: `BackupSource`, `CreateBackupParams`, `ToZipOptions`, and `BACKUP_FORMAT_VERSION`.

MJKKEY types: `MJKKEYFileLike`, `MJKKEYPayloadCBOR`, `MJKKEYKeyEntryCBOR`, `MJKKEYBackupCBOR`, and MJKKEY constants.

Errors: `MajikKeyError`, `MajikKeyBackupError`, `MissingOptionalDependencyError`, `InvalidBackupJSONError`, `InvalidBackupPNGError`, `InvalidBackupZipError`, and `BackupIntegrityMismatchError`.

For exact overloads and generics, use the package's installed `.d.ts` declarations. This page is a human-readable API map, not a replacement for compiler-checked types.
