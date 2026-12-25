# Installation and Developer Guide

This guide explains common Majik Key workflows in plain language and provides TypeScript examples you can adapt directly. Examples build on variables introduced earlier. Imports are repeated where useful and can be consolidated when you put the examples in one file. Application-specific functions such as `obtainPassphraseFromYourSecretManager`, `writePrivateFile`, and `signMessage` are placeholders for your secure input, storage, and signing code.

## 1. Install

    npm install @majikah/majik-key

The package is ESM. Use it from a TypeScript/JavaScript project that supports ESM imports.

### Optional integrations

| Feature | Optional peer package |
|---|---|
| Bitcoin helpers | `@scure/btc-signer` |
| Solana helpers | `@solana/kit` |
| PNG backup support | `@majikah/majik-bytes` |
| ZIP backup support | `jszip` |

Install only the optional packages for the features you use. To install all four optional integrations at once:

    npm install @scure/btc-signer @solana/kit @majikah/majik-bytes jszip

## 2. Generate a recovery phrase

A recovery phrase (mnemonic or seed phrase) is the human-readable starting point from which account keys are derived. Anyone with the phrase can recreate the same identity. Store it offline and never log it.

    import { MajikKey } from "@majikah/majik-key";

    const mnemonic12 = await MajikKey.generateMnemonic();      // 128-bit entropy, 12 words
    const mnemonic24 = await MajikKey.generateMnemonic(256);   // 256-bit entropy, 24 words

    if (!MajikKey.validateMnemonic(mnemonic24)) {
      throw new Error("Mnemonic has an invalid basic format");
    }

The shape helper does not perform the full wordlist/checksum validation. Account creation and import perform full BIP-39 validation. The public API generates recovery phrases; it does not expose a general-purpose raw BIP-39 seed-byte export. Account derivation uses the phrase internally.

## 3. Create an account

The account stores public keys and encrypted private-key material. The passphrase protects the private keys while stored. New accounts use Argon2id.

    import { MajikKey } from "@majikah/majik-key";

    const mnemonic = await MajikKey.generateMnemonic(256);
    const passphrase = obtainPassphraseFromYourSecretManager();

    const account = await MajikKey.create(mnemonic, passphrase, "Production identity");

    console.log(account.fingerprint);
    console.log(account.availableKeys());
    console.log(account.isUnlocked); // create() returns an unlocked account

Do not hard-code a production passphrase. Keep the recovery phrase separate from the encrypted account file.

## 4. Choose and combine algorithms

Every new account automatically includes X25519, Ed25519, ML-KEM-768 (FIPS 203), and ML-DSA-87 (FIPS 204). Add any number of optional identifiers with `options.keys`.

    import { MajikKey, KeyId } from "@majikah/majik-key";

    const account = await MajikKey.create(mnemonic, passphrase, "Multi-algorithm identity", {
      keys: [
        KeyId.ML_KEM_512,
        KeyId.ML_KEM_1024,
        KeyId.ML_DSA_44,
        KeyId.ML_DSA_65,
        KeyId.SLH_DSA_SHA2_128F,
        KeyId.SLH_DSA_SHAKE_256F,
        KeyId.FALCON_512,
        KeyId.FALCON_1024,
        KeyId.BTC,
        KeyId.ETH,
      ],
    });

The option is additive: core keys remain included, duplicates are removed, and identifiers are stored in registry order. Use `MajikKey.supportedKeys()` to ask the installed version what it can enable. See the [README matrix](./README.md#algorithms-you-can-combine) for every stable, experimental, reserved, and unsupported identifier.

One account holding multiple algorithms is not automatically a hybrid signature or key exchange. A consuming protocol must define and review authenticated negotiation, downgrade protection, transcript binding, and the combiner. Do not concatenate or XOR keys to invent a hybrid construction.

## 5. Inspect public keys and key metadata

    import { KeyId } from "@majikah/majik-key";

Public-key information is available while the account is locked. Private-key access requires an unlocked account.

    console.log(account.hasKey(KeyId.ML_DSA_87));
    console.log(account.hasKeys([KeyId.ED25519, KeyId.ML_DSA_87]));
    console.log(account.missingKeys());
    console.log(account.availableKeys({ family: "pq" }));
    console.log(account.listKeys()); // metadata only

    const publicKey = account.getPublicKey(KeyId.ML_DSA_87); // Uint8Array

A keypair handle reads through the owning account. Its private getter stops working as soon as the account is locked.

    const pair = account.getKeypair(KeyId.ML_DSA_87);
    const publicBytes = pair.public;
    const privateBytes = pair.private; // requires unlocked account; live secret material

Use private bytes immediately and avoid unnecessary copies.

## 6. Lock and unlock

Locking wipes store-owned decrypted private-key buffers where the runtime permits. Unlocking decrypts and validates every stored key atomically.

    account.lock();
    console.log(account.isLocked); // true

    await account.unlock(passphrase);
    console.log(account.isUnlocked); // true

    const secretKey = account.getPrivateKey(KeyId.ML_DSA_87);

Lock the account as soon as private-key operations are finished. Locking cannot guarantee forensic erasure of every copy made by application code or the JavaScript runtime.

### Automatically lock with `withAutoLock`

This helper requires an already-unlocked account. It waits for the callback to finish and locks in a `finally` block, even if the callback throws.

    await account.unlock(passphrase);

    const signature = await MajikKey.withAutoLock(account, async (unlocked) => {
      const privateKey = unlocked.getPrivateKey(KeyId.ML_DSA_87);
      return signMessage(privateKey, message);
    });

    console.log(account.isLocked); // true after callback completion

Do not return secret bytes, live keypair handles, or other objects that preserve access to secrets. Return an operation result such as a signature instead. The helper does not unlock the account for you.

## 7. Save and restore safe account JSON

`toJSON()` and `toString()` contain public metadata and encrypted private-key blobs. They do not contain decrypted private keys or the plaintext mnemonic.

    const jsonText = account.toString(true);
    await writePrivateFile("account.majik-key.json", jsonText);

    const restored = MajikKey.fromJSON(jsonText);
    console.log(restored.isLocked); // true
    await restored.unlock(passphrase);

Use protected storage and access controls even for encrypted account files.

## 8. Export and import a native .mjkkey file

MJKKEY is a compact binary account format using deterministic CBOR. It contains encrypted secret-key blobs, not plaintext private keys or the mnemonic.

    const file = account.toMJKKEY();        // Blob
    // or: const bytes = account.toMJKKEYBytes(); // Uint8Array

    // Both export methods lock the source before serializing.
    console.log(account.isLocked); // true

    const imported = await MajikKey.fromMJKKEY(file);
    console.log(imported.isLocked); // true
    await imported.unlock(passphrase);

If you need to keep using the original account after export, explicitly unlock it again. See [MJKKEY_SPEC.md](./MJKKEY_SPEC.md).

## 9. Encrypted mnemonic-verification backup

This backup is encrypted. The import flow checks that the supplied phrase belongs to the account, then derives a fresh account protected by the new passphrase.

    await account.unlock(passphrase);
    const encryptedBackup = await account.exportMnemonicBackup(mnemonic);
    account.lock();

    const recovered = await MajikKey.importFromMnemonicBackup(
      encryptedBackup,
      mnemonic,
      newPassphrase,
      "Recovered identity",
    );

## 10. JSON, PNG, and ZIP recovery backups

    import { MajikKey } from "@majikah/majik-key";

`MajikKeyBackup` packages a recovery phrase in a portable backup object. Its seed is plaintext, so the JSON, PNG, and ZIP outputs are all sensitive recovery credentials.

    import { MajikKeyBackup } from "@majikah/majik-key";

    const backup = MajikKeyBackup.create({
      seed: mnemonic,
      id: account.backup,
      language: account.mnemonicLanguage,
    });

    const backupJson = backup.toJSON(); // contains plaintext seed words
    await writePrivateFile("recovery-backup.json", JSON.stringify(backupJson));

    const png = await backup.toPNG(); // requires @majikah/majik-bytes
    const zip = await backup.toZIP({ label: account.label }); // requires jszip

Import and rebuild an account:

    const parsed = MajikKeyBackup.fromJSON(JSON.parse(backupText));
    // Or: await MajikKeyBackup.fromPNG(pngFile)
    // Or: await MajikKeyBackup.fromZIP(zipFile)

    const rebuilt = await MajikKey.fromMnemonicJSON(
      parsed.toJSON(),
      newPassphrase,
      "Restored identity",
    );

The restored account is unlocked. Lock it after completing the recovery operation. A file is not encrypted merely because it is JSON, PNG, or ZIP.

## 11. Plaintext mnemonic JSON export

`toMnemonicJSON()` is a seed export, not an encrypted account format. It requires an unlocked account and returns the recovery phrase as a word array. An optional passphrase argument is also included as plaintext.

    await account.unlock(passphrase);
    const document = account.toMnemonicJSON(mnemonic);
    // document.seed contains the plaintext recovery phrase.
    await writePrivateFile("one-time-transfer.json", JSON.stringify(document));
    account.lock();

    const rebuilt = await MajikKey.fromMnemonicJSON(
      document,
      newPassphrase,
      "Imported identity",
      { keys: [KeyId.ETH, KeyId.SLH_DSA_SHAKE_128F] },
    );

Use only for a protected one-time transfer. Prefer safe account JSON or MJKKEY for ordinary at-rest storage.

## 12. Export and import standalone keypairs

    import { KeyId, MajikKeypair } from "@majikah/majik-key";

Standalone keypair formats contain unencrypted private keys. Protect every export as you would the recovery phrase.

    await account.unlock(passphrase);
    const pair = account.getKeypair(KeyId.ML_DSA_87);

    const byteArrayJson = pair.toJSON();
    const base64Json = pair.toJSONBase64();
    const cborBytes = pair.toCBOR();

    const fromArrays = MajikKeypair.fromJSON(byteArrayJson);
    const fromBase64 = MajikKeypair.fromJSON(base64Json);
    const fromCbor = MajikKeypair.fromCBOR(cborBytes);
    account.lock();

To add a standalone pair to an account, the library verifies that it matches the account's original mnemonic and that the passphrase authorizes the change.

    await account.unlock(passphrase);
    const addedId = await account.addKeypair(fromCbor, mnemonic, passphrase);
    account.lock();

This is not a generic import path for unrelated keys. The key must be a supported stored algorithm and must be deterministically derived from the same account mnemonic.

## 13. Add algorithms to an existing account

    import { KeyId } from "@majikah/majik-key";

The library does not keep the mnemonic. Supply the original phrase and current passphrase to derive additional keys. The account must use Argon2id; migrate a legacy account first.

    if (!account.isArgon2id) {
      await account.migrate(passphrase);
    }

    const added = await account.addKeys(
      [KeyId.ML_KEM_1024, KeyId.ML_DSA_65, KeyId.ETH],
      mnemonic,
      passphrase,
    );

Existing keys are skipped. The library verifies the mnemonic against the account's X25519 identity and verifies the vault passphrase before adding anything.

## 14. Change a passphrase or migrate an older account

Change the passphrase:

    await account.unlock(currentPassphrase);
    await account.updatePassphrase(currentPassphrase, newPassphrase);
    // Account remains unlocked after a successful change.
    account.lock();

Migrate a legacy PBKDF2 account to Argon2id without changing the passphrase:

    await account.migrate(passphrase);
    console.log(account.isArgon2id); // true after migration

Migration does not add missing algorithms. Use `addKeys()` with the original mnemonic for that.

## 15. Dangerous JSON for controlled server-side injection

    import { MajikKey } from "@majikah/majik-key";

`toDangerousJSON()` exports raw, unencrypted private keys in Base64 fields. It requires an unlocked account. `fromDangerousJSON()` reconstructs an unlocked account without passphrase-based decryption.

Only use this narrow workflow when loading an identity from a trusted secrets manager into a controlled server process. Never write dangerous JSON to ordinary disk, logs, databases, or source control.

    await account.unlock(passphrase);
    const dangerous = account.toDangerousJSON();
    // Send directly to a trusted secret manager; never log it.

    const injected = MajikKey.fromDangerousJSON(dangerous); // already unlocked
    injected.lock();
    account.lock();

Anyone holding dangerous JSON has control of the account.

## 17. Verify a passphrase without unlocking

    const valid = await account.verify(candidatePassphrase);
    // true or false; the account lock state is not changed.

## 16. Optional Web3 wallet integrations

Bitcoin, Ethereum, and Solana integrations are annotated experimental. Select `KeyId.BTC` and/or `KeyId.ETH` when creating an account. Solana is a derived view over the core Ed25519 key.

    import { KeyId, MajikKey } from "@majikah/majik-key";

    const account = await MajikKey.create(mnemonic, passphrase, "Wallet identity", {
      keys: [KeyId.BTC, KeyId.ETH],
    });

    // Ethereum's EIP-55 address is public information and works while locked.
    const ethereumAddress = account.getEthereumAddress();

    await account.unlock(passphrase);

    // Private exports: treat WIF and private-key hex as wallet credentials.
    const bitcoinWif = account.getBitcoinWIF();
    const ethereumPrivateKeyHex = account.getEthereumPrivateKeyHex();

    // Solana address derives from the account's Ed25519 key.
    const solanaAddress = account.getSolanaAddress();

    account.lock();

Bitcoin's stored account key uses Majik's domain-separated derivation path. It is not the standard BIP-84 path used by generic wallets. If you explicitly need the standard BIP-84 key for this mnemonic, use the separate static helper; its returned private key is raw secret material and should be cleared after use.

    const standardBitcoin = await MajikKey.deriveStandardBitcoinFromMnemonic(mnemonic);
    const standardBitcoinPublicKey = standardBitcoin.publicKey;
    const standardBitcoinPrivateKey = standardBitcoin.privateKey;

    // Use the private key only for the immediate wallet operation.
    standardBitcoinPrivateKey.fill(0);

Solana's default key is derived from the Ed25519 secret using a separate derivation step. If an integration explicitly requires reusing the message-signing Ed25519 key itself, request `reuseMessageKey: true`. The Base58 address helper does not require `@solana/kit`; creating a native `@solana/kit` keypair does.

    await account.unlock(passphrase);
    const solanaKeypair = await account.getSolanaKeypair();
    const solanaAddressAgain = account.getSolanaAddress();
    account.lock();

The Bitcoin address helper may require the optional `@scure/btc-signer` package; Solana keypair creation lazily loads `@solana/kit`. The Web3 namespace is available only when the account is unlocked and its Solana source key is available. Avoid exporting raw wallet private keys unless the receiving wallet or operation requires it.

## Security checklist

- Keep the recovery phrase offline and separate from the encrypted account file.
- Use a strong, unique passphrase; never hard-code it or log it.
- Lock accounts after private-key operations; prefer `withAutoLock()` for scoped work.
- Treat mnemonic JSON, recovery backups, dangerous JSON, and standalone keypair exports as plaintext secrets.
- A successful parse does not prove who created a file or whether its account is trusted.
- Use `MajikKey.supportedKeys()`; reserved identifiers are not enableable.
- Do not claim a multi-key account is a hybrid protocol unless the consuming protocol defines and reviews the combination.

See [SECURITY.md](./SECURITY.md) for the full security model and vulnerability reporting process.
