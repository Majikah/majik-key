# Majik Key

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-key) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-key) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-key)](https://badge.socket.dev/npm/package/@majikah/majik-key) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKKEY](https://img.shields.io/badge/IANA-vnd.majikah.mjkkey-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjkkey)

[![Zenodo](https://img.shields.io/badge/Technical%20Whitepaper-Zenodo-1682D4?style=for-the-badge&logo=zenodo&logoColor=white)](https://doi.org/10.5281/zenodo.23208491) [![Majikah](https://img.shields.io/badge/Read%20the%20Article-Majikah-EA7F05?style=for-the-badge)](https://majikah.solutions/articles/majik-key-whitepaper)


**Majik Key** turns one BIP-39 recovery phrase into a portable, multi-algorithm cryptographic identity. It manages classical and post-quantum encryption and signing keys, optional Web3 wallet keys, encrypted storage, recovery, and account portability.

A single account can contain **multiple algorithms at the same time**. Select any combination currently implemented by this package; the four core keys are always included on new accounts.

- Local-first key generation and derivation.
- AES-256-GCM encrypted private-key storage, protected by Argon2id on new accounts.
- Deterministic, versioned key derivation from one BIP-39 mnemonic.
- Safe JSON and native `.mjkkey` account portability.
- Recovery backup helpers and standalone keypair serialization.

> Selecting multiple standalone key identifiers stores independent keypairs; it does not combine their outputs. The dedicated RFC 10073 `COMPOSITE_*` identifiers create separate, single-slot composite keypairs with independently derived component material. A consuming protocol must still implement the relevant signature or key-exchange construction and its downgrade-resistant validation rules.

## Install

    npm install @majikah/majik-key

See [INSTALLATION_GUIDE.md](./INSTALLATION_GUIDE.md) for optional dependencies and complete copy-ready workflows.

### CLI Documentation

For the complete command reference, installation instructions, key lifecycle workflows, supported algorithms, passphrase handling, export formats, recovery procedures, automation examples, exit codes, and security guidance, see the dedicated CLI documentation:

[![Read the Majik Key CLI Documentation](https://img.shields.io/badge/Read_the_CLI_Documentation-EA7F05?style=for-the-badge)](./CLI_README.md)


## Quick start

    import { MajikKey, KeyId } from "@majikah/majik-key";

    const mnemonic = await MajikKey.generateMnemonic(256);
    const passphrase = obtainPassphraseFromYourSecretManager();

    const account = await MajikKey.create(mnemonic, passphrase, "Application identity", {
      keys: [
        KeyId.ML_KEM_1024,
        KeyId.ML_DSA_65,
        KeyId.SLH_DSA_SHAKE_128F,
        KeyId.FALCON_512,
        KeyId.ETH,
        KeyId.BTC,
      ],
    });

    console.log(account.fingerprint);
    console.log(account.availableKeys());

    const saved = account.toString(true); // encrypted-at-rest JSON
    account.lock();

    const restored = MajikKey.fromJSON(saved); // imported accounts start locked
    await restored.unlock(passphrase);

Keep the mnemonic offline and separate from the encrypted account file. Never commit recovery phrases, passphrases, or private-key exports.

## Default keys

Every newly created account contains these four stored keypairs:

| Key ID | Algorithm | Purpose | Standard |
|---|---|---|---|
| `classic:x25519` | X25519 | Key agreement / account identity | RFC 7748 |
| `classic:ed25519` | Ed25519 | Classical signatures | RFC 8032 |
| `pq:ml-kem-768` | ML-KEM-768 | Post-quantum key encapsulation | FIPS 203 |
| `pq:ml-dsa-87` | ML-DSA-87 | Post-quantum signatures | FIPS 204 |

Solana (`web3:sol`) is a derived view over the core Ed25519 key, not a separate stored keypair.

## Algorithms you can combine

Pass any number of enableable identifiers in `options.keys`. The option is additive: the four core keys remain included, duplicates are removed, and the registry applies canonical ordering. All stable and experimental stored algorithms below can coexist in one account.

| Family | Key ID / `KeyId` member | Algorithm | Purpose | Status |
|---|---|---|---|---|
| Classic | `classic:x25519` / `X25519` | X25519 | Key agreement | Core |
| Classic | `classic:ed25519` / `ED25519` | Ed25519 | Signing | Core |
| Classic | `classic:ed448` / `ED448` | Ed448 | Signing | Stable, optional |
| Classic | `classic:x448` / `X448` | X448 | Key agreement | Stable, optional |
| Classic | `classic:ecdsa-p256` / `ECDSA_P256` | ECDSA P-256 (secp256r1) | Signing | Stable, optional |
| Classic | `classic:ecdsa-p384` / `ECDSA_P384` | ECDSA P-384 (secp384r1) | Signing | Stable, optional |
| Classic | `classic:ecdsa-p521` / `ECDSA_P521` | ECDSA P-521 (secp521r1) | Signing | Stable, optional |
| Classic | `classic:ecdsa-secp256k1` / `ECDSA_SECP256K1` | ECDSA secp256k1 | Signing | Experimental; limited PKIX/TLS use |
| Classic | `classic:ecdsa-brainpool-p256r1` / `ECDSA_BRAINPOOL_P256R1` | ECDSA brainpoolP256r1 | Signing | Experimental |
| Classic | `classic:ecdsa-brainpool-p384r1` / `ECDSA_BRAINPOOL_P384R1` | ECDSA brainpoolP384r1 | Signing | Experimental |
| Classic | `classic:ecdsa-brainpool-p512r1` / `ECDSA_BRAINPOOL_P512R1` | ECDSA brainpoolP512r1 | Signing | Experimental |
| Classic | `classic:rsa-2048` / `RSA_2048` | RSA-2048 (e=65537) | Signing | Experimental |
| Classic | `classic:rsa-3072` / `RSA_3072` | RSA-3072 (e=65537) | Signing | Experimental |
| Classic | `classic:rsa-4096` / `RSA_4096` | RSA-4096 (e=65537) | Signing | Experimental |
| PQ KEM | `pq:ml-kem-512` / `ML_KEM_512` | ML-KEM-512 | Key encapsulation | Stable, optional |
| PQ KEM | `pq:ml-kem-768` / `ML_KEM_768` | ML-KEM-768 | Key encapsulation | Core |
| PQ KEM | `pq:ml-kem-1024` / `ML_KEM_1024` | ML-KEM-1024 | Key encapsulation | Stable, optional |
| PQ signature | `pq:ml-dsa-44` / `ML_DSA_44` | ML-DSA-44 | Signing | Stable, optional |
| PQ signature | `pq:ml-dsa-65` / `ML_DSA_65` | ML-DSA-65 | Signing | Stable, optional |
| PQ signature | `pq:ml-dsa-87` / `ML_DSA_87` | ML-DSA-87 | Signing | Core |
| PQ composite signature | `pq:composite-ml-dsa-44-ed25519` / `COMPOSITE_ML_DSA_44_ED25519` | ML-DSA-44 + Ed25519 (RFC 10073, OID `.39`) | Composite signing | Stable, optional |
| PQ composite signature | `pq:composite-ml-dsa-65-ed25519` / `COMPOSITE_ML_DSA_65_ED25519` | ML-DSA-65 + Ed25519 (RFC 10073, OID `.48`) | Composite signing | Stable, optional |
| PQ composite signature | `pq:composite-ml-dsa-65-ecdsa-p256` / `COMPOSITE_ML_DSA_65_ECDSA_P256` | ML-DSA-65 + ECDSA P-256 (RFC 10073, OID `.45`) | Composite signing | Stable, optional |
| PQ signature | `pq:slh-dsa-sha2-128s` / `SLH_DSA_SHA2_128S` | SLH-DSA-SHA2-128s | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-sha2-128f` / `SLH_DSA_SHA2_128F` | SLH-DSA-SHA2-128f | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-sha2-192s` / `SLH_DSA_SHA2_192S` | SLH-DSA-SHA2-192s | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-sha2-192f` / `SLH_DSA_SHA2_192F` | SLH-DSA-SHA2-192f | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-sha2-256s` / `SLH_DSA_SHA2_256S` | SLH-DSA-SHA2-256s | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-sha2-256f` / `SLH_DSA_SHA2_256F` | SLH-DSA-SHA2-256f | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-shake-128s` / `SLH_DSA_SHAKE_128S` | SLH-DSA-SHAKE-128s | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-shake-128f` / `SLH_DSA_SHAKE_128F` | SLH-DSA-SHAKE-128f | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-shake-192s` / `SLH_DSA_SHAKE_192S` | SLH-DSA-SHAKE-192s | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-shake-192f` / `SLH_DSA_SHAKE_192F` | SLH-DSA-SHAKE-192f | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-shake-256s` / `SLH_DSA_SHAKE_256S` | SLH-DSA-SHAKE-256s | Hash-based signing | Stable, optional |
| PQ signature | `pq:slh-dsa-shake-256f` / `SLH_DSA_SHAKE_256F` | SLH-DSA-SHAKE-256f | Hash-based signing | Stable, optional |
| PQ signature | `pq:falcon-512` / `FALCON_512` | Falcon-512 (NIST Round 3) | Signing | Experimental |
| PQ signature | `pq:falcon-1024` / `FALCON_1024` | Falcon-1024 (NIST Round 3) | Signing | Experimental |
| Web3 | `web3:btc` / `BTC` | Bitcoin secp256k1 (BIP-32/84) | Wallet | Registry: stable, optional; Web3 API experimental |
| Web3 | `web3:eth` / `ETH` | Ethereum secp256k1 (BIP-32/44) | Wallet | Registry: stable, optional; Web3 API experimental |
| Web3 | `web3:sol` / `SOL` | Solana Ed25519-derived view | Wallet | Stable derived registry view; Web3 API experimental |

### Compose independent keypairs

Majik Key can package multiple stored keypairs into an ordered, versioned bundle:

```ts
const bundle = account.composeKeypair([
  KeyId.ML_DSA_44,
  KeyId.SLH_DSA_SHA2_128S,
  KeyId.ML_DSA_44, // duplicates are ignored
]);

bundle.id;         // cmp:pq-ml-dsa-44+pq-slh-dsa-sha2-128s
bundle.algorithms; // first-occurrence input order
bundle.purposes;  // e.g. ["signature", "kem"]
bundle.purpose;   // "signature", "kem", "key-agreement", or "mixed"
bundle.public;     // MJKC v1 public bundle bytes
bundle.private;    // MJKC v1 plaintext private bundle bytes

const component = bundle.getComponent(KeyId.ML_DSA_44);
// component.privateKey is a detached plaintext secret copy.
component.privateKey.fill(0);

bundle.destroy();  // wipes the bundle's owned private buffers
```

All requested keys must already exist as stored keypairs on the account, the
account must be unlocked. Mixed non-wallet purposes are supported: `purposes`
lists the unique purposes in first-occurrence order, while `purpose` is the
single purpose or `"mixed"` when multiple purposes are present. Wallet-key views
are excluded. Input order is preserved after first-seen
deduplication. A bundle can contain at most 16 distinct components.

This is a **container of independent keypairs**, not a new cryptographic
algorithm, signature combiner, or standardized composite public key. Its
`cmp:` identifier is descriptive and is not a registered `KeyId`. The
MJKC bundle bytes are not DER, PKCS#8, SubjectPublicKeyInfo, or an X.509
certificate representation. A consuming protocol must process its individual
components and define its own authenticated combination rules.

Native RFC 10073 identities remain separate, dedicated keypairs. Retrieve
them directly with `getKeypair(KeyId.COMPOSITE_...)`; do not reconstruct or
alias them from standalone component slots. See
[Classical algorithms and keypair composition](./docs/classical-key-algorithms-and-composition.md).

### Known but not enableable

| Key ID | Algorithm | Status | Reason |
|---|---|---|---|
| `pq:hqc-128`, `pq:hqc-192`, `pq:hqc-256` | HQC | Reserved | No supported implementation in this package version. |
| `pq:fn-dsa-512`, `pq:fn-dsa-1024` | FN-DSA | Reserved | Reserved for a future implementation tracking FIPS 206. |
| `pq:lms` | LMS/HSS | Unsupported | Stateful signing conflicts with mnemonic recovery and multi-device use because one-time signing indices could be reused. |

Falcon Round 3 is **not** FN-DSA or FIPS 206. The identifiers remain distinct. Use `MajikKey.supportedKeys()` as the runtime authority for what the installed version can enable.

RSA and less universally deployed classical curves are marked experimental. RSA uses deterministic seed-derived key generation and PKCS#1 DER key material; its JavaScript BigInt prime-generation path is not constant-time and is not FIPS 140 validated. See the algorithm-specific limitations in the classical-key design document.

### Example: a broad algorithm selection

    const account = await MajikKey.create(mnemonic, passphrase, "Multi-algorithm identity", {
      keys: [
        KeyId.ML_KEM_512, KeyId.ML_KEM_1024,
        KeyId.ML_DSA_44, KeyId.ML_DSA_65,
        KeyId.SLH_DSA_SHA2_128F, KeyId.SLH_DSA_SHAKE_256F,
        KeyId.FALCON_1024, KeyId.BTC, KeyId.ETH,
      ],
    });

Standalone identifiers create independent keypairs under one account. The three RFC 10073 composite identifiers each create one dedicated composite keypair whose components are independently derived and are not reused from standalone slots or another composite profile. Merely selecting the standalone component identifiers does not create a composite signature. See [the composite-key documentation](./docs/composite-ml-dsa-65-ed25519.md) and [CRYPTO_AGILITY.md](./CRYPTO_AGILITY.md).

## Locking and secret access

Imported JSON and MJKKEY accounts start locked. Public metadata remains readable while locked; private-key access requires `unlock(passphrase)`. `withAutoLock()` guarantees a lock after a scoped operation.

    await account.unlock(passphrase);
    const signature = await MajikKey.withAutoLock(account, async (unlocked) => {
      const privateKey = unlocked.getPrivateKey(KeyId.ML_DSA_87);
      return signMessage(privateKey, message);
    });

Do not return secret bytes or handles that retain access to secrets from the callback. Locking wipes store-owned secret buffers where the runtime permits, but cannot guarantee forensic erasure of every copy ever made by JavaScript code.

## Documentation

| Document | Purpose |
|---|---|
| [INSTALLATION_GUIDE.md](./INSTALLATION_GUIDE.md) | Complete developer setup and copy-ready workflows |
| [API_REFERENCE.md](./API_REFERENCE.md) | Public classes, methods, types, and package entry points |
| [CLI_README.md](./CLI_README.md) | CLI commands and automation |
| [SECURITY.md](./SECURITY.md) | Security model, limitations, and vulnerability reporting |
| [CONTRIBUTING.md](./CONTRIBUTING.md) | Local setup and contribution expectations |
| [AGENTS.md](./AGENTS.md) | Instructions for automated coding agents |
| [CRYPTO_AGILITY.md](./CRYPTO_AGILITY.md) | Identifier, derivation, and compatibility contracts |
| [Composite ML-DSA keys](./docs/composite-ml-dsa-65-ed25519.md) | RFC 10073 profiles, component non-reuse, internal key layout, and secret handling |
| [MJKKEY_SPEC.md](./MJKKEY_SPEC.md) | Native binary container specification |

## Compatibility notes

- New accounts use Argon2id. Legacy PBKDF2 accounts remain readable and can be migrated.
- The mnemonic is not stored in the account vault. Keep a separate recovery copy.
- MJKKEY export locks the source account before serialization.
- Mnemonic JSON, recovery backups, dangerous JSON, and standalone keypair exports contain plaintext secrets.

## Package exports

- `@majikah/majik-key` — main account API, registry, keypair handles, backup helpers, and MJKKEY codec.
- `@majikah/majik-key/backup` — backup helpers and related types.
- `@majikah/majik-key/web3` — Web3 integration types.
- `@majikah/majik-key/cli` — CLI module.

---

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](./CONTRIBUTING.md) for the development setup and pull-request process. Please report security vulnerabilities using the private process in [SECURITY.md](./SECURITY.md), not a public issue.

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

- **Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
- **GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
- **Project Repository**: [https://github.com/Majikah/majik-key](https://github.com/Majikah/majik-key)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)

