# Classical algorithms and keypair composition

## Purpose

Majik Key's classic namespace provides deterministic keypairs for conventional
PKI, X.509, signing, and key-agreement integrations. Every new algorithm has a
permanent namespaced KeyId and a separate derivation context. Existing
legacy-v1 recipes, core keys, composite key IDs, and stored formats are not
changed.

## Classical algorithm registry

| KeyId | Standard / curve | Purpose | Registry maturity |
|---|---|---|---|
| classic:ed25519 | RFC 8032 / RFC 8410 | Signature | Stable; existing |
| classic:x25519 | RFC 7748 / RFC 8410 | Key agreement | Stable; existing |
| classic:ed448 | RFC 8032 / RFC 8410 | Signature | Stable |
| classic:x448 | RFC 7748 / RFC 8410 | Key agreement | Stable |
| classic:ecdsa-p256 | FIPS 186-5, secp256r1 | Signature | Stable |
| classic:ecdsa-p384 | FIPS 186-5, secp384r1 | Signature | Stable |
| classic:ecdsa-p521 | FIPS 186-5, secp521r1 | Signature | Stable |
| classic:rsa-2048 | RFC 8017, e=65537 | Signature | Experimental |
| classic:rsa-3072 | RFC 8017, e=65537 | Signature | Experimental |
| classic:rsa-4096 | RFC 8017, e=65537 | Signature | Experimental |
| classic:ecdsa-secp256k1 | SEC 2 | Signature | Experimental; narrower PKIX/TLS use |
| classic:ecdsa-brainpool-p256r1 | RFC 5639 | Signature | Experimental |
| classic:ecdsa-brainpool-p384r1 | RFC 5639 | Signature | Experimental |
| classic:ecdsa-brainpool-p512r1 | RFC 5639 | Signature | Experimental |

DSA/DSS, RSA below 2048 bits, SHA-1/MD5 signature profiles, and obsolete
curves are not offered for new key generation. Falcon Round 3 remains a
separate post-quantum experimental identifier and is not FN-DSA.

## Deterministic derivation

### Frozen and new derivation contexts

Ed25519 and X25519 keep their existing legacy derivation recipes. New
algorithms use distinct HKDF-SHA-512 contexts based on their permanent KeyId;
one algorithm's seed expansion cannot alter another algorithm's key.

NIST ECDSA P-256, P-384, and P-521 use a C2SP deterministic-keygen style
HMAC_DRBG-SHA-256 process with per-curve personalization. The P-521 scalar
uses the required bit-length truncation. The P-256 profile uses rejection
sampling when the scalar candidate is out of range.

Ed448, X448, secp256k1, and Brainpool curves use the seeded key-generation API
from the pinned Noble Curves dependency.

RSA-2048, RSA-3072, and RSA-4096 use deterministic HMAC_DRBG-SHA-256
candidate generation, two independently generated primes, public exponent
65537, and PKCS#1 RSAPublicKey / RSAPrivateKey DER account material. Primality
testing uses a runtime CSPRNG for Miller-Rabin witnesses. RSA generation and
validation are CPU-intensive; the JavaScript BigInt implementation is not
constant-time and is marked experimental. It is not FIPS 140 validated.

The C2SP deterministic-keygen document describes the deterministic procedures
implemented here; it is not itself a FIPS validation or an algorithm
certification. A deterministic key derived from a mnemonic cannot contain
more entropy than the mnemonic and its derivation inputs. Choose a recovery
phrase with sufficient entropy for the intended security strength.

### X.509 integration notes

The registry provides key material and a purpose classification; it does not
encode SubjectPublicKeyInfo or issue certificates. X.509 consumers must use
the standard AlgorithmIdentifier and public-key encoding for the selected
algorithm. RSA account public/private material is PKCS#1 DER; an X.509 layer
must wrap it in the appropriate standard structures. NIST ECDSA public points
are stored in uncompressed SEC1 form.

Ed448 key generation does not itself guarantee that Majik Signature has an
Ed448 raw-signature handler. A certificate issuer or consumer can use an
algorithm only after the relevant signature provider supports its operation.
X448 is for key agreement and cannot sign a PKCS#10 request or certificate.

## Compose independent keypairs

MajikKey.composeKeypair() packages multiple independent, already stored
keypairs into one ordered MJKC v1 container. It is useful when a consuming
protocol needs to carry a known set of component keypairs together without
changing the identity or derivation of the individual keys.

```ts
import { MajikKey, KeyId } from "@majikah/majik-key";

const account = await MajikKey.create(mnemonic, passphrase, "Hybrid identity", {
  keys: [KeyId.ML_DSA_44, KeyId.SLH_DSA_SHA2_128S],
});

const bundle = account.composeKeypair([
  KeyId.ML_DSA_44,
  KeyId.SLH_DSA_SHA2_128S,
  KeyId.ML_DSA_44,
]);

console.log(bundle.id);
// cmp:pq-ml-dsa-44+pq-slh-dsa-sha2-128s

console.log(bundle.algorithms);
// ["pq:ml-dsa-44", "pq:slh-dsa-sha2-128s"]

const publicBundle = bundle.public;
const privateBundle = bundle.private; // plaintext secret material

const component = bundle.getComponent(KeyId.ML_DSA_44);
component.privateKey.fill(0);

privateBundle.fill(0);
bundle.destroy();
```

### Composition rules

- Input order is preserved; duplicates are removed by first occurrence.
- Two through sixteen distinct components are allowed.
- The call accepts up to 64 input identifiers before de-duplication.
- Every component must exist as a stored keypair on the same account.
- The account must already be unlocked.
- Components must have non-wallet purposes: signature, key agreement, or KEM.
- Mixed-purpose bundles are allowed. `purposes` reports unique purposes in
  first-occurrence order; `purpose` is the single purpose or `"mixed"`.
- Wallet keys, derived views, unsupported keys, and nested native composite
  keys are rejected.
- The generated cmp identifier is descriptive. It is not a permanent KeyId
  and is not an algorithm identifier.

### MJKC v1 encoding

The public and private properties return separate binary bundles. Each begins
with the four-byte ASCII magic value MJKC, version byte 0x01, a kind byte
(0x01 public or 0x02 private), and a two-byte big-endian component count.

Each component is then encoded as:

1. Two-byte big-endian UTF-8 KeyId length.
2. UTF-8 KeyId bytes.
3. Four-byte big-endian key-material length.
4. Component key bytes.

The format is bounded to 16 components, 64 KiB per component, and 2 MiB per
bundle. It is deliberately length-delimited; no assumption is made that
component keys have uniform sizes. MJKC is not DER, PEM, PKCS#8,
SubjectPublicKeyInfo, CMS, or an X.509 certificate structure.

### Native composite KeyIds

Native RFC 10073 composite keys remain separate stored keypairs with their
own domain-separated component derivation. They are not aliases for standalone
component slots and are not reconstructed from them. Retrieve a native
composite directly with:

```ts
const native = account.getKeypair(KeyId.COMPOSITE_ML_DSA_65_ED25519);
```

Do not put a native composite KeyId inside a generic MJKC bundle.

### Cryptographic boundary

A generic MJKC container does not combine signatures, derive a joint public
key, implement a hybrid KEM, bind a transcript, or define downgrade
protection. It must not be represented as an RFC 10073 CompositeSignature
or X.509 SubjectPublicKeyInfo. A protocol that consumes the bundle must
independently specify which algorithms are executed, in what order, how
results are verified, and how algorithm negotiation is authenticated.

## Secret lifecycle

The bundle constructor copies each component's private bytes. The bundle's
private getter returns a new plaintext MJKC byte array; callers must wipe that
copy after use. getComponent() also returns a detached private-key copy.
destroy() and dispose() zero the private byte arrays retained by the bundle
and disable future byte access. JavaScript cannot guarantee forensic erasure
of caller-created copies, garbage-collected copies, or runtime internals.
