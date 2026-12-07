# Crypto-agility and key-format evolution

This document records the compatibility contract for @majikah/majik-key.
It complements SECURITY.md; it does not define a wire protocol for Majik Message,
Majik Signature, or any other consumer.

## Identifiers are permanent

A KeyId identifies a specific algorithm and role. Once released, it MUST NOT
be reused for a different algorithm, standardized successor, parameter set, or
semantics. Experimental algorithms retain their historical identifiers as
provenance. In particular, Falcon is not FN-DSA: a future FN-DSA implementation
must receive a new identifier and a distinct registry definition.

A derivation record identifies the recipe used for a key. Existing recipes are
immutable. Changes to seed expansion, domain-separation strings, hash/KDF,
parameter set, or output interpretation require a new derivation version and
known-answer vectors. A new optional algorithm must not alter keys already
derived from the same mnemonic.

## Version boundaries

The library has independent version boundaries:

| Boundary | Governs | Compatibility rule |
|---|---|---|
| KDF version/profile | Derivation of vault encryption keys | Explicit supported identifiers only; no unknown-version fallback |
| Backup KDF and salt versions | Mnemonic-verification backup decryption | Missing version means the documented legacy form only |
| Key derivation scheme/version | Algorithm-specific seed-to-key recipe | Immutable recipes and known-answer vectors |
| Key registry version (keysVersion) | JSON registry schema | Explicit unsupported versions fail closed |
| MJKKEY container version | Outer framing and length fields | Decoder must reject unsupported values |
| MJKKEY payload version | CBOR root-map schema | Decoder must reject unsupported values |

A KDF version is a profile, not merely an algorithm name. Argon2id memory,
iterations, parallelism, salt construction, and output length jointly determine
the output. Changing any of those parameters requires a new profile identifier,
a migration plan, and test vectors. Do not silently update the parameters behind
an existing KDF version.

## Runtime state and KDF profile invariants

The key registry, derivation implementations, algorithm identifiers, KDF profile
records, and MJKKEY magic bytes are immutable at runtime. Account-private
material and the KeyStore slot map use JavaScript runtime-private fields;
TypeScript's compile-time-only private modifier is not sufficient for
cryptographic state.

Slot and public-key inspection APIs return detached snapshots. APIs explicitly
named for secret access (such as getSecretKey(), peekSecretKey(), and
exportSecrets()) expose sensitive bytes by design; callers must not mutate
live secret references and must zero any exported copies they own.

KDF profiles are purpose-specific and immutable. Vault and mnemonic-backup
profiles have separate parameter records even when they share a KDF version
number. Memory, iterations, parallelism, output length, salt construction, and
algorithm together form the profile. A parameter change requires a new profile
identifier, compatibility reader, migration path, and known-answer vectors.

## Post-quantum and hybrid boundaries

The presence of ML-KEM, ML-DSA, or SLH-DSA key material does not make an
application protocol post-quantum secure by itself. Consuming protocols must
specify authenticated algorithm negotiation, downgrade protection, transcript
and context binding, key confirmation where appropriate, and a reviewed
hybrid-combiner construction when classical and post-quantum secrets are used
together. Do not build a hybrid combiner by ad hoc concatenation or XOR.

Majik Key owns identity material, deterministic derivation, serialization, and
keypair integrity. It does not silently select a protocol fallback when an
algorithm is unavailable or when an unknown registry value is encountered.

## Cross-language compatibility

The TypeScript and Rust implementations should share machine-readable
known-answer vectors for:

- mnemonic and seed-to-key derivation for every supported KeyId;
- each derivation scheme and version;
- KDF profiles and backup-version compatibility;
- serialized JSON and MJKKEY fixtures, including malformed and unknown-version
  cases.

A change to a cross-language recipe or format is not ready until both
implementations can reproduce the same vectors. Unknown explicit versions must
be rejected, not interpreted as a legacy version.
