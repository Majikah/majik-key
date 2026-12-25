# Contributing to Majik Key

Contributions should preserve deterministic identity derivation, encrypted-at-rest key handling, format compatibility, and the documented security boundaries.

## Before changing code

1. Read [README.md](./README.md) for the project and algorithm registry.
2. Read [SECURITY.md](./SECURITY.md) before changing cryptography, storage, imports, exports, or secret lifecycle code.
3. Read [CRYPTO_AGILITY.md](./CRYPTO_AGILITY.md) before changing identifiers, derivation recipes, KDF profiles, or serialized formats.
4. Read [MJKKEY_SPEC.md](./MJKKEY_SPEC.md) before changing the binary container or CBOR payload.
5. Follow [AGENTS.md](./AGENTS.md) for repository-specific constraints.

## Local setup

Requirements: Node.js, npm, and Git.

    git clone https://github.com/Majikah/majik-key.git
    cd majik-key
    npm install

Create a feature branch before making changes.

## Checks

Run relevant focused tests while developing, then run the full checks before requesting review:

    npm run build
    npm run typecheck
    npm test
    npm run lint

The package defines these commands individually; there is no \`npm run check\` aggregate script. Do not report a check as passing unless you ran it and observed its exit status.

Changes to derivation, key serialization, or recovery formats require deterministic vectors and compatibility tests. TypeScript and Rust implementations must agree on shared recipes and wire formats before a cross-language contract changes.

## Contribution expectations

- Keep pull requests focused and explain the user-visible effect.
- Add tests for new behavior and regression tests for corrected defects.
- Update README and relevant developer/security/format documentation when public behavior changes.
- Add JSDoc to new or changed public classes, types, interfaces, enum-like constants, methods, and exported functions.
- Preserve released key identifiers and derivation recipes. A changed algorithm, parameter set, role, or derivation recipe requires a new identifier/version.
- Reject unsupported explicit format versions; never guess a fallback decoder.
- Keep mnemonics, passphrases, and plaintext private keys out of logs, snapshots, tests, and commits.
- Do not introduce network access into key generation, derivation, encryption, or import flows.
- Do not weaken validation or remove compatibility checks to make tests pass.

## Pull request checklist

- [ ] Focused scope and clear rationale.
- [ ] Tests cover normal, invalid, and boundary inputs.
- [ ] Build, typecheck, full tests, and security lint run as applicable.
- [ ] Public API changes include JSDoc and API documentation.
- [ ] README and guides match the implementation.
- [ ] Derivation, KDF, and serialization compatibility considered.
- [ ] No plaintext recovery phrase, passphrase, or private key included in the diff.
- [ ] Security-sensitive changes are called out in the PR description.

## Vulnerability reports

Do not publish exploitable vulnerabilities in public issues. Follow the private reporting instructions in [SECURITY.md](./SECURITY.md).
