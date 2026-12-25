# Repository instructions for coding agents

These rules apply to automated agents and contributors working in this repository.

## Project boundaries

- Majik Key is a deterministic BIP-39 multi-key account library. Read README, API_REFERENCE, INSTALLATION_GUIDE, SECURITY, CRYPTO_AGILITY, and MJKKEY_SPEC before changing the related areas.
- Keep key generation and derivation local. Do not add network calls to cryptographic or account lifecycle paths.
- Do not change public behavior, derivation recipes, wire formats, or dependencies unless the task explicitly requires it.
- An identifier existing in \`KeyId\` does not mean it is enabled. Check \`MajikKey.supportedKeys()\` and registry status/implementation flags.

## Cryptographic compatibility

- Released \`KeyId\` values are permanent. Never repurpose one.
- Existing mnemonic-to-key derivation recipes, domain-separation strings, KDF profiles, salt generations, and known-answer vectors are compatibility contracts. Do not edit them in place.
- New algorithms or incompatible recipes require distinct identifiers or explicit versions and test vectors.
- Falcon Round 3 is not FN-DSA/FIPS 206. Keep identifiers and claims separate.
- Do not invent hybrid combiners by concatenating or XORing keys. Hybrid composition belongs to a separately specified consuming protocol.
- Preserve supported legacy reads. Reject unsupported explicit versions rather than guessing.

## Secret handling

- Never log, print, snapshot, or commit mnemonics, passphrases, plaintext private keys, dangerous JSON, or standalone private-key exports.
- Treat \`MajikKeyJSON\` as encrypted-at-rest data. Treat \`MajikKeyDangerousJSON\`, \`MnemonicJSON\`, recovery backup documents, and standalone keypair exports as plaintext secrets.
- Keep lock/unlock atomic. Validate every decrypted private key against its registered public key before committing it to the store.
- Preserve defensive copies, ownership boundaries, and secret-buffer cleanup.
- MJKKEY export must lock the source before serialization; MJKKEY import returns a locked account.
- Do not weaken size limits, canonical encodings, duplicate checks, or structural validation.

## Engineering workflow

- Follow the project's existing TypeScript strictness and module conventions.
- Add regression tests for security and compatibility defects.
- Run focused tests, then the full checks:
      npm run build
      npm run typecheck
      npm test
      npm run lint
- Do not claim a check passed unless it was run and its exit status observed.
- Do not add CI workflows or change release automation unless explicitly requested.
- Keep docs aligned with \`src/index.ts\` and the \`exports\` map in \`package.json\`.
- Public API changes require JSDoc and updates to API_REFERENCE and relevant guides.
- Keep pull requests focused and explain any deviation from the requested scope.

## Review priorities

1. Mnemonic provenance and account fingerprint binding.
2. Public/private keypair correspondence and atomic unlock/import.
3. Key ownership, mutation resistance, and lock-time secret handling.
4. KDF, salt, derivation, and serialization-version compatibility.
5. Malformed, oversized, non-canonical, or future-version input handling.
