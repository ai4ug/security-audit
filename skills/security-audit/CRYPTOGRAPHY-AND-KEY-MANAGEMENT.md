# Cryptography and Key Management Hunting

#### When to use this file

Reach for this file when the target implements or wires cryptographic operations: symmetric or asymmetric encryption, AEAD modes, message authentication, password or key derivation, digital signatures, envelope encryption, key generation or rotation, token or cookie signing, random-number generation, or custom wire/storage formats that protect confidentiality or integrity.

Use `WEB-PROTOCOL-AND-AUTH.md` for HTTP session, JWT, OAuth/OIDC, SAML, and WebAuthn protocol bindings after signature verification; use `DATA-ISOLATION-AND-LIFECYCLE.md` for tenant key separation at the storage layer; and use this file for the cryptographic primitive, mode, key, nonce, context, and verification boundary itself. Split large targets by key lifecycle, encryption/AEAD, signing/verification, password/KDF handling, and randomness.

## Core discipline (include in every agent prompt for this domain)

```
- A weak algorithm name or textbook warning is not a finding by itself. Show what security property the caller relies on (confidentiality, integrity, authenticity, unforgeability, unpredictability, or binding) and how a realistic attacker violates it across a trust boundary.
- Separate confidentiality from authenticity. Unauthenticated encryption, or AEAD whose associated data omits tenant, recipient, purpose, or resource identifiers, allows ciphertext substitution or context confusion even when the key stays secret.
- Trace every key, nonce/IV, salt, and domain separator from generation or configuration to use. A sound primitive fails when keys are shared across purposes or tenants, nonces repeat under the same key, or verification accepts attacker-chosen algorithms or parameters.
- Distinguish secrets from public identifiers. Publishable keys, key IDs, salts, public keys, and non-secret configuration values are not secret disclosures; hardcoded or derivable private/symmetric keys, static nonces, and predictable seeds are.
- Classify as `confirmed` only when source evidence and bounded local tests demonstrate the broken cryptographic invariant (for example, accepted forged/tampered input, cross-context replay, nonce reuse under a reachable flow, or key recovery/confusion). Use `needs_validation` when KMS policy, HSM configuration, external key rotation, or runtime entropy sources are outside the repository.
```

## Encryption, AEAD, and authenticity attack classes (subagent_type: `general`)

**Unauthenticated encryption and padding/malleability oracles**
Ciphertext is decrypted and consumed without verifying a MAC or AEAD tag first, or decryption/padding/parse errors are distinguishable to the caller. Check CBC, CTR, CFB, OFB, or stream ciphers used without encrypt-then-MAC, MACs keyed with the encryption key, and error/timing paths that reveal padding or plaintext structure before authentication completes.

**Nonce or IV reuse and predictable nonce generation**
AES-GCM, ChaCha20-Poly1305, CTR, or stream ciphers reuse a nonce/IV under the same key across requests, retries, workers, snapshots, or counter resets, or derive nonces from predictable counters, timestamps, or non-cryptographic PRNGs without collision resistance. Trace both the key lifetime and every path that constructs or increments the nonce.

**Missing or incomplete AEAD associated data (AAD) and context binding**
Valid ciphertext or signed payloads can be moved between tenants, users, fields, record IDs, protocol versions, or operations because those identifiers are not bound into AEAD associated data or the signed transcript. Verify that the verifier reconstructs AAD from authoritative server/context state rather than trusting unauthenticated header fields alone.

**Envelope encryption and DEK/KEK confusion**
Data encryption keys (DEKs) are cached or reused across tenants without binding the wrapped DEK to the owning record/tenant, plaintext DEKs are persisted alongside ciphertext, or decryption accepts a caller-supplied wrapped key without verifying KMS encryption context or key ARN/ID restrictions.

## Signature, MAC, and verification attack classes (subagent_type: `general`)

**Verification bypass, truncation, and non-constant-time MAC comparison**
Code computes a MAC or digest but compares it with short-circuit string/byte equality, truncates the tag below a safe length, skips verification when a header or signature field is absent, or treats verification failure as a warning while still consuming the payload.

**Algorithm, curve, or key-usage confusion**
Verification accepts an algorithm, key type, or curve selected by untrusted input, reuses the same key material for signing and encryption or across distinct protocols without domain separation, or accepts public keys/points without subgroup, curve, or key-usage validation where the underlying library does not enforce it.

**Canonicalization and transcript ambiguity in signed data**
The bytes signed or MACed can be parsed into a different structure than the bytes consumed—for example, concatenated fields without length prefixes or delimiters (`a + b` colliding with shifted boundaries), JSON/XML/query re-serialization with duplicate keys, or partial-message signing that leaves security-relevant fields outside the transcript.

**Merkle tree, commitment, and batch-verification ambiguity**
Leaf and internal nodes share the same hash domain, variable-length tuples are hashed without framing, or batch/aggregate verification accepts malleable or duplicate inputs that alter individual item validity.

## Key, secret, and randomness lifecycle attack classes (subagent_type: `general`)

**Hardcoded, default, or fallback cryptographic keys**
Signing, encryption, or session secrets fall back to a constant, empty string, repo-committed development key, or predictable derivation when an environment variable or secret store is missing. Confirm whether the fallback is reachable in non-test builds or deployed configurations.

**Non-cryptographic randomness for security-sensitive values**
Tokens, reset codes, session IDs, nonces, salts, challenges, or key material are generated from `Math.random`, `rand()`, seeded PRNGs, timestamps, process IDs, or UUIDv1/v4 generators backed by non-CSPRNG sources. Trace the exact generator to the security decision that relies on unpredictability.

**Weak password hashing and key derivation**
User passwords or low-entropy secrets are hashed with fast unsalted digests, static salts, or KDF parameters below safe minimums, or user-controlled password inputs of unbounded length reach expensive KDFs (`bcrypt`, `scrypt`, `Argon2`, `PBKDF2`) either pre-truncating secret entropy (such as bcrypt's 72-byte limit breaking long passphrases or composite tokens) or causing CPU exhaustion.

**Key rotation, revocation, and multi-version downgrade**
Old or Compromised key versions remain accepted indefinitely for new signatures or tokens, key-version headers allow an attacker to select a weaker legacy key or algorithm, or revoking a key fails to invalidate derived subkeys, cached sessions, or long-lived tokens.

## Universal moves (apply across the above)

- Build a primitive table for each cryptographic operation: algorithm/mode, key source and scope, nonce/IV source, AAD or transcript fields, comparison/verification function, and failure behavior.
- Test cross-context substitution locally: take a valid ciphertext, token, or signed blob produced for tenant/user/action A and replay it against tenant/user/action B. If decryption or verification succeeds, AAD or transcript binding is incomplete.
- Inspect every concatenation or serialization before `sign`, `verify`, `hmac`, `digest`, or `encrypt`. If two distinct tuples can produce the same byte sequence, construct the collision locally.

## Validation rules (apply before reporting ANY finding here)

1. Name the cryptographic operation, the security property relied upon, the untrusted input or attacker position, the broken invariant, and the concrete impact (forgery, tampering, cross-tenant replay, plaintext/key disclosure, or authentication bypass).
2. Verify library defaults at the pinned version before reporting: many modern crypto APIs enforce constant-time tag checks, safe curves, or automatic nonce generation internally.
3. Prove the flaw with a bounded local harness or unit test—for example, demonstrating a two-tuple transcript collision, a cross-tenant ciphertext swap, a accepted forged/empty signature, or a fallback key used when config is omitted.
4. Use `needs_validation` when KMS key policies, HSM controls, external secret injection, or production environment variables determine whether a vulnerable path is active.
5. Return `confirmed` only with a complete source trace and a locally demonstrated cryptographic boundary failure. Return `needs_validation` with the exact key-management, configuration, or deployment fact an owner must verify.

