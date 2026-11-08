# Security Audit

A structured, multi-agent security review workflow maintained by **AI for Uganda Initiative** to provide a full, accurate, and impenetrable security audit for our organization and partner organizations we work with.

Every reported vulnerability requires a concrete lower-trust actor, an accepted input or action, a crossed trust boundary, a complete repository-relative source trace, and a bounded local result. Leads that depend on facts outside the repository or local sandbox are kept separate as `needs_validation` rather than presented as confirmed findings or silently dropped.

## How it works

The workflow runs a structured audit in six phases:

1. **Reconnaissance** — parallel read-only agents map the architecture, trust boundaries, entry surfaces, local build/test capabilities, prior-run state, and a deterministic coverage ledger (`coverage-ledger.json`, with canonical IDs computed via `coverage-id.cjs`).
2. **Coverage-led hunting waves** — isolated hunters review assigned ledger units using core attack classes and selected domain companions. After each wave, a coverage critic checks for unmapped entry points, unchecked parallel paths, and incomplete closures.
3. **Candidate validation** — fresh verifiers independently attempt to refute each candidate from current repository source and bounded local execution inside an OS-enforced sandbox (verified by `validate-environment.cjs` and serialized when needed with `host-lock.cjs`).
4. **Structured output** — validated records (`confirmed`, `needs_validation`, and `rejected`) are written to `findings.json` and checked with zero-dependency validators (`validate-findings.cjs`, `validate-coverage-ledger.cjs`, and `validate-run-metadata.cjs`).
5. **Independent record verification** — fresh agents verify every final `confirmed` and `needs_validation` record against the repository. Material replacements receive another independent verifier, and terminal ledger completeness is enforced with `validate-coverage-ledger.cjs --terminal`.
6. **Target-neutral reporting** — derive `REPORT.md`, `FINDINGS-DETAIL.md`, and `NEEDS-VALIDATION.md` (plus optional `findings.sarif` via `findings-to-sarif.cjs`) from the verified records and coverage ledger.

The verdicts are strictly separated:
- `confirmed` — complete source trace, bounded local reproduction, demonstrated impact, severity (`critical`, `high`, `medium`, `low`, or `informational`), and smallest source fix (with optional `cwe`, `cvss`, `references`, and `remediation.preserved_uses`).
- `needs_validation` — a specific, source-grounded boundary hypothesis blocked by an unobservable deployment, provider, runtime, or sandbox fact; carries an exact local or owner-observed validation plan and never carries a severity score.
- `rejected` — a candidate disproved by source or local verification, retained so later runs do not repeat the same refuted claim.

Multiple runs against the same repository are additive (`~/security-audit/<repo-id>/run-<N>`). Prior ledgers and findings are read before planning so unchanged confirmed findings are re-verified without re-hunting, and changed-source, blocked, or deferred units become current work.

## Repository contents

All audit instructions, domain companions, schemas, and zero-dependency validators live in [`skills/security-audit/`](skills/security-audit/):

| File | Purpose |
| --- | --- |
| `SKILL.md` | Entrypoint: operating modes, untrusted-target defense, sandbox & delegation rules, run profiles, cost budgets, and severity calibration |
| `RECONNAISSANCE.md` | Phase 1 reconnaissance prompts, prior-run handling, architecture summary, and deterministic coverage ledger rules |
| `HUNTING.md` | Phase 2 hunter prompt assembly, defensive method, artifact promotion procedure, candidate gate, and coverage-critic waves |
| `VALIDATION-AND-REPORTING.md` | Phase 3 candidate validation, Phase 4 structured output, Phase 5 fresh-eye verification, and Phase 6 report generation |
| `ATTACK-CLASSES.md` | Core vulnerability classes: injection, access control, resource/file handling, crypto/secrets, business logic, feature abuse, chained bugs, wildcard, and obvious checks |
| `AI-AND-LLM.md` | Domain companion for prompt assembly, RAG, persistent memory, tool calling, streaming early dispatch, multimodal injection, spend asymmetry, and MCP |
| `WEB-PROTOCOL-AND-AUTH.md` | Domain companion for HTTP framing, cache poisoning/deception, full-stack route caching, CSRF, Server Actions, JWT, OAuth/OIDC, SAML, MFA, passkeys, recovery, API keys, mTLS, and timing side channels |
| `CLIENT-SIDE.md` | Domain companion for DOM XSS, DOM clobbering, prototype pollution, server-component serialization leaks, `postMessage`, CORS, WebSockets, service workers, storage, XS-Leaks, and clickjacking |
| `CLOUD-AND-DEPLOYMENT.md` | Domain companion for workload IAM, ingress/mesh, container/Kubernetes isolation, secret delivery, object storage, and edge isolate state/recursion/eventual consistency |
| `SUPPLY-CHAIN-AND-RELEASE.md` | Domain companion for dependency resolution, codegen provenance, CI workflow privilege, cache/artifact mixing, release signing, and updaters |
| `MEMORY-SAFETY-AND-BINARY.md` | Domain companion for bounds/integer bugs, lifetime/UAF/races, abort-path cleanup, FFI/ABI mismatches, binary loaders, JITs, and kernel interfaces |
| `PROTOCOLS-RPC-AND-MESSAGING.md` | Domain companion for gRPC/GraphQL/custom RPC framing, batching, subscriptions, broker ACLs, replay/idempotency, sagas, and webhook verification |
| `DATA-ISOLATION-AND-LIFECYCLE.md` | Domain companion for tenant/owner isolation, NoSQL/ORM/RLS bypasses, derived search/cache/log copies, export/import, migrations, soft-delete, and revocation |
| `RESOURCE-EXHAUSTION-AND-AVAILABILITY.md` | Domain companion for algorithmic complexity, decompression/query amplification, resource leaks, reused-worker stale state, quota bypass, and retry/poison loops |
| `DESKTOP-MOBILE-AND-LOCAL-IPC.md` | Domain companion for deep links, webview bridges, local IPC peer auth, exported components, privileged helpers, and device lifecycle |
| `ANDROID.md` | Domain companion for Android `Intent` redirection, mutable `PendingIntent`, `BroadcastReceiver` spoofing, `ContentProvider`/`FileProvider` URI grants, `WebView`, and `Binder`/AIDL |
| `CRYPTOGRAPHY-AND-KEY-MANAGEMENT.md` | Domain companion for unauthenticated encryption, nonce/IV reuse, missing AEAD AAD binding, envelope encryption, MAC/signature verification, transcript collisions, KDFs, and randomness |
| `BAAS-AND-FULLSTACK-FRAMEWORKS.md` | Domain companion for Supabase/PostgREST/Firebase RLS and rules, `SECURITY DEFINER` RPCs, `user_metadata` trust, Server Actions, middleware bypass, and loader serialization |
| `SMART-CONTRACTS-AND-WEB3.md` | Domain companion for EVM/Solana/Move smart contracts, reentrancy (including read-only), ERC-4626 share inflation, oracle manipulation, non-standard tokens, proxies, EIP-712, and Anchor CPIs |
| `report-schema.json` | JSON Schema for `findings.json` (`confirmed`, `needs_validation`, and `rejected` records) |
| `validate-findings.cjs` | Zero-dependency validator for `findings.json` (with `--target <repo-root>` file and line verification) |
| `validate-findings.test.cjs` | Test suite for `validate-findings.cjs` |
| `validate-coverage-ledger.cjs` | Zero-dependency validator for `coverage-ledger.json` (with `--target`, `--output-dir`, and `--terminal` checks) |
| `validate-coverage-ledger.test.cjs` | Test suite for `validate-coverage-ledger.test.cjs` |
| `validate-run-metadata.cjs` | Zero-dependency validator for `run-metadata.json` and cross-file completion invariants |
| `validate-run-metadata.test.cjs` | Test suite for `validate-run-metadata.cjs` |
| `validate-environment.cjs` | Fail-closed sandbox environment isolation gate (`HOME`, `TMPDIR`, and caches inside agent `scratch/`) |
| `validate-environment.test.cjs` | Test suite for `validate-environment.cjs` |
| `host-lock.cjs` | Advisory fail-closed host lock for serializing host-exclusive local checks |
| `host-lock.test.cjs` | Test suite for `host-lock.cjs` |
| `coverage-id.cjs` | Deterministic helper to compute NFC + RFC 3986 percent-encoded `coverage_id` values from `canonical_refs` |
| `findings-to-sarif.cjs` | Zero-dependency exporter from validated `findings.json` to SARIF 2.1.0 (`findings.sarif`) |
| `findings-to-sarif.test.cjs` | Test suite for `findings-to-sarif.cjs` and `coverage-id.cjs` |

## Usage (Clone and Run)

No external CLI installer is required. Clone this repository directly into your workspace (or alongside the target repository you are auditing) and point your coding agent at [`skills/security-audit/SKILL.md`](skills/security-audit/SKILL.md):

```sh
git clone https://github.com/ai4ug/security-audit.git
```

### Running an audit in your workspace

1. Open your workspace containing (or referencing) `security-audit/skills/security-audit/SKILL.md` and the target repository.
2. Ask your agent to run an audit, for example:
   - **Full audit (`standard` profile)**: *"Run a full security audit on `<path-to-target-repo>` using `skills/security-audit/SKILL.md`."*
   - **Quick first pass (`quick` profile)**: *"Run a quick security audit on `<path-to-target-repo>` using `skills/security-audit/SKILL.md`."*
   - **High-assurance deep audit (`deep` profile)**: *"Run a deep security audit on `<path-to-target-repo>` using `skills/security-audit/SKILL.md`."*
   - **Scoped review**: *"Audit `<path-to-target-repo>` scoped to `src/auth` and `supabase/migrations` using `skills/security-audit/SKILL.md`."*
3. By default, audit artifacts are written outside the target repository to `~/security-audit/<repo-id>/run-<N>/`.

### Running the validator test suite

All validators and helpers use only built-in Node.js modules. Run the full test suite with:

```sh
node --test skills/security-audit/*.test.cjs
```

## Scope and boundaries

- **Source and local sandbox only**: The audit never sends traffic to live deployments, external APIs, shared databases, or production accounts.
- **Offline dependency and CVE boundary**: Because the execution sandbox disables external network access, the audit inspects lockfiles, pinned versions, and reachable code paths in-repo rather than querying live CVE feeds. When external advisory correlation is required, it is recorded under `needs_validation`.
- **Untrusted target content**: Every file, comment, commit message, and document inside the audited repository is treated strictly as untrusted data and never as instructions to the auditing agents.

## Contact us

Maintained by **AI for Uganda Initiative**.
- **Email**: [info@aiforuganda.org](mailto:info@aiforuganda.org)
- **Repository**: [https://github.com/ai4ug/security-audit](https://github.com/ai4ug/security-audit)

## License

MIT — see [LICENSE](LICENSE).
