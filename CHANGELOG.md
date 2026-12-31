# Changelog

All notable changes to Assay are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/).
This project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Breaking

See the [claim gate migration guide](docs/claim-review-migration.md).

- `assay verify-pack --require-claim-pass` now needs rules you approved, via
  `--rules` or `--lock`, and passes only if the evidence satisfies them. Without
  rules it exits 1. To keep relying on the signer's own verdict, use the new
  `--require-attested-pass`.
- A critical claim fails when its falsifier ran and disproved it, including when
  the disproof is recorded in a pack signed earlier.
- No claim passes on a pack with zero receipts. This affects
  `assay run --allow-empty` used with run cards.
- `overall_verdict` can now be `INSUFFICIENT_EVIDENCE`: claims were required but
  could not be evaluated. Consumers that list the known values need updating.
- `assay accept --lock` re-checks the locked rules and exits 1 if they fail or
  cannot be evaluated.

### Added

- `--rules` on `verify-pack` (repeatable). With `--lock`, supplied rules are
  checked in addition to the locked ones, never instead of them.
- `claim_review` in `verify-pack --json`: the signed verdict, the re-checked
  verdict, and where the result came from.
- `claims_basis` in acceptance receipts.
- Conformance cases for misleading passes, with controls.

### Changed

- Same rules with a different verdict from the signer's always exits 1.
- The claim set hash no longer includes a falsifier's outcome. Hashes are
  unchanged for claims without an executed falsifier.
- `receipt_completeness` now describes what it checks.
- `assay ci init` re-checks claims in its own step. `assay trust bootstrap`
  workflows expect an `assay.lock`.

### Fixed

- Run cards loaded from JSON keep their falsifiers.

## [1.23.0] - 2026-05-08

### Added

- **Public `verify_report.json` contract** — `assay verify-pack --json
  --out verify_report.json` now emits a portable verification judgment with
  separate verdict channels for integrity, claim, replay, trust, and overall
  result.
- **Evaluation profile semantics** — reports include `evaluation_profile` and
  `required_channels` so `overall_verdict=PASS` means the required channels
  passed, while optional channels may still be `NOT_EVALUATED` or `NOT_RUN`.
- **Pack root exposure** — public reports include `pack_root_sha256` and
  `pack_manifest_sha256` so a buyer can bind the judgment back to the evidence
  object.
- **Retrievable schema** — `assay expose-schema verify_report --out <dir>`
  exports the bundled `verify_report.schema.json` contract.

### Changed

- **Release truth now checks the public report schema** — the release matrix
  verifies that `verify_report.schema.json` is packaged alongside the existing
  proof-pack schemas.
- **README now names the buyer-facing report contract** — the quick path shows
  how to write `verify_report.json` as a standalone artifact.

### Notes

- This release does not make Assay a production authorization system and does
  not independently witness signer identity. It makes the verification judgment
  more portable and explicit.

## [1.20.1] - 2026-04-03

### Fixed

- **`assay try` import fix** — restored the missing import in
  `src/assay/commands.py` so the command runs correctly.

## [1.20.0] - 2026-03-30

### Added

- **`assay try-mcp`** — zero-setup MCP tool-call auditing demo. One command,
  no API key. Starts a synthetic MCP server, proxies 3 tool calls through
  `mcp-proxy`, builds a signed proof pack, and verifies it in place. Output
  is copied to `./assay_mcp_demo/proof_pack/` for inspection. Supports
  `--json` for machine-readable output. Visible in `assay --help` under
  **Start Here**.

### Changed

- **`mcp-proxy` now visible in `assay --help`** — previously `hidden=True`
  under Advanced. Now in its own **MCP** panel. No behavior change.
- **README top-of-fold rewritten** — above-the-fold now leads with the wedge
  (`assay try-mcp`, browser verifier link, exit code semantics, pack
  structure). All advanced sections (VendorQ, Passports, ADC, operating
  modes, evidence compiler, command reference) collapsed into `<details>`
  blocks. Content preserved; hierarchy enforced.

## [1.19.0] - 2026-03-25

### Deprecated

- **`adapt_ccio_refusalstone_to_denial_record`** deprecated in favor of
  `adapt_guardian_refusal_to_denial_record`. The old name leaked a private
  repo's vocabulary into the public PyPI API surface. It remains available
  as a compatibility alias in 1.19.0 but emits a `DeprecationWarning`.
  Migration is a rename-only change.

### Internal API changes

These changes affect `assay._receipts.canonicalize`, a private submodule
(underscore-prefixed). These functions were not in top-level `assay.__all__`;
any downstream use was unsupported internal imports.

- **`to_jcs_bytes()` removed.** This function conflated Layer 1 (JCS
  canonicalization) with Layer 2 (receipt projection / signature stripping).
  Replaced by the explicit two-step pipeline:
  `prepare_receipt_for_hashing()` then `jcs_canonicalize()`.
- **`compute_payload_hash()` return format changed.** Now returns raw hex
  (e.g., `a1b2c3...`) instead of prefixed format (`sha256:a1b2c3...`).
  Resolves OCD-1 (Open Contract Decision #1). Callers that parsed the
  `sha256:` prefix must update.
- **`compute_payload_hash_hex()` is unaffected** — retained as a trivial
  alias. Both functions now return identical raw hex output. Callers using
  `compute_payload_hash_hex()` require no changes.

### Added

- **`prepare_receipt_for_hashing()`** — explicit Layer 2 receipt projection.
  Strips root-level signature fields (v0 exclusion set: `anchor`,
  `cose_signature`, `receipt_hash`, `signature`, `signatures`) and returns
  a plain dict ready for JCS canonicalization.
- **First conformance corpus** (developer/verifier quality infrastructure):
  - 16 JCS canonicalization vectors (Layer 1, RFC 8785)
  - 4 golden + 2 adversarial Merkle tree vectors (Layer 1)
  - 3 golden + 2 assertion receipt projection vectors (Layer 2)
  - 1 golden signed pack specimen (full 11-step verification pipeline)
  - 1 adversarial tampered pack specimen (`E_MANIFEST_TAMPER`)
  - 46 conformance tests exercising all vectors
- **Pack contract documentation** — `PACK_CONTRACT.md` (12 sections),
  `VERIFICATION_LAYERS.md`, `BOUNDARY_MAP.md`, `EXTRACTION_PLAN.md`,
  `TEST_VECTOR_SPEC.md`, `OPEN_CONTRACT_DECISIONS.md`.

### Fixed

- **`head_hash` silent skip eliminated.** Previously, if `head_hash` was
  absent from the manifest, the verifier silently skipped the check. Now
  raises `E_MANIFEST_TAMPER` with an explicit error message.
- **`signature_scope` field corrected** in newly built packs. Schema
  accepts both old and new values for backward compatibility.
- **`signature_alg` schema tightened** to `enum: ["ed25519"]`. Previously
  accepted any string.

### Compatibility / Migration Notes

**If you imported `to_jcs_bytes` from `assay._receipts.canonicalize`:**

```python
# Before (1.18.0)
from assay._receipts.canonicalize import to_jcs_bytes
canonical_bytes = to_jcs_bytes(receipt)

# After (1.19.0)
from assay._receipts.canonicalize import prepare_receipt_for_hashing
from assay._receipts.jcs import canonicalize as jcs_canonicalize
prepared = prepare_receipt_for_hashing(receipt)
canonical_bytes = jcs_canonicalize(prepared)
```

**If you parsed the `sha256:` prefix from `compute_payload_hash`:**

```python
# Before (1.18.0)
hash_str = compute_payload_hash(obj)  # "sha256:a1b2c3..."
raw_hex = hash_str.split(":", 1)[1]

# After (1.19.0)
raw_hex = compute_payload_hash(obj)   # "a1b2c3..."
```

`compute_payload_hash_hex()` continues to work unchanged.

**Existing signed packs are not affected.** The verification pipeline
accepts both old and new `signature_scope` values. Packs built with
1.18.0 verify correctly under 1.19.0.

## [1.18.0] - 2026-03

### Added
- Episode SDK: runtime evidence bridge, settlement gate, closed-episode immutability, and orphan detection
- Epistemic kernel: checkpoint lifecycle, contradiction runtime emission, and protocol claim/contradiction invariant registry with verifier
- Proof posture triad: falsifier tracking, residual risk, and proof debt assessment
- Trust infrastructure: signer registry, acceptance matrix, optional trust evaluation for proof packs, and `--enforce-trust-gate` for verify-pack
- Decision receipt trust evaluation with verification and reviewer rendering
- CI-org signer trust gate bootstrap for organizational CI pipelines
- Constitutional circulation loop with posture claim eligibility
- `assay doctor` contradiction closure check (Stage 3a) and governance anchor validation (Stage 3b)
- Tier monotonicity assertion for decision receipts
- Authority snapshot seam in ADC emission
- Evidence readiness documentation and crawlability infrastructure
- Canonical Evidence Semantics Matrix

### Fixed
- Witness lifecycle: ADC now updated to witnessed state after `assay witness` runs
- Fingerprint-primary identity binding enforcement in trust evaluation
- Trust authorization gaps closed in signer verification
- Trust policy load errors surfaced instead of swallowed
- Path containment enforced for manifest-listed files in verifier
- Atomic pack publication via staging directory prevents partial writes
- Keystore and verifier IO hardening (symlink traversal, permission checks)
- FalsifierSpec and TIER_CAP_TABLE restoration for Python 3.9 compatibility
- Test stability: frozen datetime tz-awareness and policy_loop time-freeze

### Changed
- Receipt schema upgraded to v0.2.0 with `GovernanceEmissionError` enforcement
- Signer ID validation stricter: dot-prefixed IDs now rejected in local keystore

## [1.17.0] - 2026-03

### Added
- Decision Receipt v0.1.0 schema, validator, and CLI (`assay decision-receipt validate`)
- CLI validator and buyer-facing example for Decision Receipts
- Adversarial tests: missing-file and base64 signature mutation
- Release-truth CI workflow (Python 3.9-3.12, ubuntu + macOS)

### Fixed
- Python 3.9 compatibility: future annotations in commands.py
- CI YAML indentation bug in release-truth workflow
- Regulatory wording on landing page (Article 12 characterization)
- Final CTA on landing page aligned with golden path (`assay try`)

### Changed
- README top block rewritten: headline, Run/Prove/Promote, exit codes, scan stat
- Landing page hero: eyebrow/headline/consequence hierarchy
- Browser verifier version updated to v1.17.0
- Scan study stat made precise to sample size

## [1.16.0] - 2026-02

### Added
- Passport lifecycle: mint, sign, verify, render, challenge, supersede, diff, x-ray
- MCP Notary Proxy with policy engine (audit/enforce modes)
- Golden path: `assay try` as 15-second first-contact demo
- CLI authority demotion: 8 visible commands, 31+ hidden
- VendorQ workflow: ingest, compile, verify, export, lock
- Reviewer packet renderer with gallery snapshot tests
- Evidence Readiness Score (`assay score`)
- CI gate generation (`assay ci init github`)

### Fixed
- Windows compatibility for `assay try` and proof pack byte handling
- Demo-challenge directory handling for SHA256SUMS

## [1.15.0] - 2026-01

### Added
- Initial PyPI release (`pip install assay-ai`)
- Core evidence compiler: scan, run, verify-pack
- Ed25519 signing with local keystore
- Five integrations: OpenAI, Anthropic, Google Gemini, LiteLLM, LangChain
- Completeness contracts and coverage checking
- Proof pack format: receipt_pack.jsonl, pack_manifest.json, pack_signature.sig
