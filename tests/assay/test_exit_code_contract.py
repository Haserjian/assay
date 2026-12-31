"""Exit-code truth table: assert the advertised contract.

The exit codes are a public API:
  0 = integrity PASS (+ claim gate PASS if --require-claim-pass)
  1 = claim gate failed (integrity PASS but claims not PASS)
  2 = integrity FAIL (tampered evidence)

These are the exact exit codes documented in every post, the HTML report,
and the README. If they break, the launch messaging is a lie.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from assay.claim_verifier import ClaimSpec
from assay.commands import assay_app
from assay.keystore import AssayKeyStore
from assay.proof_pack import ProofPack

runner = CliRunner()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_receipt(**overrides):
    base = {
        "receipt_id": f"r_{uuid.uuid4().hex[:8]}",
        "type": "model_call",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "schema_version": "3.0",
    }
    base.update(overrides)
    return base


def _build_pack(
    tmp_path: Path,
    receipts: list | None = None,
    claims: list | None = None,
    signer_id: str = "exit-code-signer",
) -> tuple[Path, AssayKeyStore]:
    """Build a valid proof pack and return (pack_dir, keystore)."""
    ks = AssayKeyStore(keys_dir=tmp_path / "keys")
    ks.generate_key(signer_id)

    if receipts is None:
        receipts = [_make_receipt(seq=i) for i in range(3)]

    pack = ProofPack(
        run_id="exit-code-test",
        entries=receipts,
        signer_id=signer_id,
        claims=claims or [],
        mode="shadow",
    )
    out = pack.build(tmp_path / "pack", keystore=ks)
    return out, ks


def _build_external_pack_with_unknown_type(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[Path, AssayKeyStore]:
    """Build a valid external pack that violates the proof-pack type policy."""
    ks = AssayKeyStore(keys_dir=tmp_path / "keys")
    ks.generate_key("exit-code-signer")
    receipts = [
        _make_receipt(
            receipt_id="r_exit_001",
            seq=0,
            type="model_call",
        ),
        _make_receipt(
            receipt_id="r_exit_002",
            seq=1,
            type="experimental_verdict",
        ),
    ]

    with monkeypatch.context() as context:
        context.setattr(
            "assay.proof_pack._assert_allowed_receipt_types", lambda entries: None
        )
        pack = ProofPack(
            run_id="exit-code-foreign-pack",
            entries=receipts,
            signer_id="exit-code-signer",
            mode="shadow",
        )
        out = pack.build(tmp_path / "foreign_pack", keystore=ks)

    return out, ks


def _rules(tmp_path: Path, claims) -> str:
    """Write the claims as a run card the recipient could have approved."""
    path = tmp_path / "rules.json"
    path.write_text(
        json.dumps({"card_id": "x", "name": "x", "claims": [c.to_dict() for c in claims]})
    )
    return str(path)


def _tamper_receipts(pack_dir: Path):
    """Modify a receipt value in receipt_pack.jsonl (preserves JSON validity)."""
    receipt_file = pack_dir / "receipt_pack.jsonl"
    lines = receipt_file.read_text().strip().split("\n")
    if lines:
        obj = json.loads(lines[0])
        obj["receipt_id"] = "r_tampered_999"  # change a value
        lines[0] = json.dumps(obj)
    receipt_file.write_text("\n".join(lines) + "\n")


# ---------------------------------------------------------------------------
# Exit code 0: everything passes
# ---------------------------------------------------------------------------


class TestExitCode0:
    """Exit 0 = integrity PASS, claims PASS (or no claim gate)."""

    def test_valid_pack_exits_0(self, tmp_path):
        pack_dir, ks = _build_pack(tmp_path)
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir)])
        assert result.exit_code == 0, (
            f"Expected 0, got {result.exit_code}\n{result.output}"
        )

    def test_valid_pack_json_exits_0(self, tmp_path):
        pack_dir, ks = _build_pack(tmp_path)
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir), "--json"])
        assert result.exit_code == 0
        payload = json.loads(result.output)
        assert payload["status"] == "ok"

    def test_valid_pack_with_passing_claims_and_require_claim_pass_exits_0(
        self, tmp_path
    ):
        """Claims PASS + --require-claim-pass => exit 0."""
        claims = [
            ClaimSpec(
                claim_id="has_model_calls",
                description="model_call present",
                check="receipt_type_present",
                params={"receipt_type": "model_call"},
            ),
        ]
        pack_dir, ks = _build_pack(tmp_path, claims=claims)
        result = runner.invoke(
            assay_app,
            ["verify-pack", str(pack_dir), "--require-claim-pass", "--rules", _rules(tmp_path, claims)],
        )
        assert result.exit_code == 0, (
            f"Expected 0, got {result.exit_code}\n{result.output}"
        )


# ---------------------------------------------------------------------------
# Exit code 2: integrity failure
# ---------------------------------------------------------------------------


class TestExitCode2:
    """Exit 2 = tampered evidence (integrity FAIL)."""

    def test_unknown_receipt_type_exits_2(self, tmp_path, monkeypatch):
        pack_dir, _ks = _build_external_pack_with_unknown_type(tmp_path, monkeypatch)

        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir), "--json"])

        assert result.exit_code == 2
        payload = json.loads(result.output)
        assert payload["status"] == "failed"
        assert any(
            "experimental_verdict" in error["message"] for error in payload["errors"]
        )

    def test_tampered_receipts_exits_2(self, tmp_path):
        pack_dir, ks = _build_pack(tmp_path)
        _tamper_receipts(pack_dir)
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir)])
        assert result.exit_code == 2, (
            f"Expected 2, got {result.exit_code}\n{result.output}"
        )

    def test_tampered_receipts_json_exits_2(self, tmp_path):
        pack_dir, ks = _build_pack(tmp_path)
        _tamper_receipts(pack_dir)
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir), "--json"])
        assert result.exit_code == 2
        payload = json.loads(result.output)
        assert payload["status"] == "failed"

    def test_deleted_signature_exits_2(self, tmp_path):
        pack_dir, ks = _build_pack(tmp_path)
        (pack_dir / "pack_signature.sig").unlink()
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir)])
        assert result.exit_code == 2, (
            f"Expected 2, got {result.exit_code}\n{result.output}"
        )

    def test_corrupt_manifest_exits_2(self, tmp_path):
        pack_dir, ks = _build_pack(tmp_path)
        manifest_path = pack_dir / "pack_manifest.json"
        data = json.loads(manifest_path.read_text())
        data["receipt_count_expected"] = 999
        manifest_path.write_text(json.dumps(data))
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir)])
        assert result.exit_code == 2, (
            f"Expected 2, got {result.exit_code}\n{result.output}"
        )

    def test_invalid_receipt_json_exits_2(self, tmp_path):
        """Corrupt receipt_pack.jsonl parsing must be classified as tamper (exit 2)."""
        pack_dir, ks = _build_pack(tmp_path)
        receipt_path = pack_dir / "receipt_pack.jsonl"
        # Valid UTF-8 but invalid JSON on line 1.
        receipt_path.write_text('{"receipt_id":\n', encoding="utf-8")
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir)])
        assert result.exit_code == 2, (
            f"Invalid receipt JSON should be integrity failure (2), got {result.exit_code}\n"
            f"{result.output}"
        )


# ---------------------------------------------------------------------------
# Exit code 1: claim gate failure
# ---------------------------------------------------------------------------


class TestExitCode1:
    """Exit 1 = integrity PASS but claim gate failed."""

    def test_no_manifest_exits_1(self, tmp_path):
        """Missing pack_manifest.json -> exit 1 (error, not tampering)."""
        empty_dir = tmp_path / "empty_pack"
        empty_dir.mkdir()
        result = runner.invoke(assay_app, ["verify-pack", str(empty_dir)])
        assert result.exit_code == 1

    def test_failing_claims_with_require_claim_pass_exits_1(self, tmp_path):
        """Claims FAIL + --require-claim-pass => exit 1."""
        # Create a claim that will fail: require guardian_verdict but only
        # provide model_call receipts
        claims = [
            ClaimSpec(
                claim_id="needs_guardian",
                description="Guardian verdict must be present",
                check="receipt_type_present",
                params={"receipt_type": "guardian_verdict"},
            ),
        ]
        receipts = [_make_receipt(seq=0)]  # model_call only, no guardian_verdict
        pack_dir, ks = _build_pack(tmp_path, receipts=receipts, claims=claims)
        result = runner.invoke(
            assay_app,
            ["verify-pack", str(pack_dir), "--require-claim-pass"],
        )
        assert result.exit_code == 1, (
            f"Expected 1, got {result.exit_code}\n{result.output}"
        )

    def test_failing_claims_without_flag_exits_0(self, tmp_path):
        """Claims FAIL but no --require-claim-pass => exit 0 (integrity passed)."""
        claims = [
            ClaimSpec(
                claim_id="needs_guardian",
                description="Guardian verdict must be present",
                check="receipt_type_present",
                params={"receipt_type": "guardian_verdict"},
            ),
        ]
        receipts = [_make_receipt(seq=0)]
        pack_dir, ks = _build_pack(tmp_path, receipts=receipts, claims=claims)
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir)])
        assert result.exit_code == 0, (
            f"Without --require-claim-pass, failing claims should not affect "
            f"exit code. Got {result.exit_code}\n{result.output}"
        )


# ---------------------------------------------------------------------------
# Truth table: all combinations
# ---------------------------------------------------------------------------


class TestTruthTable:
    """Exhaustive truth table matching the README and post messaging."""

    def test_integrity_pass_no_claim_gate(self, tmp_path):
        """PASS/N/A -> 0"""
        pack_dir, ks = _build_pack(tmp_path)
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir)])
        assert result.exit_code == 0

    def test_integrity_pass_claims_pass(self, tmp_path):
        """PASS/PASS -> 0"""
        claims = [
            ClaimSpec(
                claim_id="has_model_calls",
                description="model_call present",
                check="receipt_type_present",
                params={"receipt_type": "model_call"},
            ),
        ]
        pack_dir, ks = _build_pack(tmp_path, claims=claims)
        result = runner.invoke(
            assay_app,
            ["verify-pack", str(pack_dir), "--require-claim-pass", "--rules", _rules(tmp_path, claims)],
        )
        assert result.exit_code == 0

    def test_integrity_pass_claims_only_attested(self, tmp_path):
        """PASS/PASS on the signer's word: strict gate -> 1, attested gate -> 0"""
        claims = [ClaimSpec("any", "any receipt", "receipt_count_ge", {"min_count": 1})]
        pack_dir, ks = _build_pack(tmp_path, claims=claims)
        for flag, expected in [("--require-claim-pass", 1), ("--require-attested-pass", 0)]:
            result = runner.invoke(assay_app, ["verify-pack", str(pack_dir), flag])
            assert result.exit_code == expected, flag

    def test_integrity_pass_claims_fail(self, tmp_path):
        """PASS/FAIL + --require-claim-pass -> 1"""
        claims = [
            ClaimSpec(
                claim_id="needs_guardian",
                description="Guardian verdict must be present",
                check="receipt_type_present",
                params={"receipt_type": "guardian_verdict"},
            ),
        ]
        pack_dir, ks = _build_pack(tmp_path, receipts=[_make_receipt()], claims=claims)
        result = runner.invoke(
            assay_app,
            ["verify-pack", str(pack_dir), "--require-claim-pass"],
        )
        assert result.exit_code == 1

    def test_integrity_fail(self, tmp_path):
        """FAIL/-- -> 2"""
        pack_dir, ks = _build_pack(tmp_path)
        _tamper_receipts(pack_dir)
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir)])
        assert result.exit_code == 2

    def test_integrity_fail_trumps_claim_gate(self, tmp_path):
        """FAIL takes precedence over claim gate -> 2, not 1."""
        claims = [
            ClaimSpec(
                claim_id="needs_guardian",
                description="Guardian verdict must be present",
                check="receipt_type_present",
                params={"receipt_type": "guardian_verdict"},
            ),
        ]
        pack_dir, ks = _build_pack(tmp_path, receipts=[_make_receipt()], claims=claims)
        _tamper_receipts(pack_dir)
        result = runner.invoke(
            assay_app,
            ["verify-pack", str(pack_dir), "--require-claim-pass"],
        )
        assert result.exit_code == 2, (
            f"Integrity failure should always be exit 2, even with "
            f"--require-claim-pass. Got {result.exit_code}"
        )

    def test_json_output_contains_status_field(self, tmp_path):
        """JSON output must include status for all exit codes."""
        pack_dir, ks = _build_pack(tmp_path)

        # Exit 0
        r0 = runner.invoke(assay_app, ["verify-pack", str(pack_dir), "--json"])
        assert "status" in json.loads(r0.output)

        # Exit 2
        _tamper_receipts(pack_dir)
        r2 = runner.invoke(assay_app, ["verify-pack", str(pack_dir), "--json"])
        assert "status" in json.loads(r2.output)


# ---------------------------------------------------------------------------
# Coverage contract via verify-pack --coverage-contract
# ---------------------------------------------------------------------------


class TestCoverageContractCLI:
    """Exit codes and output for --coverage-contract flag on verify-pack."""

    def _write_contract(self, tmp_path, callsite_ids):
        """Write a coverage contract with given callsite_ids."""
        from assay.coverage import ContractSite, CoverageContract

        sites = [
            ContractSite(
                callsite_id=cid,
                path=f"{cid}.py",
                line=1,
                call="create()",
                confidence="high",
                instrumented=False,
            )
            for cid in callsite_ids
        ]
        contract = CoverageContract(call_sites=sites)
        path = tmp_path / "test_contract.json"
        contract.write(path)
        return path

    def test_coverage_pass_exits_0(self, tmp_path):
        """Full coverage above threshold -> exit 0."""
        from assay.coverage import compute_callsite_id

        cid = compute_callsite_id("app.py", 10)
        contract_path = self._write_contract(tmp_path, [cid])

        receipts = [_make_receipt(seq=0, callsite_id=cid)]
        pack_dir, ks = _build_pack(tmp_path, receipts=receipts)

        result = runner.invoke(
            assay_app,
            [
                "verify-pack",
                str(pack_dir),
                "--coverage-contract",
                str(contract_path),
                "--min-coverage",
                "0.8",
            ],
        )
        assert result.exit_code == 0, (
            f"Expected 0, got {result.exit_code}\n{result.output}"
        )

    def test_coverage_fail_exits_1(self, tmp_path):
        """Coverage below threshold -> exit 1."""
        from assay.coverage import compute_callsite_id

        cid_a = compute_callsite_id("a.py", 10)
        cid_b = compute_callsite_id("b.py", 20)
        contract_path = self._write_contract(tmp_path, [cid_a, cid_b])

        # Only one of two sites covered
        receipts = [_make_receipt(seq=0, callsite_id=cid_a)]
        pack_dir, ks = _build_pack(tmp_path, receipts=receipts)

        result = runner.invoke(
            assay_app,
            [
                "verify-pack",
                str(pack_dir),
                "--coverage-contract",
                str(contract_path),
                "--min-coverage",
                "0.8",
            ],
        )
        assert result.exit_code == 1, (
            f"Expected 1, got {result.exit_code}\n{result.output}"
        )

    def test_coverage_fail_shows_yellow_panel_not_red(self, tmp_path):
        """Coverage failure shows COVERAGE BELOW THRESHOLD, not VERIFICATION FAILED."""
        from assay.coverage import compute_callsite_id

        cid_a = compute_callsite_id("a.py", 10)
        cid_b = compute_callsite_id("b.py", 20)
        contract_path = self._write_contract(tmp_path, [cid_a, cid_b])

        receipts = [_make_receipt(seq=0, callsite_id=cid_a)]
        pack_dir, ks = _build_pack(tmp_path, receipts=receipts)

        result = runner.invoke(
            assay_app,
            [
                "verify-pack",
                str(pack_dir),
                "--coverage-contract",
                str(contract_path),
                "--min-coverage",
                "0.8",
            ],
        )
        assert "COVERAGE BELOW THRESHOLD" in result.output
        assert "VERIFICATION FAILED" not in result.output

    def test_coverage_json_includes_coverage_field(self, tmp_path):
        """JSON output includes coverage result dict."""
        from assay.coverage import compute_callsite_id

        cid = compute_callsite_id("app.py", 10)
        contract_path = self._write_contract(tmp_path, [cid])
        receipts = [_make_receipt(seq=0, callsite_id=cid)]
        pack_dir, ks = _build_pack(tmp_path, receipts=receipts)

        result = runner.invoke(
            assay_app,
            [
                "verify-pack",
                str(pack_dir),
                "--coverage-contract",
                str(contract_path),
                "--json",
            ],
        )
        data = json.loads(result.output)
        assert "coverage" in data
        assert data["coverage"]["coverage_pct"] == 1.0
        assert data["coverage"]["covered_count"] == 1

    def test_missing_contract_exits_2(self, tmp_path):
        """Missing contract file -> exit 2."""
        pack_dir, ks = _build_pack(tmp_path)
        result = runner.invoke(
            assay_app,
            [
                "verify-pack",
                str(pack_dir),
                "--coverage-contract",
                "/nonexistent/contract.json",
            ],
        )
        assert result.exit_code == 2

    def test_min_coverage_out_of_range_exits_3(self, tmp_path):
        """--min-coverage outside 0.0-1.0 -> exit 3."""
        pack_dir, ks = _build_pack(tmp_path)
        result = runner.invoke(
            assay_app,
            [
                "verify-pack",
                str(pack_dir),
                "--min-coverage",
                "1.5",
            ],
        )
        assert result.exit_code == 3

    def test_integrity_fail_trumps_coverage(self, tmp_path):
        """Integrity failure (exit 2) takes precedence over coverage failure."""
        from assay.coverage import compute_callsite_id

        cid_a = compute_callsite_id("a.py", 10)
        cid_b = compute_callsite_id("b.py", 20)
        contract_path = self._write_contract(tmp_path, [cid_a, cid_b])

        receipts = [_make_receipt(seq=0, callsite_id=cid_a)]
        pack_dir, ks = _build_pack(tmp_path, receipts=receipts)
        _tamper_receipts(pack_dir)

        result = runner.invoke(
            assay_app,
            [
                "verify-pack",
                str(pack_dir),
                "--coverage-contract",
                str(contract_path),
                "--min-coverage",
                "0.8",
            ],
        )
        assert result.exit_code == 2, (
            f"Integrity failure should be exit 2, got {result.exit_code}\n{result.output}"
        )


class TestFreshnessGateCLI:
    """Exit codes and payload behavior for --max-age-hours."""

    def test_stale_pack_exits_2(self, tmp_path):
        old_receipt = _make_receipt(timestamp="2025-01-01T00:00:00+00:00", seq=0)
        pack_dir, _ks = _build_pack(tmp_path, receipts=[old_receipt])

        result = runner.invoke(
            assay_app, ["verify-pack", str(pack_dir), "--max-age-hours", "24", "--json"]
        )
        assert result.exit_code == 2, result.output
        payload = json.loads(result.output)
        codes = {err.get("code") for err in payload.get("errors", [])}
        assert "E_PACK_STALE" in codes

    def test_fresh_pack_with_large_max_age_exits_0(self, tmp_path):
        pack_dir, _ks = _build_pack(tmp_path)
        result = runner.invoke(
            assay_app,
            ["verify-pack", str(pack_dir), "--max-age-hours", "100000", "--json"],
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        assert payload["status"] == "ok"
        assert payload["max_age_hours"] == 100000.0

    def test_invalid_max_age_exits_3(self, tmp_path):
        pack_dir, _ks = _build_pack(tmp_path)
        result = runner.invoke(
            assay_app, ["verify-pack", str(pack_dir), "--max-age-hours", "0", "--json"]
        )
        assert result.exit_code == 3, result.output
        payload = json.loads(result.output)
        assert payload["status"] == "error"
        assert "--max-age-hours must be > 0" in payload["error"]


# ---------------------------------------------------------------------------
# P1b: Signer-not-pinned warning when --lock is absent
# ---------------------------------------------------------------------------


class TestSignerNotPinnedWarning:
    """When verification passes without --lock, warn that signer identity
    is not pinned. This prevents operators from treating 'VERIFIED' as
    meaning 'trusted signer' when it only means 'valid signature math'."""

    def test_unlocked_pass_emits_warning_in_terminal(self, tmp_path):
        pack_dir, _ks = _build_pack(tmp_path)
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir)])
        assert result.exit_code == 0, result.output
        # Terminal output may wrap long lines; normalize whitespace for matching
        flat_output = " ".join(result.output.split())
        assert "signer identity not pinned" in flat_output

    def test_unlocked_pass_emits_warning_in_json(self, tmp_path):
        pack_dir, _ks = _build_pack(tmp_path)
        result = runner.invoke(assay_app, ["verify-pack", str(pack_dir), "--json"])
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        warnings = payload.get("warnings", [])
        assert any("signer identity not pinned" in w for w in warnings), (
            f"Expected signer-not-pinned warning in {warnings}"
        )

    def test_locked_pass_does_not_emit_warning(self, tmp_path):
        """When --lock is used and passes, no signer-not-pinned warning."""
        pack_dir, ks = _build_pack(tmp_path)
        manifest = json.loads((pack_dir / "pack_manifest.json").read_text())

        # Build a lockfile that matches this pack's claim_set_hash and signer
        lock_data = {
            "lock_version": "1.0",
            "assay_version_min": "0.0.1",
            "assay_version_max": "99.0.0",
            "pack_format_version": manifest.get("pack_format_version", "0.1.0"),
            "receipt_schema_version": "3.0",
            "run_cards": [],
            "run_cards_composite_hash": manifest.get("claim_set_hash", ""),
            "claim_set_hash": manifest.get("claim_set_hash", ""),
            "exit_contract": {
                "0": "integrity_pass AND claims_pass",
                "1": "integrity_pass AND claims_fail",
                "2": "integrity_fail",
            },
            "signer_policy": {
                "mode": "allowlist",
                "allowed_fingerprints": [manifest["signer_pubkey_sha256"]],
            },
        }
        lock_path = tmp_path / "assay.lock"
        lock_path.write_text(json.dumps(lock_data, indent=2))

        result = runner.invoke(
            assay_app,
            ["verify-pack", str(pack_dir), "--lock", str(lock_path), "--json"],
        )
        assert result.exit_code == 0, result.output
        payload = json.loads(result.output)
        warnings = payload.get("warnings", [])
        assert not any("signer identity not pinned" in w for w in warnings), (
            f"Should NOT have signer-not-pinned warning when locked: {warnings}"
        )
