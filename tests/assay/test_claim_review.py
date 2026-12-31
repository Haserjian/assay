"""A signed verdict is a statement by the signer. These tests check that a
recipient can tell when the evidence does not support it, and that sound packs
still pass."""
from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

import assay.proof_pack as proof_pack
from assay.claim_verifier import ClaimSpec, FalsifierSpec, claim_set_hash, verify_claims
from assay.commands import assay_app
from assay.keystore import AssayKeyStore
from assay.lockfile import write_lockfile
from assay.run_cards import get_builtin_card, load_run_card

runner = CliRunner()


def _receipt(**extra):
    return {
        "receipt_id": "r_1",
        "type": "session_metadata",
        "timestamp": "2026-12-30T00:00:01Z",
        "schema_version": "3.0",
        "_trace_id": "run",
        **extra,
    }


def _claim(executed="absent"):
    falsifier = None
    if executed != "absent":
        falsifier = FalsifierSpec("Restart the app. Still 150?", executed=executed)
    return ClaimSpec(
        "reward_kept",
        "Player keeps the reward",
        "field_value_matches",
        {
            "receipt_type": "session_metadata",
            "field_name": "balance",
            "expected_value": 150,
        },
        falsifier=falsifier,
    )


@pytest.fixture
def keystore(tmp_path, monkeypatch):
    # Reviewer and producer have separate identities even on a fresh runner.
    monkeypatch.setenv("HOME", str(tmp_path / "reviewer-home"))
    reviewer = AssayKeyStore()
    reviewer.generate_key("reviewer")
    reviewer.set_active_signer("reviewer")
    return AssayKeyStore(tmp_path / "keys")


@pytest.fixture
def rules(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(
        json.dumps({"card_id": "x", "name": "x", "claims": [_claim().to_dict()]})
    )
    return path


def _build(path, keystore, entries, claims):
    return proof_pack.ProofPack(run_id="run", entries=entries, claims=claims).build(
        path, keystore
    )


def _sign_false_pass(monkeypatch):
    """A dishonest or modified signer: flip the verdict, then sign it."""

    def flipped(*args, **kwargs):
        result = verify_claims(*args, **kwargs)
        result.passed, result.n_passed, result.n_failed = True, result.n_claims, 0
        for r in result.results:
            r.passed = True
        return result

    monkeypatch.setattr(proof_pack, "verify_claims", flipped)


def _verdicts(out):
    return {out["verdict"], out["overall_verdict"]}


def _verify(pack, *args):
    result = runner.invoke(assay_app, ["verify-pack", str(pack), "--json", *map(str, args)])
    return result.exit_code, json.loads(result.output)


class TestRecipientRules:
    def test_sound_pack_passes(self, tmp_path, keystore, rules):
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=150)], [_claim()])
        code, out = _verify(pack, "--require-claim-pass", "--rules", rules)
        assert code == 0
        assert out["claim_review"]["basis"] == "recomputed"
        assert out["claim_review"]["rules_match"] is True

    def test_flipped_verdict_fails_even_without_the_claim_gate(
        self, tmp_path, keystore, rules, monkeypatch
    ):
        _sign_false_pass(monkeypatch)
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=100)], [_claim()])
        code, out = _verify(pack, "--rules", rules)
        assert code == 1
        assert out["status"] == "claim_verdict_contradicted"
        assert out["claim_review"]["attested"] == "PASS"
        assert out["claim_verdict"] == "HONEST_FAIL"
        manifest = json.loads((pack / "pack_manifest.json").read_text())
        assert manifest["attestation"]["claim_check"] == "PASS"  # history untouched

    def test_without_rules_only_the_attested_gate_relies_on_the_signer(
        self, tmp_path, keystore, monkeypatch
    ):
        _sign_false_pass(monkeypatch)
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=100)], [_claim()])
        code, out = _verify(pack)
        assert (code, out["claim_review"]["basis"]) == (0, "signer_reported")
        code, _ = _verify(pack, "--require-attested-pass")
        assert code == 0  # an explicit choice to trust the signer
        code, out = _verify(pack, "--require-claim-pass")
        assert code == 1
        assert out["claim_review"]["attested"] == "PASS"
        assert _verdicts(out) == {"INSUFFICIENT_EVIDENCE"}
        assert out["claim_verdict"] == "NOT_EVALUATED"
        assert out["fixes"]
        text = runner.invoke(assay_app, ["verify-pack", str(pack)]).output
        assert "not re-checked" in text

    def test_different_rules_are_reported_not_called_a_contradiction(
        self, tmp_path, keystore, rules
    ):
        weaker = ClaimSpec("any", "Any receipt", "receipt_count_ge", {"min_count": 1})
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=100)], [weaker])
        code, out = _verify(pack, "--require-claim-pass", "--rules", rules)
        assert code == 1
        assert out["status"] == "claim_gate_failed"
        assert out["claim_review"]["rules_match"] is False
        assert out["claim_review"]["contradicted"] is False

    def test_unevaluated_pack_can_be_checked_with_recipient_rules(
        self, tmp_path, keystore, rules
    ):
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=150)], None)
        code, out = _verify(pack, "--require-claim-pass")
        assert (code, out["claim_verdict"]) == (1, "NOT_EVALUATED")
        assert _verdicts(out) == {"INSUFFICIENT_EVIDENCE"}
        assert "claim" in out["required_channels"]
        code, out = _verify(pack, "--require-claim-pass", "--rules", rules)
        assert (code, out["claim_review"]["attested"]) == (0, "N/A")

    @pytest.mark.parametrize(
        "content", ['{"card_id": "x", "name": "x", "claims": []}', "not json", "[]"]
    )
    def test_unusable_rules_are_an_error(self, tmp_path, keystore, content):
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=150)], [_claim()])
        bad = tmp_path / "bad.json"
        bad.write_text(content)
        code, out = _verify(pack, "--rules", bad)
        assert (code, out["error"]) == (3, "rules_invalid")


def test_accept_needs_a_reviewer_identity(tmp_path, keystore, monkeypatch):
    pack = _build(tmp_path / "p", keystore, [_receipt(balance=150)], [_claim()])
    monkeypatch.setenv("HOME", str(tmp_path / "empty-home"))
    result = runner.invoke(assay_app, ["accept", str(pack), "--json"])
    assert result.exit_code == 2, result.output
    assert json.loads(result.output)["error"] == "missing_reviewer_key"
    assert not (pack / "ACCEPTANCE_RECEIPT.json").exists()
    assert not AssayKeyStore().list_signers()


class TestLock:
    @pytest.mark.parametrize("command", ["verify-pack", "accept"])
    def test_lock_recomputes(self, tmp_path, keystore, monkeypatch, command):
        card = get_builtin_card("guardian_enforcement")
        lock = tmp_path / "assay.lock"
        write_lockfile([card.card_id], output_path=lock)
        gate = ["--require-claim-pass"] if command == "verify-pack" else []

        good = _build(
            tmp_path / "good", keystore, [_receipt(type="guardian_verdict")], card.claims
        )
        args = [command, str(good), "--lock", str(lock), *gate]
        assert runner.invoke(assay_app, args).exit_code == 0

        _sign_false_pass(monkeypatch)
        bad = _build(tmp_path / "bad", keystore, [_receipt()], card.claims)
        args = [command, str(bad), "--lock", str(lock), *gate]
        assert runner.invoke(assay_app, args).exit_code == 1


    def test_extra_rules_cannot_displace_locked_ones(self, tmp_path, keystore, rules):
        card = get_builtin_card("guardian_enforcement")
        lock = tmp_path / "assay.lock"
        write_lockfile([card.card_id], output_path=lock)
        gate = ["--require-claim-pass", "--lock", lock, "--rules", rules]

        pack = _build(tmp_path / "p", keystore, [_receipt(balance=150)], card.claims)
        code, out = _verify(pack, *gate)
        assert (code, _verdicts(out)) == (1, {"HONEST_FAIL"})

        # Both satisfied, then only the extra rule violated.
        for name, balance, expected in [("q", 150, 0), ("r", 100, 1)]:
            entries = [
                _receipt(balance=balance),
                _receipt(receipt_id="r_2", type="guardian_verdict"),
            ]
            pack = _build(tmp_path / name, keystore, entries, card.claims)
            assert _verify(pack, *gate)[0] == expected

    def test_acceptance_receipt_records_its_basis(self, tmp_path, keystore):
        card = get_builtin_card("guardian_enforcement")
        lock = tmp_path / "assay.lock"
        write_lockfile([card.card_id], output_path=lock)
        pack = _build(tmp_path / "p", keystore, [_receipt(type="guardian_verdict")], card.claims)
        out = tmp_path / "a.json"
        for args, basis in [([], "signer_reported"), (["--lock", str(lock)], "recomputed")]:
            assert runner.invoke(assay_app, ["accept", str(pack), "-o", str(out), *args]).exit_code == 0
            assert json.loads(out.read_text())["verification"]["claims_basis"] == basis
            check = runner.invoke(assay_app, ["verify-acceptance", str(out)])
            assert check.exit_code == 0, check.output


class TestLocalInputs:
    """coverage_contract also reads a local file, which may differ per machine."""

    def test_missing_file_is_unresolved_not_a_contradiction(
        self, tmp_path, keystore, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)
        card = get_builtin_card("coverage_contract")
        lock = tmp_path / "assay.lock"
        write_lockfile([card.card_id], output_path=lock)
        _sign_false_pass(monkeypatch)
        pack = _build(tmp_path / "p", keystore, [_receipt()], card.claims)

        code, out = _verify(pack, "--lock", lock, "--require-claim-pass")
        assert (code, out["claim_review"]["basis"]) == (1, "unresolved")
        assert out["claim_review"]["contradicted"] is False
        assert _verdicts(out) == {"INSUFFICIENT_EVIDENCE"}

        receipt = tmp_path / "ACCEPTANCE_RECEIPT.json"
        args = ["accept", str(pack), "--lock", str(lock), "-o", str(receipt)]
        assert runner.invoke(assay_app, args).exit_code == 1
        assert json.loads(receipt.read_text())["verification"] == {
            "integrity": "PASS",
            "claims": "N/A",
            "claims_basis": "unresolved",
            "exit_code": 1,
        }

        code, out = _verify(pack, "--rules", card.card_id)
        assert (code, out["error"]) == (3, "rules_invalid")


class TestFalsifier:
    @pytest.mark.parametrize("executed,passes", [(None, True), (True, True), (False, False)])
    def test_only_a_disproof_fails_the_claim(self, executed, passes):
        result = verify_claims([_receipt(balance=150)], [_claim(executed)])
        assert result.passed is passes

    def test_pack_signed_before_the_fix_is_caught(self, tmp_path, keystore, monkeypatch):
        _sign_false_pass(monkeypatch)
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=150)], [_claim(False)])
        code, out = _verify(pack, "--require-claim-pass")
        assert code == 1
        assert any("reward_kept" in r for r in out["claim_review"]["reasons"])
        assert _verdicts(out) == {"HONEST_FAIL"}

    def test_clean_rules_do_not_erase_a_recorded_disproof(self, tmp_path, keystore):
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=150)], [_claim(False)])
        clean = tmp_path / "clean.json"
        clean.write_text(
            json.dumps({"card_id": "x", "name": "x", "claims": [_claim(None).to_dict()]})
        )
        code, out = _verify(pack, "--require-claim-pass", "--rules", clean)
        review = out["claim_review"]
        assert code == 1
        assert (review["attested"], review["recomputed"]) == ("FAIL", "FAIL")
        assert (review["rules_match"], review["contradicted"]) == (True, False)
        assert _verdicts(out) == {"HONEST_FAIL"}

    def test_surviving_falsifier_passes_with_clean_rules(self, tmp_path, keystore):
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=150)], [_claim(True)])
        clean = tmp_path / "clean.json"
        clean.write_text(
            json.dumps({"card_id": "x", "name": "x", "claims": [_claim(None).to_dict()]})
        )
        code, out = _verify(pack, "--require-claim-pass", "--rules", clean)
        assert (code, _verdicts(out)) == (0, {"PASS"})

    def test_saved_card_keeps_its_falsifier(self, tmp_path):
        path = tmp_path / "card.json"
        path.write_text(
            json.dumps({"card_id": "x", "name": "x", "claims": [_claim(False).to_dict()]})
        )
        assert load_run_card(path).claims == [_claim(False)]

    def test_running_a_falsifier_does_not_change_the_requirement(self):
        hashes = {claim_set_hash([_claim(e)]) for e in (None, True, False)}
        assert len(hashes) == 1
        assert claim_set_hash([_claim()]) not in hashes


class TestNoEvidence:
    @pytest.mark.parametrize("card_id", ["no_breakglass", "timestamp_ordering"])
    def test_nothing_passes_on_an_empty_pack(self, card_id):
        claims = get_builtin_card(card_id).claims
        assert verify_claims([], claims).passed is False
        assert verify_claims([_receipt()], claims).passed is True

    def test_empty_pack_signed_before_the_fix_is_caught(
        self, tmp_path, keystore, monkeypatch
    ):
        _sign_false_pass(monkeypatch)
        claims = get_builtin_card("no_breakglass").claims
        pack = _build(tmp_path / "p", keystore, [], claims)
        code, _ = _verify(pack, "--require-claim-pass")
        assert code == 1


def test_completeness_card_states_its_limit():
    card = get_builtin_card("receipt_completeness")
    one_of_three = [_receipt(type="model_call", job="A")]
    assert verify_claims(one_of_three, card.claims).passed is True
    assert "Does not check that every expected action" in card.description


class TestCombinedGates:
    @pytest.mark.parametrize("attested", ["FAIL", "N/A", "PASS"])
    @pytest.mark.parametrize("strict", [False, True])
    def test_recipient_pass_cannot_supply_signer_pass(
        self, tmp_path, keystore, attested, strict
    ):
        entries = [_receipt(balance=100 if attested == "FAIL" else 150)]
        claims = None if attested == "N/A" else [_claim()]
        pack = _build(tmp_path / "p", keystore, entries, claims)
        flags = ["--require-attested-pass", "--rules", "no_breakglass"]
        if strict:
            flags.append("--require-claim-pass")
        code, out = _verify(pack, *flags)
        review = out["claim_review"]
        assert (review["attested"], review["recomputed"]) == (attested, "PASS")
        expected = {"PASS": "PASS", "FAIL": "HONEST_FAIL", "N/A": "INSUFFICIENT_EVIDENCE"}
        assert code == (0 if attested == "PASS" else 1)
        assert _verdicts(out) == {expected[attested]}

    def test_signer_pass_cannot_supply_recipient_pass(self, tmp_path, keystore):
        pack = _build(tmp_path / "p", keystore, [_receipt(balance=150)], [_claim()])
        code, out = _verify(pack, "--require-attested-pass", "--rules", "guardian_enforcement")
        assert code == 1
        assert _verdicts(out) == {"HONEST_FAIL"}

    def test_empty_warning_only_set_cannot_pass(self, tmp_path, keystore):
        card = get_builtin_card("schema_consistency")
        assert verify_claims([], card.claims).passed is False
        pack = _build(tmp_path / "p", keystore, [], None)
        code, out = _verify(pack, "--require-claim-pass", "--rules", card.card_id)
        assert code == 1
        assert out["claim_review"]["recomputed"] == "FAIL"
        assert "PASS" not in _verdicts(out)
