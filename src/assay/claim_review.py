"""Recipient-side review of a pack's claim verdict.

The signer evaluates claims when a pack is built and records the outcome in
the attestation. A valid signature proves who recorded that outcome, not that
the evidence supports it. This module lets a recipient check:

  - whether the signed verdict contradicts the pack's own contents, and
  - with rules the recipient approved, what verdict the evidence supports.

The signed attestation is never modified. The signed and reviewed verdicts are
reported side by side.

Rules are declarative ClaimSpecs. A falsifier's ``test_command`` is never run.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from assay.claim_verifier import ClaimResult, ClaimSpec, claim_set_hash, verify_claims
from assay.run_cards import (
    collect_claims_from_cards,
    get_builtin_card,
    load_run_card,
)


# Checks that read a file on the reviewer's machine as well as the receipts.
# The signer's copy may have differed, so a different verdict is not proof that
# the signed one was wrong.
_LOCAL_INPUT_CHECKS = {"coverage_contract": ("contract_path", "assay.coverage.json")}


class RulesError(ValueError):
    """The recipient's rules could not be loaded or evaluated."""


@dataclass
class ClaimReview:
    """Signed claim verdict next to what the recipient could establish.

    ``basis`` says where ``effective`` came from:
      recomputed       every approved rule was evaluated on this evidence
      unresolved       approved rules exist but could not all be evaluated
      signer_reported  no approved rules, so this is only the signer's word
    """

    attested: str  # what the signer recorded: PASS | FAIL | N/A
    effective: str  # what verification should rely on: PASS | FAIL | N/A
    basis: str
    recomputed: Optional[str] = None
    rules_match: Optional[bool] = None  # did any rule set match the signer's?
    contradicted: bool = False  # same rules, different verdict
    reasons: List[str] = field(default_factory=list)
    results: List[ClaimResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "attested": self.attested,
            "effective": self.effective,
            "basis": self.basis,
            "recomputed": self.recomputed,
            "rules_match": self.rules_match,
            "contradicted": self.contradicted,
            "reasons": self.reasons,
        }
        if self.results:
            d["results"] = [r.to_dict() for r in self.results]
        return d


def _missing_inputs(claims: List[ClaimSpec]) -> List[str]:
    paths = [
        str(c.params.get(*_LOCAL_INPUT_CHECKS[c.check]))
        for c in claims
        if c.check in _LOCAL_INPUT_CHECKS
    ]
    return [p for p in paths if not Path(p).is_file()]


def resolve_rules(refs: List[str]) -> List[ClaimSpec]:
    """Load recipient-approved rules from built-in card names or JSON paths."""
    cards = []
    for ref in refs:
        card = get_builtin_card(ref)
        if card is None:
            path = Path(ref)
            if not path.is_file():
                raise RulesError(f"Unknown run card: {ref}")
            try:
                card = load_run_card(path)
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise RulesError(f"Invalid run card {ref}: {exc!r}") from exc
        cards.append(card)
    claims = collect_claims_from_cards(cards)
    if not claims:
        raise RulesError("Rules contain no claims; nothing would be evaluated")
    missing = _missing_inputs(claims)
    if missing:
        raise RulesError(f"Rules need a file that is not here: {', '.join(missing)}")
    return claims


def rules_from_lock(lockfile: Dict[str, Any]) -> Optional[List[ClaimSpec]]:
    """Rules a lockfile requires, or None if it names no run cards.

    Raises RulesError if the lock requires rules that cannot be evaluated here.
    Callers must not treat that as "no rules": the requirement still stands.
    """
    ids = [str(c.get("id")) for c in lockfile.get("run_cards", [])]
    if not ids:
        return None
    unknown = [i for i in ids if get_builtin_card(i) is None]
    if unknown:
        raise RulesError(f"Lock names unknown run cards: {', '.join(unknown)}")
    claims = resolve_rules(ids)
    if claim_set_hash(claims) != lockfile.get("claim_set_hash"):
        raise RulesError("Lock's run cards do not produce its claim_set_hash")
    return claims


def _load_receipts(pack_dir: Path) -> List[Dict[str, Any]]:
    path = pack_dir / "receipt_pack.jsonl"
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _disproved_claims(pack_dir: Path) -> List[str]:
    """Critical claims whose falsifier the signed report says was disproved."""
    path = pack_dir / "verify_report.json"
    if not path.exists():
        return []
    report = json.loads(path.read_text(encoding="utf-8"))
    results = (report.get("claim_verification") or {}).get("results") or []
    return [
        str(r.get("claim_id"))
        for r in results
        if r.get("severity", "critical") == "critical"
        and r.get("falsifier_status") == "executed_failed"
    ]


def review_claims(
    manifest: Dict[str, Any],
    pack_dir: Path,
    *rule_sets: Optional[List[ClaimSpec]],
    unresolved: Optional[str] = None,
    require_rules: bool = False,
    require_attested_pass: bool = False,
) -> ClaimReview:
    """Review the signed claim verdict of a pack.

    Every rule set must pass, so adding one can only make the review stricter.

    Args:
        rule_sets: Rules the recipient approved. None entries are ignored.
        unresolved: Why some approved rules could not be loaded, if any.
        require_rules: Do not accept a PASS that rests on the signer's word.
        require_attested_pass: Also require an explicit PASS from the signer.

    Call this only after pack integrity has passed: it reads the receipts and
    the report, and relies on their hashes having been checked.
    """
    att = manifest.get("attestation", {})
    attested = str(att.get("claim_check") or "N/A")
    review = ClaimReview(attested=attested, effective=attested, basis="signer_reported")
    receipts = _load_receipts(pack_dir)
    disproved = _disproved_claims(pack_dir)
    failed = False

    for rules in rule_sets:
        if rules is None:
            continue
        try:
            evaluation = verify_claims(receipts, rules)
            results = evaluation.results
        except Exception as exc:
            raise RulesError(f"Rules could not be evaluated: {exc!r}") from exc
        matches = manifest.get("claim_set_hash") == claim_set_hash(rules)
        if matches:
            # The rules say what to test. Whether the test disproved the claim
            # is an observation, and it is recorded in the signed report.
            for r in results:
                if r.claim_id in disproved and r.passed:
                    r.passed = False
                    r.falsifier_status = "executed_failed"
                    r.actual += "; signed report says a falsifier disproved the claim"
        # Preserve set-level failures, including an empty evidence set, as
        # well as critical disproofs carried over from the signed report.
        critical_failure = any(not r.passed and r.severity == "critical" for r in results)
        verdict = "PASS" if evaluation.passed and not critical_failure else "FAIL"
        failed = failed or verdict == "FAIL"
        review.results.extend(results)
        review.rules_match = bool(review.rules_match) or matches
        portable = not any(c.check in _LOCAL_INPUT_CHECKS for c in rules)
        if matches and portable and verdict != attested:
            review.contradicted = True
            review.reasons.append(
                f"signed verdict is {attested}, but the same rules give "
                f"{verdict} on the evidence in this pack"
            )

    if review.results:
        review.recomputed = "FAIL" if failed else "PASS"
        review.basis = "recomputed"
        review.effective = review.recomputed

    if unresolved:
        review.basis = "unresolved"
        review.reasons.append(f"approved rules could not be evaluated: {unresolved}")
        if review.effective == "PASS":
            review.effective = "N/A"
    elif require_rules and review.basis == "signer_reported":
        review.reasons.append(
            "no approved rules supplied, so claims were not independently checked"
        )
        if review.effective == "PASS":
            review.effective = "N/A"

    # The two requirements compose. Keep the independent evaluation visible
    # even when it cannot satisfy a separately requested signer verdict.
    if require_attested_pass and attested != "PASS":
        review.reasons.append(f"required signer PASS, received {attested}")
        if attested == "FAIL":
            review.effective = "FAIL"
        elif review.effective != "FAIL":
            review.effective = "N/A"

    # Contents of the pack that no PASS can survive, whatever the rules.
    if disproved:
        review.effective = "FAIL"
        review.reasons.append(
            "signed report says a falsifier disproved: " + ", ".join(disproved)
        )
    if attested == "PASS" and not receipts:
        review.effective = "FAIL"
        review.reasons.append("signed verdict is PASS, but the pack has no receipts")

    return review


__all__ = [
    "ClaimReview",
    "RulesError",
    "resolve_rules",
    "review_claims",
    "rules_from_lock",
]
