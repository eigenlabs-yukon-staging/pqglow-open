#!/usr/bin/env python3
"""pqglow gate: the protected checker of the pqglow challenge on Yukon.

Reads {"design": [<part>, ...]} on stdin. The parts, joined, are one design sheet in strict
ASCII JSON (rules.md, section 2). The gate parses the sheet, checks it against the rules and
budgets of rules.md under this challenge's profile, builds and verifies every hash-based
message for real, and prints one JSON object. passed is true only when every step passed;
every number is then computed here, never taken from the submission. No submitted code runs.
"""
import hashlib
import json
import os
import sys

PROFILE = "open"
MAX_DESIGN_BYTES = 16384

_here = os.path.dirname(os.path.abspath(__file__))
for _base in ("/snapshot/files/checkers", os.path.join(_here, "files", "checkers"), _here):
    if os.path.isfile(os.path.join(_base, "model.py")):
        sys.path.insert(0, _base)
        break

NUMBERS = ("consensus_bits_per_sec", "stack_bits_per_sec", "classical_consensus_bits_per_sec",
           "votor_good_bits_per_sec", "votor_skip_bits_per_sec", "votor_worst_bits_per_sec",
           "key_list_bytes_per_epoch", "key_distribution_bits_per_sec", "one_time_keys_per_slot",
           "max_message_payload_bytes", "finality_proof_bytes", "transaction_auth_bytes",
           "consensus_verify_core_ms", "consensus_verify_worst_core_ms",
           "executed_variants", "modelled_variants", "rejection_tests")


def _result(stage, message, **numbers):
    out = {"passed": stage == "verified", "stage": stage, "message": message[:1000], "profile": PROFILE,
           "design_sha256": numbers.pop("design_sha256", "")}
    for name in NUMBERS:
        out[name] = numbers.get(name, 0)
    return out


def evaluate(inputs):
    try:
        parts = inputs["design"]
        text = "".join(parts)
        if len(text.encode("ascii")) > MAX_DESIGN_BYTES:
            return _result("policy_rejected", f"the design sheet exceeds {MAX_DESIGN_BYTES} bytes")
    except (KeyError, TypeError, UnicodeEncodeError) as exc:
        return _result("policy_rejected", f"the design sheet is not ASCII text ({type(exc).__name__})")
    try:
        import contract as K
        import model as M
        from check_submission import _no_constants, _no_duplicates
        from execute import execute
        from verify import metrics
    except Exception as exc:                                   # the bundle itself is broken
        return _result("checker_error", f"checker files missing: {type(exc).__name__}")
    try:
        raw = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except (ValueError, RecursionError) as exc:
        return _result("policy_rejected", f"the design sheet is not strict JSON: {str(exc)[:200]}")
    if not isinstance(raw, dict):
        return _result("policy_rejected", "the design sheet must be a JSON object")
    digest = hashlib.sha256(json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    try:
        design = M.Design(raw, K.PROFILES[PROFILE])
    except M.DesignError as exc:
        return _result("policy_rejected", str(exc), design_sha256=digest)
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError, RecursionError) as exc:
        return _result("policy_rejected", f"malformed design sheet ({type(exc).__name__})", design_sha256=digest)
    if design.violations:
        return _result("contract_rejected", "; ".join(design.violations), design_sha256=digest)
    m = metrics(design)
    run = execute(design)
    if run["errors"]:
        return _result("execution_rejected", "; ".join(run["errors"]), design_sha256=digest)
    return _result(
        "verified", f"{design.name or 'design'}: every rule, budget and execution check passed",
        design_sha256=digest,
        consensus_bits_per_sec=m["consensusBitsPerSec"], stack_bits_per_sec=m["stackBitsPerSec"],
        classical_consensus_bits_per_sec=m["classicalConsensusBitsPerSec"],
        votor_good_bits_per_sec=m["votorGoodBitsPerSec"], votor_skip_bits_per_sec=m["votorSkipBitsPerSec"],
        votor_worst_bits_per_sec=m["votorWorstBitsPerSec"], key_list_bytes_per_epoch=m["keyListBytesPerEpoch"],
        key_distribution_bits_per_sec=m["keyDistributionBitsPerSec"], one_time_keys_per_slot=m["oneTimeKeysPerSlot"],
        max_message_payload_bytes=m["maxMessagePayloadBytes"], finality_proof_bytes=m["finalityProofBytes"] or 0,
        transaction_auth_bytes=m["transactionAuthBytes"], consensus_verify_core_ms=m["consensusVerifyCoreMs"],
        consensus_verify_worst_core_ms=m["consensusVerifyWorstCoreMs"],
        executed_variants=run["executedVariants"], modelled_variants=run["modelledVariants"],
        rejection_tests=run["rejectionTests"])


if __name__ == "__main__":
    try:
        result = evaluate(json.load(sys.stdin))
    except Exception as exc:                                   # fail closed, never crash
        result = _result("checker_error", f"unexpected {type(exc).__name__}")
    print(json.dumps(result, ensure_ascii=True))
