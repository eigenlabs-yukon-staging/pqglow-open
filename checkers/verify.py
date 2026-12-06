#!/usr/bin/env python3
"""Check one pqglow submission and print a JSON report.

  python3 verifier/verify.py --track consensus submission/consensus

Steps: source policy -> parse the design sheet -> rules (security floor, required properties,
packet limit, quorum arithmetic, budgets) -> execution of every hash-based message with a
counted SHA-256 oracle (honest messages must verify within the analysed cost; altered,
misbound, replayed and foreign ones must be rejected) -> score. Any failure gives
status != verified.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import contract as K  # noqa: E402
import model as M  # noqa: E402
import primitives as P  # noqa: E402
import reference  # noqa: E402
from check_submission import check  # noqa: E402
from execute import execute  # noqa: E402

BITS_PER_BYTE_PER_SLOT = 8 * 1000 // K.SLOT_MS      # bytes per slot -> bits per second


def par() -> M.Design:
    """Classical Alpenglow, priced by the same engine."""
    return M.Design(reference.CLASSICAL, allow_classical=True)


def metrics(d: M.Design) -> dict:
    """Everything reported for a design. The names are part of the contract."""
    n = K.VALIDATORS
    classical = par()
    full, zero = d.one_time_keys_per_slot()
    cpu, cpu_worst = d.verify_core_ms(), d.verify_core_ms("worst")
    proof = d.finality_proof()
    families = set()
    for variants in d.messages.values():
        for v in variants:
            ev = v["evidence"]
            families.add("channel-mac" if ev["kind"] == "mac"
                         else P.SIGNATURES[ev["scheme"]]["family"] if ev["kind"] == "sig" else "hash")
    payloads = [size for s in K.SCENARIO_PERMILLE for size, frags, _ in d.datagrams(s) if frags == 1]
    epoch = d.epoch_bytes()
    keys = (n - 1) * d.key_list_bytes()
    return {
        "consensusBitsPerSec": d.score("consensus"),
        "stackBitsPerSec": d.score("stack"),
        "classicalConsensusBitsPerSec": classical.score("consensus"),
        "classicalStackBitsPerSec": classical.score("stack"),
        "votorGoodBitsPerSec": d.votor_bytes("good") * BITS_PER_BYTE_PER_SLOT,
        "votorSkipBitsPerSec": d.votor_bytes("skip") * BITS_PER_BYTE_PER_SLOT,
        "votorWorstBitsPerSec": d.votor_bytes("worst") * BITS_PER_BYTE_PER_SLOT,
        "classicalVotorGoodBitsPerSec": classical.votor_bytes("good") * BITS_PER_BYTE_PER_SLOT,
        "keyListBytesPerEpoch": d.key_list_bytes(),
        "keyDistributionBitsPerSec": round(keys * BITS_PER_BYTE_PER_SLOT / K.EPOCH_SLOTS),
        "channelBitsPerSec": round(float(epoch - keys) * BITS_PER_BYTE_PER_SLOT / K.EPOCH_SLOTS),
        "oneTimeKeysPerSlot": full + zero,
        "fullSignatureKeysPerSlot": full,
        "keygenCompressionsPerSlot": d.keygen_compressions_per_slot(),
        "maxMessagePayloadBytes": max(payloads) if payloads else 0,
        "shredDataBytes": d.shred_data_bytes(),
        "transactionBytes": d.tx_bytes(),
        "transactionAuthBytes": d.tx_auth_bytes(),
        "finalityProofBytes": proof[0] if proof else None,
        "finalityProofOption": proof[1] if proof else None,
        "consensusVerifyCoreMs": round(cpu["votor"] + cpu["blocks"], 3),
        "consensusVerifyWorstCoreMs": round(cpu_worst["votor"] + cpu_worst["blocks"], 3),
        "transactionVerifyCoreMs": round(cpu["transactions"], 3),
        "certificateMode": d.mode,
        "consensusFamilies": "+".join(sorted(families)),
    }


def verify(track: str, submission: Path) -> dict:
    report = {"status": "failed", "track": track, "contract": K.CONTRACT_VERSION,
              "score": None, "metrics": None, "errors": []}
    if track not in K.TRACKS:
        report["errors"].append(f"unknown track {track}")
        return report
    policy = check(submission)
    if not policy["ok"]:
        report.update(status="policy_rejected", errors=policy["errors"])
        return report
    try:
        design = M.Design(policy["design"], K.PROFILES[K.TRACKS[track]["profile"]])
    except M.DesignError as exc:
        report.update(status="policy_rejected", errors=[str(exc)])
        return report
    except (TypeError, ValueError, KeyError, AttributeError, OverflowError, RecursionError) as exc:
        report.update(status="policy_rejected", errors=[f"malformed design sheet ({type(exc).__name__})"])
        return report
    report["design"] = design.name
    if design.violations:
        report.update(status="contract_rejected", errors=design.violations)
        return report
    report["metrics"] = metrics(design)
    run = execute(design)
    report["metrics"].update(executedVariants=run["executedVariants"], modelledVariants=run["modelledVariants"],
                             rejectionTests=run["rejectionTests"])
    if run["errors"]:
        report.update(status="execution_rejected", errors=run["errors"])
        return report
    report.update(status="verified", score=design.score(K.TRACKS[track]["scope"]))
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--track", required=True, choices=sorted(K.TRACKS))
    ap.add_argument("submission", type=Path)
    args = ap.parse_args()
    report = verify(args.track, args.submission)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
