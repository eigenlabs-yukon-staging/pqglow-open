#!/usr/bin/env python3
"""Turn a design sheet into this challenge's submission.

  python3 tools/pack.py my-design.json            # checks it and writes submission/submission.json
  python3 tools/pack.py my-design.json --check    # only prints the checker's result

The sheet travels inside submission/submission.json, as the `design` input of the single
`pqglow_gate` check, split into parts of at most 4,000 characters. This script runs the same
checker the challenge runs and writes the claim with the checker's own numbers. You still write
submission/proof.md yourself: say what the design changes and why each rule of rules.md holds.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PART = 4000


def parts_of(text: str) -> list[str]:
    out, current = [], ""
    for line in text.splitlines(keepends=True):
        while len(line) > PART:
            if current:
                out.append(current)
                current = ""
            out.append(line[:PART])
            line = line[PART:]
        if len(current) + len(line) > PART:
            out.append(current)
            current = ""
        current += line
    if current:
        out.append(current)
    return out


def run_gate(parts: list[str]) -> dict:
    proc = subprocess.run([sys.executable, "-I", "-B", str(ROOT / "checkers" / "pqglow_gate.py")],
                          input=json.dumps({"design": parts}), capture_output=True, text=True, timeout=300)
    if proc.returncode != 0:
        raise SystemExit(f"checker failed to run:\n{proc.stderr}")
    return json.loads(proc.stdout)


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        raise SystemExit(__doc__)
    sheet = json.loads(Path(args[0]).read_text(encoding="ascii"))
    parts = parts_of(json.dumps(sheet, indent=1) + "\n")
    if len(parts) > 8:
        raise SystemExit("the design sheet is too long: at most 8 parts of 4,000 characters")
    result = run_gate(parts)
    print(json.dumps(result, indent=2))
    if not result["passed"]:
        print(f"\nNOT ACCEPTED ({result['stage']}): {result['message']}", file=sys.stderr)
        return 1
    if "--check" in sys.argv:
        return 0
    name = sheet.get("name") or "design"
    claim = (f"For the design sheet declared in this submission's pqglow_gate check ({name}), the protected checker "
             f"returns passed: true and consensus_bits_per_sec {result['consensus_bits_per_sec']} under the "
             f"{result['profile']} profile. This is a statement about the rules, cost model and reference "
             "deployment of rules.md only. It is not a claim that the design is secure on a real network, that it "
             "is optimal, or that any idea in it is new.")
    submission = {"version": 1, "title": name[:120], "claims": [claim], "experiments": [],
                  "checks": [{"check": "pqglow_gate", "inputs": {"design": parts}}]}
    target = ROOT / "submission" / "submission.json"
    target.write_text(json.dumps(submission, indent=2) + "\n", encoding="ascii")
    print(f"\nwrote {target.relative_to(ROOT)}; now write submission/proof.md", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
