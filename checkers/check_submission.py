#!/usr/bin/env python3
"""Source policy for one track directory: exactly design.json (and an optional NOTES.md)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

MAX_DESIGN_BYTES = 16384
MAX_NOTES_BYTES = 65536
ALLOWED = {"design.json", "NOTES.md"}


def _no_duplicates(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_constants(name):
    raise ValueError(f"{name} is not allowed")


def check(root: Path) -> dict:
    errors: list[str] = []
    result = {"ok": False, "errors": errors, "design": None}
    if not root.is_dir() or root.is_symlink():
        errors.append(f"{root} must be a plain directory")
        return result
    for entry in root.iterdir():
        if entry.is_symlink() or not entry.is_file():
            errors.append(f"{entry.name}: only regular files are allowed")
        elif entry.name not in ALLOWED:
            errors.append(f"{entry.name}: not an allowed file ({', '.join(sorted(ALLOWED))})")
    design = root / "design.json"
    if not design.is_file():
        errors.append("design.json is required")
    elif design.stat().st_size > MAX_DESIGN_BYTES:
        errors.append(f"design.json exceeds {MAX_DESIGN_BYTES} bytes")
    notes = root / "NOTES.md"
    if notes.is_file() and notes.stat().st_size > MAX_NOTES_BYTES:
        errors.append(f"NOTES.md exceeds {MAX_NOTES_BYTES} bytes")
    if errors:
        return result
    try:
        raw = json.loads(design.read_text(encoding="ascii"), object_pairs_hook=_no_duplicates,
                         parse_constant=_no_constants)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:      # JSONDecodeError is a ValueError
        errors.append(f"design.json is not strict ASCII JSON: {str(exc)[:200]}")
        return result
    if not isinstance(raw, dict):
        errors.append("design.json must be a JSON object")
        return result
    result.update(ok=True, design=raw)
    return result


if __name__ == "__main__":
    out = check(Path(sys.argv[1] if len(sys.argv) > 1 else "submission/consensus"))
    print(json.dumps({"ok": out["ok"], "errors": out["errors"]}, indent=2))
    raise SystemExit(0 if out["ok"] else 1)
