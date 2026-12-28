#!/usr/bin/env python3
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _candidate_scripts_dir in (ROOT.parent.parent / "scripts", Path.cwd() / "scripts"):
    if (_candidate_scripts_dir / "verify_federation_contract.py").is_file():
        if str(_candidate_scripts_dir) not in sys.path:
            sys.path.insert(0, str(_candidate_scripts_dir))
        break

from verify_federation_contract import loads_strict_json_object  # noqa: E402

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(f"FAIL_CLOSED: {message}")


def main() -> int:
    try:
        data = loads_strict_json_object(
            (ROOT / "tests/golden_vectors.json").read_text(encoding="utf-8"),
            context="tests/golden_vectors.json",
        )
        vectors = data.get("vectors")
        _require(isinstance(vectors, list), "tests/golden_vectors.json missing vectors list")
        mmrs = [v for v in vectors if isinstance(v, dict) and v.get("component") == "WormGraph MMR"]
        _require(bool(mmrs), "tests/golden_vectors.json contains no WormGraph MMR vectors")

        # Generator itself has fail-closed BLAKE3 known-answer checks. Execute and capture for provenance.
        generator_cmd = [
            sys.executable,
            *(["-O"] * sys.flags.optimize),
            str(ROOT / "scripts/generate_vectors.py"),
        ]
        proc = subprocess.run(generator_cmd, capture_output=True, text=True, check=False)
        if proc.returncode:
            if proc.stdout:
                print(proc.stdout)
            if proc.stderr:
                print(proc.stderr, file=sys.stderr)
            return proc.returncode

        # Structural checks on committed golden vectors (fail-closed even under python3 -O).
        for v in mmrs:
            vec_id = v.get("id", "<unknown>")
            _require(v.get("status") == "READY", f"{vec_id}: status must be READY")
            inp = v.get("input")
            expected = v.get("expected_output")
            _require(isinstance(inp, dict), f"{vec_id}: input must be object")
            _require(isinstance(expected, dict), f"{vec_id}: expected_output must be object")
            n = inp.get("leaf_count")
            proofs = expected.get("proofs")
            _require(
                isinstance(n, int) and not isinstance(n, bool) and n > 0,
                f"{vec_id}: leaf_count must be positive int",
            )
            _require(
                isinstance(proofs, list) and len(proofs) == n,
                f"{vec_id}: proof count mismatch",
            )
            for i, p in enumerate(proofs):
                _require(isinstance(p, dict), f"{vec_id}: proof[{i}] must be object")
                _require(p.get("target_index") == i, f"{vec_id}: proof[{i}] target_index mismatch")
                hashes = p.get("inclusion_proof_hashes")
                directions = p.get("inclusion_proof_directions")
                kinds = p.get("inclusion_proof_kinds")
                _require(
                    isinstance(hashes, list)
                    and isinstance(directions, list)
                    and isinstance(kinds, list)
                    and len(hashes) == len(directions) == len(kinds),
                    f"{vec_id}: proof[{i}] array length mismatch",
                )
                for h in hashes:
                    _require(
                        isinstance(h, str) and HEX64_RE.fullmatch(h) is not None,
                        f"{vec_id}: proof[{i}] invalid hash hex {h!r}",
                    )
                for d in directions:
                    _require(
                        d in ("left", "right"),
                        f"{vec_id}: proof[{i}] invalid direction {d!r}",
                    )
                for k in kinds:
                    _require(
                        k in ("node", "bag"),
                        f"{vec_id}: proof[{i}] invalid kind {k!r}",
                    )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print(
        "PASS: committed MMR vectors are structurally complete for sizes",
        [v["input"]["leaf_count"] for v in mmrs],
    )
    print(proc.stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
