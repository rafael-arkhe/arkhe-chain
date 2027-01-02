#!/usr/bin/env python3
from __future__ import annotations

import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
for _candidate_scripts_dir in (root.parent / "scripts", Path.cwd() / "scripts"):
    if (_candidate_scripts_dir / "verify_federation_contract.py").is_file():
        if str(_candidate_scripts_dir) not in sys.path:
            sys.path.insert(0, str(_candidate_scripts_dir))
        break

from verify_federation_contract import loads_strict_json_object  # noqa: E402


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(f"FAIL_CLOSED: {message}")


def verify_vectors() -> tuple[int, str]:
    data = loads_strict_json_object(
        (root / "tests/golden_vectors.json").read_text(encoding="utf-8"),
        context="tests/golden_vectors.json",
    )

    ids = [v["id"] for v in data["vectors"]]
    _require(len(ids) == len(set(ids)), "duplicate vector ids")

    required = {
        "BLAKE3-001",
        "BLAKE3-002",
        "GGUF-CANON-001",
        "MMR-001",
        "MMR-1LEAF-001",
        "MMR-3LEAF-001",
        "MMR-5LEAF-001",
        "MMR-7LEAF-001",
        "C2PA-001",
        "C2PA-NEG-001",
    }
    missing = required - set(ids)
    _require(not missing, f"missing vectors: {sorted(missing)}")

    for v in data["vectors"]:
        if v["component"] == "C2PA Manifest Parsing":
            _require(
                v["status"] == "READY",
                f"C2PA vector must be READY: {v['id']} ({v['status']})",
            )
        if v["component"] == "WormGraph MMR":
            _require(v["status"] == "READY", str(v["id"]))
            _require(
                "inclusion_proof_kinds" not in v["expected_output"],
                f"campo legado inclusion_proof_kinds proibido em AKG-MMR-v2: {v['id']}",
            )
            proofs = v["expected_output"]["proofs"]
            _require(
                len(proofs) == v["input"]["leaf_count"],
                f"proof count mismatch for {v['id']}: {len(proofs)} != {v['input']['leaf_count']}",
            )
            for p in proofs:
                _require(
                    "inclusion_proof_kinds" not in p,
                    f"campo legado inclusion_proof_kinds proibido em AKG-MMR-v2: {v['id']}",
                )
                hs = p["inclusion_proof_hashes"]
                ds = p["inclusion_proof_directions"]
                _require(
                    len(hs) == len(ds),
                    f"inclusion_proof_hashes/directions length mismatch for {v['id']}",
                )
                _require(
                    all(isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h) for h in hs),
                    f"invalid inclusion_proof_hashes entry for {v['id']}",
                )
                _require(
                    all(
                        isinstance(x, str)
                        and (x in ("left", "right") or re.fullmatch(r"bag_peak_\d+", x, re.ASCII))
                        for x in ds
                    ),
                    f"invalid inclusion_proof_directions entry for {v['id']}",
                )
        elif v["component"] == "C2PA Manifest Parsing":
            _require(v["status"] == "READY", f"C2PA vector must be READY: {v['id']}")
            if v["id"] == "C2PA-001":
                cose = v.get("standard_cose_sign1")
                _require(isinstance(cose, dict), "C2PA-001 missing standard_cose_sign1")
                _require(
                    cose.get("profile") == "c2pa-cose-sign1-x509-v1",
                    "C2PA-001 invalid standard_cose_sign1 profile",
                )
                _require(
                    cose["positive"]["expected_status"] == "SIGNATURE_VALID",
                    "C2PA-001 positive expected_status must be SIGNATURE_VALID",
                )
                _require(
                    cose["positive"]["expected_c2pa_standard_validation"]
                    == "COSE_SIGN1_X509_VERIFIED",
                    "C2PA-001 positive expected_c2pa_standard_validation must be COSE_SIGN1_X509_VERIFIED",
                )
                _require(
                    cose["positive"]["expected_authority"] is False,
                    "C2PA-001 positive expected_authority must be False (V-05)",
                )
                _require(
                    cose["negative"]["expected_status"] == "SIGNATURE_INVALID",
                    "C2PA-001 negative expected_status must be SIGNATURE_INVALID",
                )
                _require(
                    cose["negative"]["expected_c2pa_standard_validation"] == "FAILED",
                    "C2PA-001 negative expected_c2pa_standard_validation must be FAILED",
                )
                _require(
                    cose["negative"]["expected_authority"] is False,
                    "C2PA-001 negative expected_authority must be False (V-05)",
                )

    c2pa_file = loads_strict_json_object(
        (root / "vectors/c2pa/valid-minimal.json").read_text(encoding="utf-8"),
        context="vectors/c2pa/valid-minimal.json",
    )
    _require(
        c2pa_file["id"] == "C2PA-001" and c2pa_file["status"] == "READY",
        "valid-minimal.json must be READY",
    )
    _require(
        "standard_cose_sign1" in c2pa_file,
        "valid-minimal.json missing standard_cose_sign1",
    )

    return len(data["vectors"]), str(data["mmr_profile_ref"]["digest_hex"])


def main() -> int:
    try:
        vector_count, mmr_profile = verify_vectors()
    except (ValueError, KeyError, TypeError, OSError) as exc:
        message = str(exc)
        if not message.startswith("FAIL_CLOSED:"):
            message = f"FAIL_CLOSED: {message}"
        print(message, file=sys.stderr)
        return 1

    print("PASS: static golden-vector contract")
    print("vectors:", vector_count)
    print("mmr_profile:", mmr_profile)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
