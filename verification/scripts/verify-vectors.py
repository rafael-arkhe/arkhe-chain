#!/usr/bin/env python3
from __future__ import annotations

import json
import re
import unicodedata
from pathlib import Path


def loads_strict_json_object(raw: str) -> dict[str, object]:
    """Desserializa um objeto JSON sob disciplina estrita AACA/F0.1 (NFC + sem duplicatas/não finitos)."""
    if not isinstance(raw, str):
        raise ValueError(
            f"Entrada JSON estrita AACA/F0.1 deve ser str, obtido {type(raw).__name__}"
        )
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            "Entrada JSON com UTF-8 inválido proibida sob disciplina AACA/F0.1"
        ) from exc

    def _reject_non_finite_constant(token: str) -> object:
        raise ValueError(f"Constante JSON não finita proibida sob disciplina AACA/F0.1: {token!r}")

    def _strict_object_pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        seen_raw_keys: set[str] = set()
        for key, value in pairs:
            try:
                key.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    "Chave JSON com UTF-8 inválido proibida sob disciplina AACA/F0.1"
                ) from exc
            normalized_key = unicodedata.normalize("NFC", key)
            if key in seen_raw_keys:
                raise ValueError(f"Chave JSON duplicada proibida sob disciplina AACA/F0.1: {key!r}")
            if normalized_key in result:
                raise ValueError(
                    "Colisão de chaves JSON após normalização NFC proibida sob "
                    f"disciplina AACA/F0.1: {normalized_key!r}"
                )
            seen_raw_keys.add(key)
            result[normalized_key] = value
        return result

    parsed = json.loads(
        raw,
        object_pairs_hook=_strict_object_pairs_hook,
        parse_constant=_reject_non_finite_constant,
    )
    if not isinstance(parsed, dict):
        raise ValueError("Documento JSON deve ser um objeto JSON válido sob disciplina AACA/F0.1")
    return parsed


root = Path(__file__).resolve().parents[1]
data = loads_strict_json_object((root / "tests/golden_vectors.json").read_text(encoding="utf-8"))

ids = [v["id"] for v in data["vectors"]]
assert len(ids) == len(set(ids)), "duplicate vector ids"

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
assert not missing, f"missing vectors: {sorted(missing)}"

for v in data["vectors"]:
    if v["component"] == "C2PA Manifest Parsing":
        assert v["status"] == "READY", f"C2PA vector must be READY: {v['id']} ({v['status']})"
    if v["component"] == "WormGraph MMR":
        assert v["status"] == "READY", v["id"]
        assert "inclusion_proof_kinds" not in v["expected_output"], (
            f"campo legado inclusion_proof_kinds proibido em AKG-MMR-v2: {v['id']}"
        )
        proofs = v["expected_output"]["proofs"]
        assert len(proofs) == v["input"]["leaf_count"]
        for p in proofs:
            assert "inclusion_proof_kinds" not in p, (
                f"campo legado inclusion_proof_kinds proibido em AKG-MMR-v2: {v['id']}"
            )
            hs = p["inclusion_proof_hashes"]
            ds = p["inclusion_proof_directions"]
            assert len(hs) == len(ds)
            assert all(isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h) for h in hs)
            assert all(
                isinstance(x, str)
                and (x in ("left", "right") or re.fullmatch(r"bag_peak_\d+", x, re.ASCII))
                for x in ds
            )
    elif v["component"] == "C2PA Manifest Parsing":
        assert v["status"] == "READY", f"C2PA vector must be READY: {v['id']}"
        if v["id"] == "C2PA-001":
            cose = v.get("standard_cose_sign1")
            assert isinstance(cose, dict), "C2PA-001 missing standard_cose_sign1"
            assert cose.get("profile") == "c2pa-cose-sign1-x509-v1"
            assert cose["positive"]["expected_status"] == "SIGNATURE_VALID"
            assert (
                cose["positive"]["expected_c2pa_standard_validation"] == "COSE_SIGN1_X509_VERIFIED"
            )
            assert cose["positive"]["expected_authority"] is False
            assert cose["negative"]["expected_status"] == "SIGNATURE_INVALID"
            assert cose["negative"]["expected_c2pa_standard_validation"] == "FAILED"
            assert cose["negative"]["expected_authority"] is False

c2pa_file = loads_strict_json_object(
    (root / "vectors/c2pa/valid-minimal.json").read_text(encoding="utf-8")
)
assert c2pa_file["id"] == "C2PA-001" and c2pa_file["status"] == "READY", (
    "valid-minimal.json must be READY"
)
assert "standard_cose_sign1" in c2pa_file, "valid-minimal.json missing standard_cose_sign1"

print("PASS: static golden-vector contract")
print("vectors:", len(data["vectors"]))
print("mmr_profile:", data["mmr_profile_ref"]["digest_hex"])
