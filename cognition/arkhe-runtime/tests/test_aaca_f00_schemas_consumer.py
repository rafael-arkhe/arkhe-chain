"""Testes consumidores fail-closed para o bundle consolidado AACA-F0.0 (JSON Schema Draft 2020-12).

Exercita vetores positivos e negativos para todos os cinco contratos publicados em
``schemas/aaca/aaca-f0.v1.schema.json``:
- ``P_v1`` (Manifesto de Evidência, sem ``classification``)
- ``exit_status`` (matriz discriminada B22 ``P1–P13`` + ``OK``)
- ``BootstrapManifest`` (B26 Ed25519 + disponibilidade fail-closed)
- ``CauseResolutionEvent`` (B24 imutável com ``resolved_index > introduced_index`` / ``TC-236``)
- ``AlgorithmCardV1`` (alinhado ao grafo ``A1–A23`` sem ``epistemic_state`` de entrada)
"""

from __future__ import annotations

import copy
import json
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import UUID

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = REPO_ROOT / "schemas" / "aaca" / "aaca-f0.v1.schema.json"

DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema"
UCD15_PROJECTION_SHA256 = "4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d"
ZERO_SHA256 = "0" * 64
ZERO_ED25519_SIG = "0" * 128

B22_EXIT_MATRIX: tuple[tuple[int, str, str], ...] = (
    (1, "P1", "ERR_B22_P01_INVALID_UTF8"),
    (2, "P2", "ERR_B22_P02_NFC_REQUIRED"),
    (3, "P3", "ERR_B22_P03_DUPLICATE_KEY"),
    (4, "P4", "ERR_B22_P04_INVALID_JSON"),
    (5, "P5", "ERR_B22_P05_NUMERIC_DOMAIN"),
    (6, "P6", "ERR_B22_P06_NON_FINITE"),
    (7, "P7", "ERR_B22_P07_NEGATIVE_ZERO"),
    (8, "P8", "ERR_B22_P08_UNSAFE_INTEGER"),
    (9, "P9", "ERR_B22_P09_MAX_DEPTH"),
    (10, "P10", "ERR_B22_P10_MAX_BYTES"),
    (11, "P11", "ERR_B22_P11_AGGREGATE_LIMIT"),
    (12, "P12", "ERR_B22_P12_JCS_ORDER"),
    (13, "P13", "ERR_B22_P13_NON_IDEMPOTENT"),
)

CANONICAL_A1_A23_GRAPH: dict[str, tuple[str, str]] = {
    "A1": ("F1", "A-G1"),
    "A2": ("F1", "A-G1"),
    "A3": ("F1", "A-G2"),
    "A4": ("F2", "A-G3"),
    "A5": ("F2", "A-G3"),
    "A6": ("F1", "A-G1"),
    "A7": ("F1", "A-G1"),
    "A8": ("F3", "A-G5"),
    "A9": ("F3", "A-G5"),
    "A10": ("F4", "A-G6"),
    "A11": ("F3", "A-G5"),
    "A12": ("F3", "A-G5"),
    "A13": ("F5", "A-G7"),
    "A14": ("F5", "A-G7"),
    "A15": ("F5", "A-G7"),
    "A16": ("F5", "A-G7"),
    "A17": ("F2", "A-G4"),
    "A18": ("F2", "A-G4"),
    "A19": ("F6", "A-G8"),
    "A20": ("F6", "A-G8"),
    "A21": ("F6", "A-G8"),
    "A22": ("F6", "A-G8"),
    "A23": ("F7", "A-G8"),
}

SUBJECT_DOMAIN_BY_TYPE: dict[str, str] = {
    "evidence_manifest": "AACA-F0.1:EVIDENCE_MANIFEST:v1",
    "bootstrap_manifest": "AACA-F0.1:BOOTSTRAP_MANIFEST:v1",
    "cause_resolution_event": "AACA-F0.1:CAUSE_RESOLUTION:v1",
    "algorithm_card": "AACA-F0.1:ALGORITHM_CARD:v1",
    "result_digest": "AACA-F0.1:RESULT_DIGEST:v1",
    "transition_digest": "AACA-F0.1:TRANSITION_DIGEST:v1",
    "merkle_leaf": "RFC9162:LEAF:0x00",
    "merkle_root": "RFC9162:MTH:v1",
}


def _hex64(ch: str) -> str:
    return ch * 64


def _hex128(ch: str) -> str:
    return ch * 128


def _build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker Draft 2020-12 com validação estrita de date-time, uri e uuid."""
    checker = copy.deepcopy(Draft202012Validator.FORMAT_CHECKER)

    @checker.checks("date-time", ValueError)
    def _check_rfc3339_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            return False
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True

    @checker.checks("uri", ValueError)
    def _check_https_uri(value: object) -> bool:
        if not isinstance(value, str):
            return True
        parsed = urlparse(value)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)

    @checker.checks("uuid", ValueError)
    def _check_uuid(value: object) -> bool:
        if not isinstance(value, str):
            return True
        UUID(value)
        return True

    return checker


def _load_bundle_schema() -> dict[str, Any]:
    assert SCHEMA_PATH.is_file(), f"Bundle consolidado AACA-F0.0 ausente: {SCHEMA_PATH}"
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _validator_for_def(bundle: dict[str, Any], def_name: str) -> Draft202012Validator:
    subschema = {
        "$schema": bundle["$schema"],
        "$defs": bundle["$defs"],
        "$ref": f"#/$defs/{def_name}",
    }
    return Draft202012Validator(subschema, format_checker=_build_strict_format_checker())


def _validator_for_root(bundle: dict[str, Any]) -> Draft202012Validator:
    return Draft202012Validator(bundle, format_checker=_build_strict_format_checker())


def _validate_semantic_coherence(def_name: str, payload: dict[str, Any]) -> None:
    """Valida invariantes semânticos entre campos irmãos que complementam o Draft 2020-12."""
    if def_name == "CauseResolutionEvent":
        introduced = payload["introduced_index"]
        resolved = payload["resolved_index"]
        tree_size = payload["tree_size"]
        if not (0 <= introduced < resolved < tree_size):
            raise ValueError(
                f"ERR_CAUSE_RESOLUTION_ORDER: esperado 0 <= {introduced} < {resolved} < {tree_size}"
            )
    elif def_name == "P_v1":
        anchor = payload["merkle_anchor"]
        if anchor["leaf_index"] >= anchor["tree_size"]:
            raise ValueError("ERR_B25_INVALID_INDEX: leaf_index deve ser < tree_size")
    elif def_name == "BootstrapManifest":
        issued = datetime.fromisoformat(payload["issued_at_utc"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(payload["expires_at_utc"].replace("Z", "+00:00"))
        if expires <= issued:
            raise ValueError("ERR_BOOTSTRAP_WINDOW: expires_at_utc deve ser > issued_at_utc")
        availability = payload["availability"]
        if availability["quorum_threshold"] > len(availability["replica_endpoints"]):
            raise ValueError(
                "ERR_BOOTSTRAP_QUORUM: quorum_threshold excede quantidade de replica_endpoints"
            )
    elif def_name == "AlgorithmCardV1":
        prereqs = payload.get("prerequisites", [])
        if payload["algorithm_id"] in prereqs:
            raise ValueError("ERR_ALGORITHM_SELF_CYCLE: algoritmo não pode depender de si mesmo")


def _valid_subject_digest(subject_type: str, fill: str = "a") -> dict[str, Any]:
    return {
        "subject_type": subject_type,
        "domain_tag": SUBJECT_DOMAIN_BY_TYPE[subject_type],
        "hash_algorithm": "SHA-256",
        "digest_hex": _hex64(fill),
    }


def _valid_exit_status_ok() -> dict[str, Any]:
    return {
        "status": "OK",
        "exit_code": 0,
        "code": "OK",
        "detail": "Todos os predicados B22 P1-P13 satisfeitos.",
    }


def _valid_p_v1() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.aaca.p.v1",
        "spec_id": "AACA-F0.1",
        "manifest_id": "550e8400-e29b-41d4-a716-446655440001",
        "created_at_utc": "2026-12-24T12:00:00Z",
        "subject_digest": _valid_subject_digest("result_digest", "1"),
        "canonicalization": {
            "unicode_version": "15.0.0",
            "normalization": "NFC",
            "jcs_rfc": "RFC-8785",
            "ucd15_projection_sha256": UCD15_PROJECTION_SHA256,
        },
        "merkle_anchor": {
            "rfc": "RFC-9162",
            "tree_size": 4,
            "leaf_index": 2,
            "root_hash": "b58b736e3a6242c7581f69bfcf16843ce39a28afb31b26bf09b1777a45dc7aeb",
            "audit_path": [
                "fd4dc93aab4d2a1aeb26c391e7731c34eac662f8841e9145ffb3d6285fb18129",
                "4ad61b54b96f1e69240fe2693ae15e073aafc1f968cbfabc5a8faa4c13c6b43d",
            ],
        },
        "artifacts": [
            {
                "artifact_id": "a3-calibration-report",
                "media_type": "application/json",
                "sha256": _hex64("2"),
                "size_bytes": 2048,
            }
        ],
        "exit_status": _valid_exit_status_ok(),
    }


def _valid_bootstrap_manifest() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.aaca.bootstrap-manifest.v1",
        "spec_id": "AACA-F0.1",
        "manifest_id": "550e8400-e29b-41d4-a716-446655440002",
        "issued_at_utc": "2026-12-24T12:00:00Z",
        "expires_at_utc": "2026-12-25T12:00:00Z",
        "subject_digest": _valid_subject_digest("bootstrap_manifest", "3"),
        "preimage_framing": {
            "framing_spec": "PREIMAGE-FRAME-01",
            "magic_prefix": "AACA-F0.1",
            "domain_tag": "AACA-F0.1:BOOTSTRAP_MANIFEST:v1",
            "length_prefix_encoding": "u32_be",
        },
        "ed25519_trust": {
            "algorithm": "Ed25519",
            "key_id": "arkhe-aaca-root-ed25519-01",
            "public_key_hex": _hex64("4"),
            "signature_hex": _hex128("5"),
            "signed_preimage_sha256": _hex64("6"),
        },
        "availability": {
            "status": "AVAILABLE",
            "fail_closed_action": "ALLOW_BOOTSTRAP",
            "quorum_threshold": 2,
            "replica_endpoints": [
                "https://aaca-node-1.arkhe.dev/bootstrap",
                "https://aaca-node-2.arkhe.dev/bootstrap",
            ],
            "checked_at_utc": "2026-12-24T12:00:00Z",
            "max_staleness_seconds": 300,
        },
    }


def _valid_cause_resolution_event(
    *,
    introduced_index: int = 4,
    resolved_index: int = 5,
    tree_size: int = 9,
) -> dict[str, Any]:
    return {
        "schema_version": "arkhe.aaca.cause-resolution-event.v1",
        "event_id": "550e8400-e29b-41d4-a716-446655440003",
        "event_type": "CAUSE_RESOLUTION",
        "immutable": True,
        "cause_id": "cause-b24-tc236d",
        "introduced_index": introduced_index,
        "resolved_index": resolved_index,
        "tree_size": tree_size,
        "state_q": "CONFIRMED",
        "from_state_r": "PENDING",
        "to_state_r": "RESOLVED",
        "idempotency_key": "idemp-b23-0001",
        "prev_state_root": _hex64("7"),
        "result_digest": _hex64("8"),
        "transition_digest": _hex64("9"),
        "subject_digest": _valid_subject_digest("cause_resolution_event", "a"),
        "recorded_at_utc": "2026-12-24T12:05:00Z",
    }


def _valid_algorithm_card(algorithm_id: str = "A3") -> dict[str, Any]:
    family, gate = CANONICAL_A1_A23_GRAPH[algorithm_id]
    return {
        "schema_version": "arkhe.aaca.algorithm-card.v1",
        "algorithm_id": algorithm_id,
        "family": family,
        "admission_gate": gate,
        "name": f"Algoritmo Canônico {algorithm_id}",
        "problem_class": "classificacao_binaria_convexa_calibrada",
        "inductive_bias": "fronteira_linear_em_log_odds_com_regularizacao_l2",
        "invariant_derivation": "Gradiente nulo nas equacoes de escore X^T(y - p) = 0",
        "failure_modes": [
            "separacao_perfeita_sem_regularizacao",
            "descalibracao_sob_shift_covariado",
        ],
        "adversarial_test": {
            "test_name": "test_a3_perfect_separation_fails_without_l2",
            "mechanism_removed": "regularizacao_l2_na_verossimilhanca",
            "expected_failure": "divergencia_de_norma_de_pesos_e_ece_acima_do_limite",
        },
        "impossibility_bound": {
            "kind": "VC",
            "statement": "Dimensao VC = d + 1 para hiperplanos em R^d",
            "sample_complexity_condition": "n >= O((d + log(1/delta)) / eps^2)",
            "min_samples_n": 120,
            "observed_samples_n": 240,
        },
        "prerequisites": ["A1", "A2"] if algorithm_id == "A3" else [],
        "evidence_digests": [_hex64("b")],
        "formal_proof_digest": _hex64("c"),
        "subject_digest": _valid_subject_digest("algorithm_card", "d"),
    }


def test_f00_draft202012_schemas_reject_additional_properties_and_invalid_formats() -> None:
    """Teste consumidor obrigatório que falha fechado se qualquer um dos 5 contratos regredir."""
    bundle = _load_bundle_schema()
    assert bundle["$schema"] == DRAFT_2020_12_URI
    Draft202012Validator.check_schema(bundle)

    required_defs = {
        "P_v1",
        "exit_status",
        "BootstrapManifest",
        "CauseResolutionEvent",
        "AlgorithmCardV1",
        "subject_digest",
    }
    assert required_defs.issubset(bundle["$defs"].keys())

    root_validator = _validator_for_root(bundle)
    validators = {
        name: _validator_for_def(bundle, name)
        for name in (
            "P_v1",
            "exit_status",
            "BootstrapManifest",
            "CauseResolutionEvent",
            "AlgorithmCardV1",
        )
    }

    # 1. Vetores positivos para todos os 5 contratos (validados no $def específico e na raiz oneOf).
    positive_vectors: dict[str, dict[str, Any]] = {
        "P_v1": _valid_p_v1(),
        "exit_status": _valid_exit_status_ok(),
        "BootstrapManifest": _valid_bootstrap_manifest(),
        "CauseResolutionEvent": _valid_cause_resolution_event(),
        "AlgorithmCardV1": _valid_algorithm_card("A3"),
    }
    for name, payload in positive_vectors.items():
        validators[name].validate(payload)
        root_validator.validate(payload)
        _validate_semantic_coherence(name, payload)

    # 2. Rejeição estrita de additionalProperties na raiz de cada um dos 5 contratos.
    for name, payload in positive_vectors.items():
        mutated = copy.deepcopy(payload)
        mutated["unexpected_extra_field"] = "forbidden"
        with pytest.raises(ValidationError):
            validators[name].validate(mutated)
        with pytest.raises(ValidationError):
            root_validator.validate(mutated)

    # 3. Rejeição de additionalProperties em objetos aninhados críticos.
    nested_extra_cases: list[tuple[str, dict[str, Any]]] = []

    p_v1_nested = _valid_p_v1()
    p_v1_nested["canonicalization"]["extra"] = True
    nested_extra_cases.append(("P_v1", p_v1_nested))

    p_v1_artifact = _valid_p_v1()
    p_v1_artifact["artifacts"][0]["extra"] = "x"
    nested_extra_cases.append(("P_v1", p_v1_artifact))

    bm_nested = _valid_bootstrap_manifest()
    bm_nested["ed25519_trust"]["extra"] = "x"
    nested_extra_cases.append(("BootstrapManifest", bm_nested))

    bm_avail = _valid_bootstrap_manifest()
    bm_avail["availability"]["extra"] = "x"
    nested_extra_cases.append(("BootstrapManifest", bm_avail))

    card_adv = _valid_algorithm_card("A3")
    card_adv["adversarial_test"]["extra"] = "x"
    nested_extra_cases.append(("AlgorithmCardV1", card_adv))

    for name, payload in nested_extra_cases:
        with pytest.raises(ValidationError):
            validators[name].validate(payload)

    # 4. Proibição explícita de `classification` nos manifestos (P_v1 e BootstrapManifest).
    p_v1_classified = _valid_p_v1()
    p_v1_classified["classification"] = "CONFIDENTIAL"
    with pytest.raises(ValidationError):
        validators["P_v1"].validate(p_v1_classified)

    bm_classified = _valid_bootstrap_manifest()
    bm_classified["classification"] = "PUBLIC"
    with pytest.raises(ValidationError):
        validators["BootstrapManifest"].validate(bm_classified)

    # 5. Proibição explícita de `epistemic_state` e `claimed_epistemic_state` na entrada de AlgorithmCardV1.
    for forbidden_key in ("epistemic_state", "claimed_epistemic_state"):
        card_with_state = _valid_algorithm_card("A3")
        card_with_state[forbidden_key] = "FORMALLY_VERIFIED"
        with pytest.raises(ValidationError):
            validators["AlgorithmCardV1"].validate(card_with_state)

    # 6. Validação estrita de formatos (date-time, uri, uuid, sha256_hex não-nulo, Ed25519 não-nulo).
    invalid_format_cases: list[tuple[str, dict[str, Any]]] = []

    p_v1_bad_dt = _valid_p_v1()
    p_v1_bad_dt["created_at_utc"] = "2026-13-40 25:99:99"
    invalid_format_cases.append(("P_v1", p_v1_bad_dt))

    p_v1_bad_uuid = _valid_p_v1()
    p_v1_bad_uuid["manifest_id"] = "not-a-valid-uuid"
    invalid_format_cases.append(("P_v1", p_v1_bad_uuid))

    p_v1_zero_sha = _valid_p_v1()
    p_v1_zero_sha["artifacts"][0]["sha256"] = ZERO_SHA256
    invalid_format_cases.append(("P_v1", p_v1_zero_sha))

    p_v1_upper_sha = _valid_p_v1()
    p_v1_upper_sha["artifacts"][0]["sha256"] = _hex64("A")
    invalid_format_cases.append(("P_v1", p_v1_upper_sha))

    bm_http_uri = _valid_bootstrap_manifest()
    bm_http_uri["availability"]["replica_endpoints"] = ["http://insecure.arkhe.dev/bootstrap"]
    invalid_format_cases.append(("BootstrapManifest", bm_http_uri))

    bm_zero_sig = _valid_bootstrap_manifest()
    bm_zero_sig["ed25519_trust"]["signature_hex"] = ZERO_ED25519_SIG
    invalid_format_cases.append(("BootstrapManifest", bm_zero_sig))

    bm_short_pk = _valid_bootstrap_manifest()
    bm_short_pk["ed25519_trust"]["public_key_hex"] = "abcd"
    invalid_format_cases.append(("BootstrapManifest", bm_short_pk))

    cre_bad_dt = _valid_cause_resolution_event()
    cre_bad_dt["recorded_at_utc"] = "2026-12-24"
    invalid_format_cases.append(("CauseResolutionEvent", cre_bad_dt))

    card_zero_proof = _valid_algorithm_card("A3")
    card_zero_proof["formal_proof_digest"] = ZERO_SHA256
    invalid_format_cases.append(("AlgorithmCardV1", card_zero_proof))

    for name, payload in invalid_format_cases:
        with pytest.raises(ValidationError):
            validators[name].validate(payload)


def test_exit_status_b22_discriminated_matrix_and_negative_pairs() -> None:
    """Valida todos os 13 predicados B22 P1..P13 + OK e rejeita pareamentos incoerentes."""
    bundle = _load_bundle_schema()
    validator = _validator_for_def(bundle, "exit_status")

    validator.validate(_valid_exit_status_ok())

    for exit_code, predicate_id, code in B22_EXIT_MATRIX:
        valid_entry = {
            "status": "REJECTED",
            "exit_code": exit_code,
            "predicate_id": predicate_id,
            "code": code,
            "detail": f"Violação normativa {predicate_id}",
        }
        validator.validate(valid_entry)

    # Pareamentos inválidos devem falhar fechado.
    bad_entries = [
        {"status": "OK", "exit_code": 1, "code": "OK"},
        {"status": "OK", "exit_code": 0, "code": "OK", "predicate_id": "P1"},
        {
            "status": "REJECTED",
            "exit_code": 0,
            "predicate_id": "P1",
            "code": "ERR_B22_P01_INVALID_UTF8",
        },
        {
            "status": "REJECTED",
            "exit_code": 1,
            "predicate_id": "P2",
            "code": "ERR_B22_P01_INVALID_UTF8",
        },
        {
            "status": "REJECTED",
            "exit_code": 2,
            "predicate_id": "P2",
            "code": "ERR_B22_P01_INVALID_UTF8",
        },
    ]
    for bad in bad_entries:
        with pytest.raises(ValidationError):
            validator.validate(bad)


def test_subject_digest_explicit_type_domain_coherence() -> None:
    """Garante que subject_digest exige domain_tag exato por subject_type e rejeita trocas."""
    bundle = _load_bundle_schema()
    subject_validator = _validator_for_def(bundle, "subject_digest")

    for subject_type in SUBJECT_DOMAIN_BY_TYPE:
        subject_validator.validate(_valid_subject_digest(subject_type, "e"))

    # domain_tag trocado para outro tipo deve ser rejeitado.
    mismatched = _valid_subject_digest("algorithm_card", "e")
    mismatched["domain_tag"] = SUBJECT_DOMAIN_BY_TYPE["result_digest"]
    with pytest.raises(ValidationError):
        subject_validator.validate(mismatched)

    # BootstrapManifest rejeita subject_digest cujo subject_type != bootstrap_manifest.
    bm_validator = _validator_for_def(bundle, "BootstrapManifest")
    bm_wrong_subject = _valid_bootstrap_manifest()
    bm_wrong_subject["subject_digest"] = _valid_subject_digest("algorithm_card", "f")
    with pytest.raises(ValidationError):
        bm_validator.validate(bm_wrong_subject)


def test_bootstrap_manifest_availability_fail_closed_coherence() -> None:
    """Garante coerência fail-closed entre availability.status e fail_closed_action."""
    bundle = _load_bundle_schema()
    validator = _validator_for_def(bundle, "BootstrapManifest")

    for degraded_status in ("DEGRADED", "UNAVAILABLE"):
        halted = _valid_bootstrap_manifest()
        halted["availability"]["status"] = degraded_status
        halted["availability"]["fail_closed_action"] = "HALT_ADMISSION"
        validator.validate(halted)

        unsafe_allow = _valid_bootstrap_manifest()
        unsafe_allow["availability"]["status"] = degraded_status
        unsafe_allow["availability"]["fail_closed_action"] = "ALLOW_BOOTSTRAP"
        with pytest.raises(ValidationError):
            validator.validate(unsafe_allow)

    # AVAILABLE com HALT_ADMISSION também é incoerente no contrato discriminado.
    avail_halt = _valid_bootstrap_manifest()
    avail_halt["availability"]["fail_closed_action"] = "HALT_ADMISSION"
    with pytest.raises(ValidationError):
        validator.validate(avail_halt)


def test_cause_resolution_event_b24_immutability_and_tc236_order() -> None:
    """Valida imutabilidade B24 e matriz normativa TC-236 (resolved_index > introduced_index)."""
    bundle = _load_bundle_schema()
    validator = _validator_for_def(bundle, "CauseResolutionEvent")

    # Casos válidos TC-236d (4 -> 5) e TC-236e (0 -> 8).
    for introduced, resolved in ((4, 5), (0, 8)):
        ev = _valid_cause_resolution_event(
            introduced_index=introduced,
            resolved_index=resolved,
            tree_size=9,
        )
        validator.validate(ev)
        _validate_semantic_coherence("CauseResolutionEvent", ev)

    # Mutabilidade proibida (immutable: false) falha no schema.
    mutable_ev = _valid_cause_resolution_event()
    mutable_ev["immutable"] = False
    with pytest.raises(ValidationError):
        validator.validate(mutable_ev)

    # TC-236c (0 -> 0) falha diretamente no schema (resolved_index.minimum == 1).
    tc236c = _valid_cause_resolution_event(introduced_index=0, resolved_index=0, tree_size=9)
    with pytest.raises(ValidationError):
        validator.validate(tc236c)

    # Inteiro inseguro (> 2^53 - 1, B22 P8) falha diretamente no schema.
    unsafe_int = _valid_cause_resolution_event(
        introduced_index=1,
        resolved_index=9007199254740992,
        tree_size=9007199254740992,
    )
    with pytest.raises(ValidationError):
        validator.validate(unsafe_int)

    # TC-236a (5 -> 5), TC-236b (5 -> 4) e resolved_index >= tree_size falham na coerência B24.
    for introduced, resolved, tree_size in ((5, 5, 9), (5, 4, 9), (2, 9, 9)):
        ev = _valid_cause_resolution_event(
            introduced_index=introduced,
            resolved_index=resolved,
            tree_size=tree_size,
        )
        with pytest.raises(ValueError, match="ERR_CAUSE_RESOLUTION_ORDER"):
            _validate_semantic_coherence("CauseResolutionEvent", ev)


def test_algorithm_card_v1_full_a1_a23_graph_alignment_and_rejects_mismatch() -> None:
    """Valida todos os 23 algoritmos A1..A23 e rejeita divergências de família ou gate."""
    bundle = _load_bundle_schema()
    validator = _validator_for_def(bundle, "AlgorithmCardV1")

    for algorithm_id in CANONICAL_A1_A23_GRAPH:
        card = _valid_algorithm_card(algorithm_id)
        validator.validate(card)
        _validate_semantic_coherence("AlgorithmCardV1", card)

    # Família incorreta para A3 (esperado F1, enviado F2) falha no schema.
    bad_family = _valid_algorithm_card("A3")
    bad_family["family"] = "F2"
    with pytest.raises(ValidationError):
        validator.validate(bad_family)

    # Gate incorreto para A3 (esperado A-G2, enviado A-G1 — AACA-I12) falha no schema.
    bad_gate = _valid_algorithm_card("A3")
    bad_gate["admission_gate"] = "A-G1"
    with pytest.raises(ValidationError):
        validator.validate(bad_gate)

    # A23 pertence a F7/A-G8; atribuir F6 deve falhar no schema.
    bad_a23 = _valid_algorithm_card("A23")
    bad_a23["family"] = "F6"
    with pytest.raises(ValidationError):
        validator.validate(bad_a23)
