"""Testes consumidores fail-closed do bundle JSON Schema Draft 2020-12 `AACA-F0 v1`.

Exercita vetores positivos e negativos para todos os 5 contratos fechados de
`schemas/aaca/aaca-f0.v1.schema.json`:
- `P_v1` (Manifesto de Evidência sem `classification`)
- `exit_status` (matriz discriminada B22 `P1–P13`)
- `BootstrapManifest` (B26 Ed25519 + disponibilidade)
- `CauseResolutionEvent` (B24 imutável com `resolved_index > introduced_index`)
- `AlgorithmCardV1` (grafo A1–A23 sem `epistemic_state` de entrada)
"""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = REPO_ROOT / "schemas" / "aaca" / "aaca-f0.v1.schema.json"

ALL_B22_PREDICATES: list[str] = [f"P{idx}" for idx in range(1, 14)]

B22_REJECTION_CODE_BY_PREDICATE: dict[str, str] = {
    "P1": "ERR_B22_P01_INVALID_UTF8",
    "P2": "ERR_B22_P02_NFC_REQUIRED",
    "P3": "ERR_B22_P03_DUPLICATE_KEY",
    "P4": "ERR_B22_P04_INVALID_JSON",
    "P5": "ERR_B22_P05_NUMERIC_DOMAIN",
    "P6": "ERR_B22_P06_NON_FINITE",
    "P7": "ERR_B22_P07_NEGATIVE_ZERO",
    "P8": "ERR_B22_P08_UNSAFE_INTEGER",
    "P9": "ERR_B22_P09_MAX_DEPTH",
    "P10": "ERR_B22_P10_MAX_BYTES",
    "P11": "ERR_B22_P11_AGGREGATE_LIMIT",
    "P12": "ERR_B22_P12_JCS_ORDER",
    "P13": "ERR_B22_P13_NON_IDEMPOTENT",
}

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

HEX64_A = "a" * 64
HEX64_B = "b" * 64
HEX64_C = "c" * 64
HEX64_ZERO = "0" * 64
HEX128_D = "d" * 128
HEX128_ZERO = "0" * 128
UCD15_PROJECTION_SHA256 = "4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d"
SAMPLE_UUID = "123e4567-e89b-42d3-a456-426614174000"
SAMPLE_UTC = "2026-12-24T14:30:00Z"


def _build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker estrito independente de extras opcionais do jsonschema."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not value.endswith("Z"):
            raise ValueError("date-time deve ser estritamente UTC com sufixo Z")
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True

    @checker.checks("uri", ValueError)
    def _check_uri(value: object) -> bool:
        if not isinstance(value, str):
            return True
        parsed = urlparse(value)
        if parsed.scheme != "https" or not parsed.netloc or any(c.isspace() for c in value):
            raise ValueError("uri deve ser HTTPS válida sem espaços")
        return True

    return checker


def _load_bundle() -> dict[str, Any]:
    assert SCHEMA_PATH.is_file(), f"Schema canônico ausente: {SCHEMA_PATH}"
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _make_validator(bundle: dict[str, Any], def_name: str | None = None) -> Draft202012Validator:
    checker = _build_strict_format_checker()
    if def_name is None:
        return Draft202012Validator(bundle, format_checker=checker)
    subschema: dict[str, Any] = {
        "$schema": bundle["$schema"],
        "$ref": f"#/$defs/{def_name}",
        "$defs": bundle["$defs"],
    }
    return Draft202012Validator(subschema, format_checker=checker)


def _subject_digest(subject_type: str, digest_hex: str = HEX64_A) -> dict[str, str]:
    domain_by_type = {
        "algorithm_card": "AACA:SUBJECT:ALGORITHM_CARD:v1",
        "evidence_artifact": "AACA:SUBJECT:EVIDENCE_ARTIFACT:v1",
        "formal_proof": "AACA:SUBJECT:FORMAL_PROOF:v1",
        "merkle_root": "AACA:SUBJECT:MERKLE_ROOT:v1",
        "bootstrap_bundle": "AACA:SUBJECT:BOOTSTRAP_BUNDLE:v1",
        "cause_event": "AACA:SUBJECT:CAUSE_EVENT:v1",
    }
    return {
        "subject_type": subject_type,
        "domain_tag": domain_by_type[subject_type],
        "algorithm": "SHA-256",
        "digest_hex": digest_hex,
    }


def _valid_p_v1() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.aaca.p.v1",
        "manifest_id": SAMPLE_UUID,
        "spec_ref": "AACA-F0.1",
        "spec_version": "v2.2.16-R5",
        "subject_digest": _subject_digest("evidence_artifact", HEX64_A),
        "canonicalization": {
            "unicode_version": "15.0.0",
            "normalization_form": "NFC",
            "json_canonicalization": "RFC8785",
            "ucd_projection_sha256": UCD15_PROJECTION_SHA256,
        },
        "artifacts": [
            {
                "artifact_id": "aaca-f0-evidence-001",
                "media_type": "application/json",
                "subject_digest": _subject_digest("formal_proof", HEX64_B),
                "byte_length": 4096,
                "source_uri": "https://artifacts.arkhe.dev/aaca/f0/evidence-001.json",
            }
        ],
        "merkle_anchor": {
            "rfc": "RFC9162",
            "tree_size": 9,
            "leaf_index": 8,
            "root_hash": "269d76a7b41d32cf5b5b99dd40945e058eac3025d5fcdeb84373c47318741050",
        },
        "producer_id": "arkhe-aaca-evidence-emitter-v1",
        "created_at_utc": SAMPLE_UTC,
    }


def _valid_exit_status_ok() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.aaca.exit-status.v1",
        "status": "OK",
        "exit_code": 0,
        "predicates_passed": list(ALL_B22_PREDICATES),
        "subject_digest": _subject_digest("evidence_artifact", HEX64_A),
        "evaluated_at_utc": SAMPLE_UTC,
    }


def _valid_exit_status_rejected(predicate: str = "P2") -> dict[str, Any]:
    return {
        "schema_version": "arkhe.aaca.exit-status.v1",
        "status": "REJECTED",
        "exit_code": 22,
        "failed_predicate": predicate,
        "rejection_code": B22_REJECTION_CODE_BY_PREDICATE[predicate],
        "detail": f"Violação fail-closed detectada no predicado B22 {predicate}.",
        "subject_digest": _subject_digest("evidence_artifact", HEX64_A),
        "evaluated_at_utc": SAMPLE_UTC,
    }


def _valid_bootstrap_manifest(
    *,
    status: str = "AVAILABLE",
    reachable_mirrors: int = 2,
) -> dict[str, Any]:
    return {
        "schema_version": "arkhe.aaca.bootstrap-manifest.v1",
        "manifest_id": SAMPLE_UUID,
        "subject_digest": _subject_digest("bootstrap_bundle", HEX64_A),
        "preimage_framing": {
            "protocol": "AACA-F0.1",
            "block": "B26",
            "domain_tag": "AACA-F0.1:BOOTSTRAP_MANIFEST:v1",
            "length_prefix_encoding": "LP32_BE",
        },
        "ed25519": {
            "algorithm": "Ed25519",
            "key_id": "arkhe-aaca-bootstrap-key-01",
            "public_key_hex": HEX64_B,
            "signature_hex": HEX128_D,
            "signed_at_utc": SAMPLE_UTC,
        },
        "availability": {
            "status": status,
            "min_quorum": 2,
            "reachable_mirrors": reachable_mirrors,
            "mirrors": [
                "https://mirror-1.arkhe.dev/aaca/bootstrap.json",
                "https://mirror-2.arkhe.dev/aaca/bootstrap.json",
            ],
            "checked_at_utc": SAMPLE_UTC,
            "ttl_seconds": 3600,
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
        "event_id": SAMPLE_UUID,
        "cause_id": "cause-b24-tc236-001",
        "immutable": True,
        "introduced_index": introduced_index,
        "resolved_index": resolved_index,
        "causal_delta": resolved_index - introduced_index,
        "tree_size": tree_size,
        "subject_digest": _subject_digest("cause_event", HEX64_A),
        "prev_state_root": HEX64_B,
        "transition_digest": HEX64_C,
        "recorded_at_utc": SAMPLE_UTC,
    }


def _validate_cause_resolution_semantics(
    event: dict[str, Any],
    validator: Draft202012Validator,
) -> None:
    """Valida contrato JSON Schema + invariantes causais B24 (TC-236) em modo fail-closed."""
    validator.validate(event)
    introduced = event["introduced_index"]
    resolved = event["resolved_index"]
    delta = event["causal_delta"]
    tree_size = event["tree_size"]
    if resolved <= introduced:
        raise ValueError("ERR_CAUSE_RESOLUTION_ORDER: resolved_index deve ser > introduced_index")
    if delta != resolved - introduced:
        raise ValueError("ERR_CAUSE_RESOLUTION_ORDER: causal_delta divergente da diferença real")
    if resolved >= tree_size:
        raise ValueError("ERR_CAUSE_RESOLUTION_ORDER: resolved_index fora dos limites de tree_size")


def _valid_algorithm_card(algorithm_id: str = "A3") -> dict[str, Any]:
    family, gate = CANONICAL_A1_A23_GRAPH[algorithm_id]
    return {
        "schema_version": "arkhe.aaca.algorithm-card.v1",
        "algorithm_id": algorithm_id,
        "family": family,
        "admission_gate": gate,
        "subject_digest": _subject_digest("algorithm_card", HEX64_A),
        "name": f"Algoritmo canônico {algorithm_id}",
        "problem_class": "classificacao_binaria_convexa_sob_shift",
        "inductive_bias": "fronteira_linear_com_regularizacao_l2",
        "invariant_derivation": "Equações de escore X^T(y - p) = 0 e convexidade estrita verificada.",
        "failure_modes": ["separacao_perfeita_sem_regularizacao"],
        "adversarial_test": {
            "test_name": "test_a3_separation_regularization_ablation",
            "mechanism_removed": "auto_l2_regularization_on_perfect_separation",
            "expected_failure": "divergencia_de_pesos_ou_nao_convergencia",
        },
        "impossibility_bound": {
            "kind": "VC",
            "statement": "Dimensão VC igual a d + 1 para hiperplanos em R^d.",
            "sample_complexity_condition": "n >= O((d + log(1/delta)) / eps^2)",
            "min_samples_n": 120,
            "observed_samples_n": 240,
        },
        "prerequisites": ["A1", "A2"] if algorithm_id == "A3" else [],
        "evidence_digests": [HEX64_B],
        "formal_proof_digest": HEX64_C,
    }


def _assert_rejected(validator: Draft202012Validator, payload: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        validator.validate(payload)


def test_f00_draft202012_schemas_reject_additional_properties_and_invalid_formats() -> None:
    """Teste consumidor obrigatório que exercita vetores positivos e negativos dos 5 contratos."""
    bundle = _load_bundle()
    root_validator = _make_validator(bundle)

    validators = {
        "P_v1": _make_validator(bundle, "P_v1"),
        "exit_status": _make_validator(bundle, "exit_status"),
        "BootstrapManifest": _make_validator(bundle, "BootstrapManifest"),
        "CauseResolutionEvent": _make_validator(bundle, "CauseResolutionEvent"),
        "AlgorithmCardV1": _make_validator(bundle, "AlgorithmCardV1"),
    }

    # 1) Vetores positivos: todos os 5 contratos passam tanto no bundle raiz quanto no $def específico.
    positives: list[tuple[str, dict[str, Any]]] = [
        ("P_v1", _valid_p_v1()),
        ("exit_status", _valid_exit_status_ok()),
        ("exit_status", _valid_exit_status_rejected("P2")),
        ("BootstrapManifest", _valid_bootstrap_manifest(status="AVAILABLE", reachable_mirrors=2)),
        ("BootstrapManifest", _valid_bootstrap_manifest(status="DEGRADED", reachable_mirrors=1)),
        ("BootstrapManifest", _valid_bootstrap_manifest(status="UNAVAILABLE", reachable_mirrors=0)),
        (
            "CauseResolutionEvent",
            _valid_cause_resolution_event(introduced_index=4, resolved_index=5),
        ),
        (
            "CauseResolutionEvent",
            _valid_cause_resolution_event(introduced_index=0, resolved_index=8),
        ),
        ("AlgorithmCardV1", _valid_algorithm_card("A3")),
    ]
    for def_name, payload in positives:
        root_validator.validate(payload)
        validators[def_name].validate(payload)

    # 2) Rejeição de additionalProperties em todos os 5 contratos (raiz e objetos aninhados).
    for def_name, factory in (
        ("P_v1", _valid_p_v1),
        ("exit_status", _valid_exit_status_ok),
        ("exit_status", _valid_exit_status_rejected),
        ("BootstrapManifest", _valid_bootstrap_manifest),
        ("CauseResolutionEvent", _valid_cause_resolution_event),
        ("AlgorithmCardV1", _valid_algorithm_card),
    ):
        with_extra = factory()
        with_extra["unexpected_field"] = "proibido"
        _assert_rejected(validators[def_name], with_extra)
        _assert_rejected(root_validator, with_extra)

    nested_extra_p = _valid_p_v1()
    nested_extra_p["merkle_anchor"]["extra_flag"] = True
    _assert_rejected(validators["P_v1"], nested_extra_p)

    nested_extra_card = _valid_algorithm_card("A3")
    nested_extra_card["adversarial_test"]["bypass"] = True
    _assert_rejected(validators["AlgorithmCardV1"], nested_extra_card)

    # 3) Validação estrita de format (date-time UTC, uri HTTPS, uuid canônico).
    bad_datetime_p = _valid_p_v1()
    bad_datetime_p["created_at_utc"] = "2026-12-24 14:30:00"
    _assert_rejected(validators["P_v1"], bad_datetime_p)

    bad_uuid_p = _valid_p_v1()
    bad_uuid_p["manifest_id"] = "not-a-valid-uuid"
    _assert_rejected(validators["P_v1"], bad_uuid_p)

    bad_uri_p = _valid_p_v1()
    bad_uri_p["artifacts"][0]["source_uri"] = "http://insecure.example.com/evidence.json"
    _assert_rejected(validators["P_v1"], bad_uri_p)

    bad_uri_bootstrap = _valid_bootstrap_manifest()
    bad_uri_bootstrap["availability"]["mirrors"] = ["ftp://mirror.arkhe.dev/bootstrap.json"]
    _assert_rejected(validators["BootstrapManifest"], bad_uri_bootstrap)

    bad_tz_exit = _valid_exit_status_ok()
    bad_tz_exit["evaluated_at_utc"] = "2026-12-24T14:30:00-03:00"
    _assert_rejected(validators["exit_status"], bad_tz_exit)

    # 4) Rejeição de digests SHA-256 / Ed25519 nulos e subject_digest incompatível por tipo.
    zero_digest_p = _valid_p_v1()
    zero_digest_p["subject_digest"]["digest_hex"] = HEX64_ZERO
    _assert_rejected(validators["P_v1"], zero_digest_p)

    mismatched_domain_p = _valid_p_v1()
    mismatched_domain_p["subject_digest"]["domain_tag"] = "AACA:SUBJECT:ALGORITHM_CARD:v1"
    _assert_rejected(validators["P_v1"], mismatched_domain_p)

    wrong_subject_type_card = _valid_algorithm_card("A3")
    wrong_subject_type_card["subject_digest"] = _subject_digest("evidence_artifact", HEX64_A)
    _assert_rejected(validators["AlgorithmCardV1"], wrong_subject_type_card)

    zero_sig_bootstrap = _valid_bootstrap_manifest()
    zero_sig_bootstrap["ed25519"]["signature_hex"] = HEX128_ZERO
    _assert_rejected(validators["BootstrapManifest"], zero_sig_bootstrap)

    # 5) P_v1 proíbe classification e epistemic_state no manifesto.
    p_with_classification = _valid_p_v1()
    p_with_classification["classification"] = "CONFIRMED"
    _assert_rejected(validators["P_v1"], p_with_classification)

    p_with_epistemic = _valid_p_v1()
    p_with_epistemic["epistemic_state"] = "FORMALLY_VERIFIED"
    _assert_rejected(validators["P_v1"], p_with_epistemic)

    # 6) exit_status: coerência discriminada B22.
    ok_nonzero_exit = _valid_exit_status_ok()
    ok_nonzero_exit["exit_code"] = 1
    _assert_rejected(validators["exit_status"], ok_nonzero_exit)

    ok_missing_predicate = _valid_exit_status_ok()
    ok_missing_predicate["predicates_passed"] = ALL_B22_PREDICATES[:-1]
    _assert_rejected(validators["exit_status"], ok_missing_predicate)

    rejected_zero_exit = _valid_exit_status_rejected("P1")
    rejected_zero_exit["exit_code"] = 0
    _assert_rejected(validators["exit_status"], rejected_zero_exit)

    rejected_mismatched_code = _valid_exit_status_rejected("P1")
    rejected_mismatched_code["rejection_code"] = "ERR_B22_P02_NFC_REQUIRED"
    _assert_rejected(validators["exit_status"], rejected_mismatched_code)

    # 7) BootstrapManifest: coerência de disponibilidade e framing B26.
    avail_zero_mirrors = _valid_bootstrap_manifest(status="AVAILABLE", reachable_mirrors=0)
    _assert_rejected(validators["BootstrapManifest"], avail_zero_mirrors)

    unavail_nonzero_mirrors = _valid_bootstrap_manifest(status="UNAVAILABLE", reachable_mirrors=1)
    _assert_rejected(validators["BootstrapManifest"], unavail_nonzero_mirrors)

    # 8) CauseResolutionEvent: imutabilidade e TC-236 (resolved_index > introduced_index).
    mutable_event = _valid_cause_resolution_event()
    mutable_event["immutable"] = False
    _assert_rejected(validators["CauseResolutionEvent"], mutable_event)

    # TC-236c (0 == 0) é rejeitado diretamente pelo schema (resolved_index minimum: 1, causal_delta minimum: 1).
    tc_236c = _valid_cause_resolution_event(introduced_index=0, resolved_index=1)
    tc_236c["resolved_index"] = 0
    tc_236c["causal_delta"] = 0
    _assert_rejected(validators["CauseResolutionEvent"], tc_236c)

    # TC-236a (5 == 5) e TC-236b (4 < 5) rejeitados pela verificação semântica B24.
    tc_236a = _valid_cause_resolution_event(introduced_index=5, resolved_index=6)
    tc_236a["resolved_index"] = 5
    with pytest.raises(ValueError, match="ERR_CAUSE_RESOLUTION_ORDER"):
        _validate_cause_resolution_semantics(tc_236a, validators["CauseResolutionEvent"])

    tc_236b = _valid_cause_resolution_event(introduced_index=5, resolved_index=6)
    tc_236b["resolved_index"] = 4
    with pytest.raises(ValueError, match="ERR_CAUSE_RESOLUTION_ORDER"):
        _validate_cause_resolution_semantics(tc_236b, validators["CauseResolutionEvent"])

    # TC-236d (4 -> 5) e TC-236e (0 -> 8) aceitos integralmente.
    _validate_cause_resolution_semantics(
        _valid_cause_resolution_event(introduced_index=4, resolved_index=5, tree_size=9),
        validators["CauseResolutionEvent"],
    )
    _validate_cause_resolution_semantics(
        _valid_cause_resolution_event(introduced_index=0, resolved_index=8, tree_size=9),
        validators["CauseResolutionEvent"],
    )

    # 9) AlgorithmCardV1: proíbe epistemic_state de entrada e valida acoplamento A1–A23.
    card_with_epistemic = _valid_algorithm_card("A3")
    card_with_epistemic["epistemic_state"] = "FORMALLY_VERIFIED"
    _assert_rejected(validators["AlgorithmCardV1"], card_with_epistemic)

    card_with_claimed = _valid_algorithm_card("A3")
    card_with_claimed["claimed_epistemic_state"] = "EMPIRICALLY_VALIDATED"
    _assert_rejected(validators["AlgorithmCardV1"], card_with_claimed)

    card_wrong_gate = _valid_algorithm_card("A3")
    card_wrong_gate["admission_gate"] = "A-G1"
    _assert_rejected(validators["AlgorithmCardV1"], card_wrong_gate)

    card_wrong_family = _valid_algorithm_card("A23")
    card_wrong_family["family"] = "F6"
    _assert_rejected(validators["AlgorithmCardV1"], card_wrong_family)


def test_f00_bundle_meta_schema_and_rust_regex_portability() -> None:
    """Garante conformidade Draft 2020-12, fechamento de objetos e portabilidade Rust/Python."""
    bundle = _load_bundle()
    assert bundle["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(bundle)

    expected_defs = {
        "P_v1",
        "exit_status",
        "BootstrapManifest",
        "CauseResolutionEvent",
        "AlgorithmCardV1",
    }
    assert expected_defs.issubset(set(bundle["$defs"].keys()))

    # Percorre recursivamente o bundle verificando:
    # 1) Todo objeto com `properties` declara `additionalProperties: false`
    # 2) Nenhum `pattern` usa lookahead/lookbehind (incompatível com crate `regex` do Rust).
    lookaround_re = re.compile(r"\(\?[=!<]")

    def _walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object" and "properties" in node:
                assert node.get("additionalProperties") is False, (
                    f"Objeto sem additionalProperties: false em {path}"
                )
            if "pattern" in node:
                pattern = node["pattern"]
                assert isinstance(pattern, str)
                assert not lookaround_re.search(pattern), (
                    f"Pattern com lookaround não portável para Rust em {path}: {pattern!r}"
                )
                re.compile(pattern)
            for key, value in node.items():
                if key in ("if", "then"):
                    continue
                _walk(value, f"{path}.{key}")
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(bundle, "$")


def test_f00_algorithm_card_v1_covers_full_a1_a23_competence_graph() -> None:
    """Verifica todos os 23 algoritmos A1–A23 contra o acoplamento (family, admission_gate)."""
    bundle = _load_bundle()
    validator = _make_validator(bundle, "AlgorithmCardV1")

    for algorithm_id, (family, gate) in CANONICAL_A1_A23_GRAPH.items():
        card = _valid_algorithm_card(algorithm_id)
        validator.validate(card)

        bad_family_card = copy.deepcopy(card)
        bad_family_card["family"] = "F7" if family != "F7" else "F1"
        _assert_rejected(validator, bad_family_card)

        bad_gate_card = copy.deepcopy(card)
        bad_gate_card["admission_gate"] = "A-G0" if gate != "A-G0" else "A-G1"
        _assert_rejected(validator, bad_gate_card)


def test_f00_exit_status_b22_matrix_p1_to_p13_exact_bijection() -> None:
    """Verifica a bijeção exata P1..P13 -> ERR_B22_P01..P13_* em exit_status."""
    bundle = _load_bundle()
    validator = _make_validator(bundle, "exit_status")

    for idx, predicate in enumerate(ALL_B22_PREDICATES):
        valid_rejected = _valid_exit_status_rejected(predicate)
        validator.validate(valid_rejected)

        next_predicate = ALL_B22_PREDICATES[(idx + 1) % len(ALL_B22_PREDICATES)]
        mismatched = copy.deepcopy(valid_rejected)
        mismatched["rejection_code"] = B22_REJECTION_CODE_BY_PREDICATE[next_predicate]
        _assert_rejected(validator, mismatched)
