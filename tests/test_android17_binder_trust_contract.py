"""Testes consumidores fail-closed para o contrato Android 17 Binder Trust (A17-BINDER-TRUST-001).

Guardrail mecânico:
  - Qualquer remoção ou corrupção do schema `docs/contracts/A17-BINDER-TRUST-001.schema.json`
    ou de qualquer fixture negativa (`BND-N001..BND-N010`) em
    `docs/contracts/fixtures/a17-binder-trust-fixtures-v0.1.json` falha esta suíte imediatamente.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_DOC_PATH = (
    REPO_ROOT / "docs" / "contracts" / "ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md"
)
SCHEMA_PATH = REPO_ROOT / "docs" / "contracts" / "A17-BINDER-TRUST-001.schema.json"
FIXTURES_PATH = (
    REPO_ROOT / "docs" / "contracts" / "fixtures" / "a17-binder-trust-fixtures-v0.1.json"
)

EXPECTED_NEGATIVE_IDS = [f"BND-N{idx:03d}" for idx in range(1, 11)]
EXPECTED_POSITIVE_IDS = [f"BND-P{idx:03d}" for idx in range(1, 4)]


def _load_schema() -> dict[str, Any]:
    assert SCHEMA_PATH.is_file(), f"Schema obrigatório ausente: {SCHEMA_PATH}"
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _load_fixtures() -> dict[str, Any]:
    assert FIXTURES_PATH.is_file(), f"Arquivo de fixtures obrigatório ausente: {FIXTURES_PATH}"
    return json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))


def _iter_object_schemas(node: Any, path: str = "$") -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        if node.get("type") == "object":
            found.append((path, node))
        for key, value in node.items():
            found.extend(_iter_object_schemas(value, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_object_schemas(item, f"{path}[{idx}]"))
    return found


def _format_error_path(error_path: Any) -> str:
    parts = [str(part) for part in error_path]
    return ".".join(parts) if parts else "$"


def test_schema_is_valid_draft_2020_12_and_strictly_closed() -> None:
    schema = _load_schema()
    assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
    assert schema.get("title") == "BinderCallerContext"
    Draft202012Validator.check_schema(schema)

    object_nodes = _iter_object_schemas(schema)
    assert len(object_nodes) >= 7, "Schema deve modelar BinderCallerContext e seus subobjetos."
    for node_path, node in object_nodes:
        assert node.get("additionalProperties") is False, (
            f"{SCHEMA_PATH.name}:{node_path} deve declarar `additionalProperties: false`."
        )


def test_contract_document_tracks_schema_and_all_negative_fixtures() -> None:
    assert CONTRACT_DOC_PATH.is_file(), f"Documento normativo ausente: {CONTRACT_DOC_PATH}"
    content = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for token in [
        "A17-BINDER-TRUST-001",
        "BinderCallerContext",
        "docs/contracts/A17-BINDER-TRUST-001.schema.json",
        "docs/contracts/fixtures/a17-binder-trust-fixtures-v0.1.json",
        "tests/test_android17_binder_trust_contract.py",
        *EXPECTED_NEGATIVE_IDS,
    ]:
        assert token in content, f"Referência obrigatória ausente no contrato: {token}"


def test_fixture_catalog_completeness_guardrail() -> None:
    fixtures = _load_fixtures()
    assert fixtures.get("contract_id") == "A17-BINDER-TRUST-001"
    assert fixtures.get("schema_path") == "docs/contracts/A17-BINDER-TRUST-001.schema.json"

    positive_ids = [case["id"] for case in fixtures["positive_cases"]]
    negative_ids = [case["id"] for case in fixtures["negative_cases"]]
    assert positive_ids == EXPECTED_POSITIVE_IDS, (
        f"Fixtures positivas esperadas {EXPECTED_POSITIVE_IDS}, obtidas {positive_ids}."
    )
    assert negative_ids == EXPECTED_NEGATIVE_IDS, (
        f"Fixtures negativas obrigatórias {EXPECTED_NEGATIVE_IDS}, obtidas {negative_ids}."
    )


@pytest.mark.parametrize("case_id", EXPECTED_POSITIVE_IDS)
def test_positive_fixtures_pass_draft_2020_12_validator(case_id: str) -> None:
    schema = _load_schema()
    validator = Draft202012Validator(schema)
    fixtures = _load_fixtures()
    case = next(item for item in fixtures["positive_cases"] if item["id"] == case_id)

    errors = list(validator.iter_errors(case["payload"]))
    assert not errors, f"Fixture positiva {case_id} deveria passar, mas falhou: {errors}"


@pytest.mark.parametrize("case_id", EXPECTED_NEGATIVE_IDS)
def test_negative_fixtures_fail_closed_with_expected_cause(case_id: str) -> None:
    schema = _load_schema()
    validator = Draft202012Validator(schema)
    fixtures = _load_fixtures()
    case = next(item for item in fixtures["negative_cases"] if item["id"] == case_id)

    errors = list(validator.iter_errors(case["payload"]))
    assert errors, f"Fixture negativa {case_id} deveria ser rejeitada em modo fail-closed."

    observed = [(_format_error_path(err.path), err.validator) for err in errors]
    expected_pair = (case["expected_error_path"], case["expected_validator"])
    assert expected_pair in observed, (
        f"Fixture negativa {case_id} falhou pelo motivo errado. "
        f"Esperado {expected_pair}, observado {observed}."
    )


@pytest.mark.parametrize(
    "nested_path",
    [
        (),
        ("kernel_identity",),
        ("package_provenance",),
        ("binder_boundary",),
        ("binder_boundary", "binder_flags"),
        ("binder_boundary", "permission_gate"),
        ("trust_policy",),
    ],
)
def test_additional_properties_rejected_at_every_object_level(nested_path: tuple[str, ...]) -> None:
    schema = _load_schema()
    validator = Draft202012Validator(schema)
    fixtures = _load_fixtures()
    payload = copy.deepcopy(fixtures["positive_cases"][0]["payload"])

    target: dict[str, Any] = payload
    for key in nested_path:
        target = target[key]
    target["unexpected_extra_field"] = "injected"

    errors = list(validator.iter_errors(payload))
    assert any(err.validator == "additionalProperties" for err in errors), (
        f"Propriedade extra em {'.'.join(nested_path) or '$'} deveria ser bloqueada."
    )


@pytest.mark.parametrize(
    ("mutator_name", "path_keys", "bad_value"),
    [
        ("cross_user_allowed", ("binder_boundary", "binder_flags", "cross_user_allowed"), True),
        (
            "permission_denied",
            ("binder_boundary", "permission_gate", "check_result"),
            "PERMISSION_DENIED",
        ),
        ("invalid_calling_pid", ("kernel_identity", "calling_pid"), 0),
        ("ttl_above_cap", ("trust_policy", "ttl_seconds"), 301),
        ("permissive_mode", ("trust_policy", "fail_closed_mode"), "PERMISSIVE"),
    ],
)
def test_fail_closed_boundary_mutations_rejected(
    mutator_name: str,
    path_keys: tuple[str, ...],
    bad_value: Any,
) -> None:
    schema = _load_schema()
    validator = Draft202012Validator(schema)
    fixtures = _load_fixtures()
    payload = copy.deepcopy(fixtures["positive_cases"][0]["payload"])

    target: dict[str, Any] = payload
    for key in path_keys[:-1]:
        target = target[key]
    target[path_keys[-1]] = bad_value

    errors = list(validator.iter_errors(payload))
    assert errors, f"Mutação fail-closed `{mutator_name}` deveria ser rejeitada."
