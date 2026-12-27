"""Testes de contrato (pytest) para o catálogo canônico de blueprints E2E dos conectores externos.

Valida o consumidor real `scripts/check_architecture.py` contra
`docs/architecture/connectors-blueprints.json`, garantindo falha fechada quando qualquer
conector obrigatório (`juno`, `agievm`, `salesforce-crm-bridge`, `mcp`) perde `diagram_ref`,
`sla`, `fail_closed_modes` ou referência válida em `integration_test_refs`.
"""

from __future__ import annotations

import ast
import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "check_architecture.py"
CATALOG_PATH = ROOT / "docs" / "architecture" / "connectors-blueprints.json"
SLO_BUDGETS_PATH = ROOT / "scripts" / "load" / "slo-budgets.json"

sys.path.insert(0, str(ROOT / "scripts"))
import check_architecture  # noqa: E402


def _load_real_catalog() -> dict:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def _load_real_slo_budgets() -> dict:
    return json.loads(SLO_BUDGETS_PATH.read_text(encoding="utf-8"))


def _run_check_architecture(catalog_path: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if catalog_path is not None:
        env["ARKHE_CONNECTOR_BLUEPRINTS_PATH"] = str(catalog_path)
    else:
        env.pop("ARKHE_CONNECTOR_BLUEPRINTS_PATH", None)
    return subprocess.run(
        [sys.executable, str(SCRIPT)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_real_connector_blueprints_catalog_passes_validator() -> None:
    """O catálogo real do repositório deve passar com zero erros e cobrir os 4 conectores."""
    errors = check_architecture.check_connector_blueprints(ROOT)
    assert errors == [], f"Catálogo real falhou na validação: {errors}"

    slo_errors = check_architecture.check_slo_budgets_parity(ROOT)
    assert slo_errors == [], f"Paridade de slo-budgets.json falhou na validação: {slo_errors}"

    catalog = _load_real_catalog()
    assert catalog["contract"] == "ConnectorBlueprintContractV1"
    assert catalog["schema_version"] == 1
    assert set(check_architecture.REQUIRED_EXTERNAL_CONNECTORS).issubset(
        set(catalog["connectors"].keys())
    )

    # Defaults canônicos dos clientes refletidos no catálogo e em scripts/load/slo-budgets.json.
    assert catalog["connectors"]["agievm"]["sla"]["timeout_ms"] == 5000
    assert catalog["connectors"]["juno"]["sla"]["timeout_ms"] == 10000

    juno_failover = catalog["connectors"]["juno"].get("multi_endpoint_failover")
    assert isinstance(juno_failover, dict), (
        "Conector 'juno' deve registrar explicitamente o estado de failover multi-endpoint."
    )
    assert juno_failover.get("supported") is True
    assert juno_failover.get("status") == "implemented"
    assert juno_failover.get("config_field") == "fallback_nodes"

    crm_modes = set(catalog["connectors"]["salesforce-crm-bridge"]["fail_closed_modes"])
    assert {"ERR_WITNESS_REQUIRED", "ERR_ROLLBACK_DETECTED"}.issubset(crm_modes)

    slo_budgets = _load_real_slo_budgets()
    assert slo_budgets["connectors"]["agievm"]["timeout_ms"] == 5000
    assert slo_budgets["connectors"]["juno"]["timeout_ms"] == 10000
    assert "aaca-evidence-api" in slo_budgets["services"]
    evidence_slo = slo_budgets["services"]["aaca-evidence-api"]
    assert evidence_slo["blueprint_ref"] == "mcp"
    assert evidence_slo["p95_ms"] == 150
    assert evidence_slo["p99_ms"] == 300
    assert evidence_slo["timeout_ms"] == 5000
    assert evidence_slo["max_error_rate"] == 0.01

    # Garante que o CLI real não reporta nenhum erro de connector_blueprints ou slo_budgets.
    proc = _run_check_architecture()
    connector_failures = [
        line
        for line in proc.stdout.splitlines()
        if "connector_blueprints" in line or "slo_budgets" in line
    ]
    assert connector_failures == [], (
        f"CLI reportou falhas de conector/SLO no baseline: {connector_failures}"
    )


@pytest.mark.parametrize(
    ("connector", "mutation", "expected_token"),
    [
        ("juno", "drop_sla", "connector_blueprints[juno]: missing or invalid 'sla'"),
        (
            "agievm",
            "drop_sla_field",
            "connector_blueprints[agievm]: sla.p99_ms must be a finite number",
        ),
        (
            "salesforce-crm-bridge",
            "drop_diagram",
            "connector_blueprints[salesforce-crm-bridge]: missing or invalid 'diagram_ref'",
        ),
        (
            "mcp",
            "empty_fail_closed",
            "connector_blueprints[mcp]: 'fail_closed_modes' must be a non-empty list",
        ),
        (
            "juno",
            "nonexistent_test",
            "connector_blueprints[juno]: integration_test_refs target does not exist",
        ),
    ],
)
def test_check_architecture_rejects_connector_missing_sla_or_diagram(
    tmp_path: Path,
    connector: str,
    mutation: str,
    expected_token: str,
) -> None:
    """Invoca o consumidor `scripts/check_architecture.py` e garante falha fechada para cada campo."""
    catalog = copy.deepcopy(_load_real_catalog())
    entry = catalog["connectors"][connector]

    if mutation == "drop_sla":
        del entry["sla"]
    elif mutation == "drop_sla_field":
        del entry["sla"]["p99_ms"]
    elif mutation == "drop_diagram":
        del entry["diagram_ref"]
    elif mutation == "empty_fail_closed":
        entry["fail_closed_modes"] = []
    elif mutation == "nonexistent_test":
        entry["integration_test_refs"] = ["tests/e2e/does_not_exist_connector_test.py"]
    else:
        raise AssertionError(f"mutação desconhecida: {mutation}")

    mutated_path = tmp_path / "connectors-blueprints.json"
    mutated_path.write_text(json.dumps(catalog, indent=2), encoding="utf-8")

    proc = _run_check_architecture(mutated_path)
    assert proc.returncode == 1, (
        f"Esperado código de saída 1, obtido {proc.returncode}:\n{proc.stdout}\n{proc.stderr}"
    )
    assert expected_token in proc.stdout, (
        f"Esperado '{expected_token}' na saída do validador, obtido:\n{proc.stdout}\n{proc.stderr}"
    )


def test_connector_blueprints_rejects_missing_required_connector(tmp_path: Path) -> None:
    """Remover qualquer um dos 4 conectores obrigatórios deve falhar fechado."""
    catalog = copy.deepcopy(_load_real_catalog())
    del catalog["connectors"]["mcp"]
    mutated = tmp_path / "connectors-blueprints.json"
    mutated.write_text(json.dumps(catalog), encoding="utf-8")

    errors = check_architecture.check_connector_blueprints(ROOT, catalog_path=mutated)
    assert any("missing required external connector 'mcp'" in err for err in errors), errors


def test_connector_blueprints_rejects_incoherent_sla_and_booleans(tmp_path: Path) -> None:
    """SLA com booleano, p95 > p99, p99 > timeout ou max_retries não inteiro deve falhar fechado."""
    catalog = copy.deepcopy(_load_real_catalog())
    catalog["connectors"]["agievm"]["sla"] = {
        "p95_ms": 500,
        "p99_ms": 200,
        "timeout_ms": 100,
        "rpo_seconds": True,
        "rto_seconds": -5,
        "max_retries": 1.5,
    }
    mutated = tmp_path / "connectors-blueprints.json"
    mutated.write_text(json.dumps(catalog), encoding="utf-8")

    errors = check_architecture.check_connector_blueprints(ROOT, catalog_path=mutated)
    assert any("sla.p95_ms must be <= sla.p99_ms" in err for err in errors), errors
    assert any("sla.p99_ms must be <= sla.timeout_ms" in err for err in errors), errors
    assert any("sla.rpo_seconds must be a finite number" in err for err in errors), errors
    assert any("sla.rto_seconds must be >= 0" in err for err in errors), errors
    assert any("sla.max_retries must be an integer >= 0" in err for err in errors), errors


def test_connector_blueprints_rejects_section_without_mermaid_or_ascii_diagram(
    tmp_path: Path,
) -> None:
    """Uma seção existente sem bloco Mermaid ou diagrama ASCII deve falhar fechado."""
    doc = tmp_path / "docs" / "connector.md"
    doc.parent.mkdir(parents=True)
    doc.write_text(
        "# Conector\n\n## Fluxo Sem Diagrama\n\nApenas texto corrido.\n", encoding="utf-8"
    )

    test_file = tmp_path / "tests" / "test_dummy.py"
    test_file.parent.mkdir(parents=True)
    test_file.write_text("def test_ok():\n    assert True\n", encoding="utf-8")

    catalog = copy.deepcopy(_load_real_catalog())
    for entry in catalog["connectors"].values():
        entry["diagram_ref"] = "docs/connector.md#fluxo-sem-diagrama"
        entry["integration_test_refs"] = ["tests/test_dummy.py"]

    catalog_file = tmp_path / "docs" / "architecture" / "connectors-blueprints.json"
    catalog_file.parent.mkdir(parents=True)
    catalog_file.write_text(json.dumps(catalog), encoding="utf-8")

    errors = check_architecture.check_connector_blueprints(tmp_path)
    assert len(errors) == 4, errors
    assert all("lacks a Mermaid or ASCII diagram" in err for err in errors), errors


def test_connector_blueprints_rejects_path_traversal(tmp_path: Path) -> None:
    """Caminhos com traversal ('..') em diagram_ref ou integration_test_refs devem falhar fechado."""
    catalog = copy.deepcopy(_load_real_catalog())
    catalog["connectors"]["juno"]["diagram_ref"] = "../outside.md#fluxo"
    catalog["connectors"]["agievm"]["integration_test_refs"] = ["../outside_test.py"]
    mutated = tmp_path / "connectors-blueprints.json"
    mutated.write_text(json.dumps(catalog), encoding="utf-8")

    errors = check_architecture.check_connector_blueprints(ROOT, catalog_path=mutated)
    assert any("invalid relative 'diagram_ref' path" in err for err in errors), errors
    assert any("invalid relative integration_test_refs path" in err for err in errors), errors


def test_connector_blueprints_and_slo_budgets_reject_duplicate_nfc_nan_and_unknown_keys(
    tmp_path: Path,
) -> None:
    """Parsing estrito AACA/F0.1 e schemas fechados devem falhar fechado em blueprints e SLOs."""
    assert check_architecture.CONNECTOR_BLUEPRINT_ROOT_KEYS >= {
        "contract",
        "schema_version",
        "connectors",
    }
    assert check_architecture.CONNECTOR_ENTRY_ALLOWED_KEYS >= {
        "diagram_ref",
        "sla",
        "multi_endpoint_failover",
        "fail_closed_modes",
        "integration_test_refs",
    }
    assert check_architecture.CONNECTOR_SLA_ALLOWED_KEYS == frozenset(
        check_architecture.REQUIRED_CONNECTOR_SLA_FIELDS
    )
    assert check_architecture.SLO_BUDGETS_ROOT_KEYS >= {
        "contract",
        "schema_version",
        "connectors",
        "services",
        "profiles",
    }
    assert check_architecture.SLO_CONNECTOR_ALLOWED_KEYS == frozenset(
        {"p95_ms", "p99_ms", "timeout_ms", "max_error_rate"}
    )

    # 1. Chave duplicada literal em connectors-blueprints.json (inclusive via check_slo_budgets_parity)
    bp_dup = tmp_path / "bp-dup.json"
    bp_dup.write_text(
        '{"contract": "ConnectorBlueprintContractV1", "contract": "ConnectorBlueprintContractV1"}',
        encoding="utf-8",
    )
    bp_dup_errors = check_architecture.check_connector_blueprints(ROOT, catalog_path=bp_dup)
    assert any("duplicada" in err.lower() or "duplicate" in err.lower() for err in bp_dup_errors), (
        bp_dup_errors
    )

    bp_dup_slo_errors = check_architecture.check_slo_budgets_parity(ROOT, blueprints_path=bp_dup)
    assert any(
        "duplicada" in err.lower() or "duplicate" in err.lower() for err in bp_dup_slo_errors
    ), bp_dup_slo_errors

    # 2. Chave duplicada equivalente em Unicode NFC em connectors-blueprints.json
    bp_nfc = tmp_path / "bp-nfc.json"
    bp_nfc.write_text('{"caf\\u00e9": 1, "cafe\\u0301": 2}', encoding="utf-8")
    bp_nfc_errors = check_architecture.check_connector_blueprints(ROOT, catalog_path=bp_nfc)
    assert any("duplicada" in err.lower() or "duplicate" in err.lower() for err in bp_nfc_errors), (
        bp_nfc_errors
    )

    # 3. Constantes não finitas (NaN / Infinity / -Infinity) em connectors-blueprints.json
    for token in ("NaN", "Infinity", "-Infinity"):
        bp_nf = tmp_path / f"bp-{token}.json"
        bp_nf.write_text(
            '{"contract": "ConnectorBlueprintContractV1", "schema_version": ' + token + "}",
            encoding="utf-8",
        )
        bp_nf_errors = check_architecture.check_connector_blueprints(ROOT, catalog_path=bp_nf)
        assert any(
            "não finita" in err.lower() or "non-finite" in err.lower() for err in bp_nf_errors
        ), (token, bp_nf_errors)

    # 4. Chaves desconhecidas em todos os níveis estruturados de connectors-blueprints.json
    bp_unknown = copy.deepcopy(_load_real_catalog())
    bp_unknown["unexpected_root_key"] = True
    bp_unknown["schema"]["unexpected_schema_key"] = []
    bp_unknown["connectors"]["juno"]["unexpected_entry_key"] = "bad"
    bp_unknown["connectors"]["juno"]["sla"]["unexpected_sla_key"] = 1
    bp_unknown["connectors"]["juno"]["multi_endpoint_failover"]["unexpected_failover_key"] = "x"
    bp_unknown_path = tmp_path / "bp-unknown.json"
    bp_unknown_path.write_text(json.dumps(bp_unknown), encoding="utf-8")
    bp_unknown_errors = check_architecture.check_connector_blueprints(
        ROOT, catalog_path=bp_unknown_path
    )
    for key in (
        "unexpected_root_key",
        "unexpected_schema_key",
        "unexpected_entry_key",
        "unexpected_sla_key",
        "unexpected_failover_key",
    ):
        assert any(key in err and "unknown key" in err.lower() for err in bp_unknown_errors), (
            key,
            bp_unknown_errors,
        )

    # 5. Chave duplicada literal, NFC e não finita em slo-budgets.json
    slo_dup = tmp_path / "slo-dup.json"
    slo_dup.write_text(
        '{"contract": "SloBudgetsContractV1", "contract": "SloBudgetsContractV1"}',
        encoding="utf-8",
    )
    slo_dup_errors = check_architecture.check_slo_budgets_parity(ROOT, budgets_path=slo_dup)
    assert any(
        "duplicada" in err.lower() or "duplicate" in err.lower() for err in slo_dup_errors
    ), slo_dup_errors

    slo_nfc = tmp_path / "slo-nfc.json"
    slo_nfc.write_text('{"caf\\u00e9": 1, "cafe\\u0301": 2}', encoding="utf-8")
    slo_nfc_errors = check_architecture.check_slo_budgets_parity(ROOT, budgets_path=slo_nfc)
    assert any(
        "duplicada" in err.lower() or "duplicate" in err.lower() for err in slo_nfc_errors
    ), slo_nfc_errors

    for token in ("NaN", "Infinity", "-Infinity"):
        slo_nf = tmp_path / f"slo-{token}.json"
        slo_nf.write_text(
            '{"contract": "SloBudgetsContractV1", "schema_version": ' + token + "}",
            encoding="utf-8",
        )
        slo_nf_errors = check_architecture.check_slo_budgets_parity(ROOT, budgets_path=slo_nf)
        assert any(
            "não finita" in err.lower() or "non-finite" in err.lower() for err in slo_nf_errors
        ), (token, slo_nf_errors)

    # 6. Chaves desconhecidas em todos os níveis estruturados de slo-budgets.json
    slo_unknown = copy.deepcopy(_load_real_slo_budgets())
    slo_unknown["unexpected_slo_root"] = 1
    slo_unknown["connectors"]["juno"]["unexpected_slo_conn"] = 1
    slo_unknown["services"]["arkhe-ask"]["unexpected_slo_svc"] = 1
    slo_unknown["services"]["arkhe-ask"]["routes"][0]["unexpected_slo_route"] = 1
    slo_unknown["services"]["aaca-evidence-api"]["unexpected_evidence_svc"] = 1
    slo_unknown["services"]["aaca-evidence-api"]["routes"][-1]["unexpected_evidence_route"] = 1
    slo_unknown["profiles"]["load"]["unexpected_slo_profile"] = 1
    slo_unknown["profiles"]["load"]["stages"][0]["unexpected_slo_stage"] = 1
    slo_unknown_path = tmp_path / "slo-unknown.json"
    slo_unknown_path.write_text(json.dumps(slo_unknown), encoding="utf-8")
    slo_unknown_errors = check_architecture.check_slo_budgets_parity(
        ROOT, budgets_path=slo_unknown_path
    )
    for key in (
        "unexpected_slo_root",
        "unexpected_slo_conn",
        "unexpected_slo_svc",
        "unexpected_slo_route",
        "unexpected_evidence_svc",
        "unexpected_evidence_route",
        "unexpected_slo_profile",
        "unexpected_slo_stage",
    ):
        assert any(key in err and "unknown key" in err.lower() for err in slo_unknown_errors), (
            key,
            slo_unknown_errors,
        )

    # 7. Relaxar p95_ms/p99_ms de aaca-evidence-api acima do blueprint mcp deve falhar fechado.
    slo_relaxed_evidence = copy.deepcopy(_load_real_slo_budgets())
    slo_relaxed_evidence["services"]["aaca-evidence-api"]["p95_ms"] = 151
    slo_relaxed_evidence["services"]["aaca-evidence-api"]["p99_ms"] = 301
    slo_relaxed_path = tmp_path / "slo-relaxed-evidence.json"
    slo_relaxed_path.write_text(json.dumps(slo_relaxed_evidence), encoding="utf-8")
    slo_relaxed_errors = check_architecture.check_slo_budgets_parity(
        ROOT, budgets_path=slo_relaxed_path
    )
    assert any(
        "services.aaca-evidence-api" in err and "p95_ms=151" in err for err in slo_relaxed_errors
    ), slo_relaxed_errors
    assert any(
        "services.aaca-evidence-api" in err and "p99_ms=301" in err for err in slo_relaxed_errors
    ), slo_relaxed_errors


def test_check_architecture_has_no_permissive_json_loads() -> None:
    """scripts/check_architecture.py não deve importar json nem invocar json.loads permissivo."""
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT))

    json_imports = [
        node.lineno
        for node in ast.walk(tree)
        if (isinstance(node, ast.Import) and any(alias.name == "json" for alias in node.names))
        or (isinstance(node, ast.ImportFrom) and node.module == "json")
    ]
    assert json_imports == [], (
        f"scripts/check_architecture.py ainda importa módulo json permissivo nas linhas: {json_imports}"
    )

    json_loads_calls = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "loads"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "json"
    ]
    assert json_loads_calls == [], (
        f"scripts/check_architecture.py ainda contém chamadas residuais a json.loads nas linhas: {json_loads_calls}"
    )
