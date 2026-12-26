"""Testes de contrato (pytest) para o catálogo canônico de blueprints E2E dos conectores externos.

Valida o consumidor real `scripts/check_architecture.py` contra
`docs/architecture/connectors-blueprints.json`, garantindo falha fechada quando qualquer
conector obrigatório (`juno`, `agievm`, `salesforce-crm-bridge`, `mcp`) perde `diagram_ref`,
`sla`, `fail_closed_modes` ou referência válida em `integration_test_refs`.
"""

from __future__ import annotations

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
    """Chaves duplicadas, colisões NFC, NaN/Infinity e campos desconhecidos devem falhar fechado."""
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

    real_catalog_text = CATALOG_PATH.read_text(encoding="utf-8")
    real_slo_text = SLO_BUDGETS_PATH.read_text(encoding="utf-8")

    # 1. Chaves duplicadas literais em connectors-blueprints.json e slo-budgets.json.
    dup_catalog = tmp_path / "dup-blueprints.json"
    dup_catalog.write_text(
        real_catalog_text.replace(
            '"schema_version": 1,',
            '"schema_version": 1,\n  "schema_version": 1,',
            1,
        ),
        encoding="utf-8",
    )
    dup_catalog_errors = check_architecture.check_connector_blueprints(
        ROOT, catalog_path=dup_catalog
    )
    assert any("duplicada" in err.lower() for err in dup_catalog_errors), dup_catalog_errors

    dup_catalog_slo_errors = check_architecture.check_slo_budgets_parity(
        ROOT, blueprints_path=dup_catalog
    )
    assert any("duplicada" in err.lower() for err in dup_catalog_slo_errors), dup_catalog_slo_errors

    dup_slo = tmp_path / "dup-slo.json"
    dup_slo.write_text(
        real_slo_text.replace(
            '"schema_version": 1,',
            '"schema_version": 1,\n  "schema_version": 1,',
            1,
        ),
        encoding="utf-8",
    )
    dup_slo_errors = check_architecture.check_slo_budgets_parity(ROOT, budgets_path=dup_slo)
    assert any("duplicada" in err.lower() for err in dup_slo_errors), dup_slo_errors

    # 2. Colisões Unicode NFC em ambos os arquivos.
    nfc_catalog = tmp_path / "nfc-blueprints.json"
    nfc_catalog.write_text(
        real_catalog_text.replace(
            '"schema_version": 1,',
            '"schema_version": 1,\n  "caf\\u00e9": 1,\n  "cafe\\u0301": 2,',
            1,
        ),
        encoding="utf-8",
    )
    nfc_catalog_errors = check_architecture.check_connector_blueprints(
        ROOT, catalog_path=nfc_catalog
    )
    assert any("duplicada" in err.lower() for err in nfc_catalog_errors), nfc_catalog_errors

    nfc_slo = tmp_path / "nfc-slo.json"
    nfc_slo.write_text(
        real_slo_text.replace(
            '"schema_version": 1,',
            '"schema_version": 1,\n  "caf\\u00e9": 1,\n  "cafe\\u0301": 2,',
            1,
        ),
        encoding="utf-8",
    )
    nfc_slo_errors = check_architecture.check_slo_budgets_parity(ROOT, budgets_path=nfc_slo)
    assert any("duplicada" in err.lower() for err in nfc_slo_errors), nfc_slo_errors

    # 3. Constantes não finitas NaN e Infinity em ambos os arquivos.
    for token in ("NaN", "Infinity"):
        nf_catalog = tmp_path / f"nonfinite-{token.lower()}-blueprints.json"
        nf_catalog.write_text(
            real_catalog_text.replace('"p95_ms": 1500,', f'"p95_ms": {token},', 1),
            encoding="utf-8",
        )
        nf_catalog_errors = check_architecture.check_connector_blueprints(
            ROOT, catalog_path=nf_catalog
        )
        assert any("não finita" in err.lower() for err in nf_catalog_errors), (
            token,
            nf_catalog_errors,
        )

        nf_slo = tmp_path / f"nonfinite-{token.lower()}-slo.json"
        nf_slo.write_text(
            real_slo_text.replace('"p95_ms": 80,', f'"p95_ms": {token},', 1),
            encoding="utf-8",
        )
        nf_slo_errors = check_architecture.check_slo_budgets_parity(ROOT, budgets_path=nf_slo)
        assert any("não finita" in err.lower() for err in nf_slo_errors), (token, nf_slo_errors)

    # 4. Campos desconhecidos em connectors-blueprints.json (raiz, conector, sla, failover).
    unknown_catalog_data = copy.deepcopy(_load_real_catalog())
    unknown_catalog_data["unexpected_root_field"] = True
    unknown_catalog_data["connectors"]["agievm"]["unexpected_connector_field"] = "x"
    unknown_catalog_data["connectors"]["agievm"]["sla"]["unexpected_sla_field"] = 42
    unknown_catalog_data["connectors"]["juno"]["multi_endpoint_failover"][
        "unexpected_failover_field"
    ] = "drift"
    unknown_catalog = tmp_path / "unknown-blueprints.json"
    unknown_catalog.write_text(json.dumps(unknown_catalog_data), encoding="utf-8")

    unknown_catalog_errors = check_architecture.check_connector_blueprints(
        ROOT, catalog_path=unknown_catalog
    )
    assert any("unexpected_root_field" in err for err in unknown_catalog_errors), (
        unknown_catalog_errors
    )
    assert any("unexpected_connector_field" in err for err in unknown_catalog_errors), (
        unknown_catalog_errors
    )
    assert any("unexpected_sla_field" in err for err in unknown_catalog_errors), (
        unknown_catalog_errors
    )
    assert any("unexpected_failover_field" in err for err in unknown_catalog_errors), (
        unknown_catalog_errors
    )

    # 5. Campos desconhecidos em slo-budgets.json (raiz, connectors.*, services.*).
    unknown_slo_data = copy.deepcopy(_load_real_slo_budgets())
    unknown_slo_data["unexpected_slo_root"] = "bad"
    unknown_slo_data["connectors"]["agievm"]["unexpected_slo_connector_field"] = 1
    unknown_slo_data["services"]["arkhe-ask"]["unexpected_slo_service_field"] = 2
    unknown_slo = tmp_path / "unknown-slo.json"
    unknown_slo.write_text(json.dumps(unknown_slo_data), encoding="utf-8")

    unknown_slo_errors = check_architecture.check_slo_budgets_parity(ROOT, budgets_path=unknown_slo)
    assert any("unexpected_slo_root" in err for err in unknown_slo_errors), unknown_slo_errors
    assert any("unexpected_slo_connector_field" in err for err in unknown_slo_errors), (
        unknown_slo_errors
    )
    assert any("unexpected_slo_service_field" in err for err in unknown_slo_errors), (
        unknown_slo_errors
    )
