"""Testes de consumidor, contratos RC-M11 e integração CLI/HTTP para RC-LAB-002.

Cobre:
- Contratos obrigatórios de interface RC-M11 (`Mechanics2DScopeEnvelope`,
  `Mechanics2DHoldoutFailureReport`, `Mechanics2DBaselineComparison`) e validações fail-closed;
- Execução determinística ponta-a-ponta de `run_rc_lab_002` comparando modelos
  especialista vs. unificado contra baselines cinemático e aleatório em dados 2D;
- Rejeição fail-closed de entradas 3D em domínio, serviço HTTP e CLI
  (`run-lab --lab RC-LAB-002 --dimensions 3`);
- Verificação AST contra definições top-level duplicadas/sombreadas em `reality_compiler`.
"""

from __future__ import annotations

import ast
import io
import json
import math
import os
import subprocess
import sys
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.evaluation_revision import (  # noqa: E402
    EmpiricalValidityStatus,
    RealityCompilerEvaluationError,
    ScopeBoundaryError,
)
from reality_compiler.lab_002_mechanics_2d import (  # noqa: E402
    RC_LAB_002_ID,
    MaterialRegime2D,
    Mechanics2DBaselineComparison,
    Mechanics2DHoldoutFailureReport,
    Mechanics2DScopeEnvelope,
    default_2d_scope_envelope,
    run_rc_lab_002,
)
from reality_compiler.service_cli import (  # noqa: E402
    API_PREFIX,
    EXIT_EPISTEMIC_OR_GATE_REJECTED,
    EXIT_OK,
    ApiRequest,
    RealityCompilerService,
    main,
)


def test_dimensional_scope_envelope_accepts_2d_and_rejects_3d_fail_closed() -> None:
    """Mechanics2DScopeEnvelope valida 2D e rejeita 3D ou eixo 'z' em modo fail-closed."""
    envelope = default_2d_scope_envelope()
    assert isinstance(envelope, Mechanics2DScopeEnvelope)
    assert envelope.allowed_dimensions == 2
    assert envelope.coordinate_axes == ("x", "y")

    # 2D válido passa sem erro.
    envelope.validate_dimensions(2, axes=("x", "y"), context="teste-2d")

    # 3D e eixo z devem falhar fail-closed com ScopeBoundaryError.
    with pytest.raises(ScopeBoundaryError, match="3D"):
        envelope.validate_dimensions(3, context="teste-3d")

    with pytest.raises(ScopeBoundaryError):
        envelope.validate_dimensions(2, axes=("x", "z"), context="teste-eixo-z")

    with pytest.raises(ScopeBoundaryError):
        envelope.validate_dimensions(True, context="teste-bool")  # type: ignore[arg-type]


def test_rc_m11_holdout_and_baseline_contracts_fail_closed() -> None:
    """Mechanics2DHoldoutFailureReport e Mechanics2DBaselineComparison rejeitam métricas inconsistentes."""
    valid_hash = "a" * 64
    token_hash = "b" * 64

    report = Mechanics2DHoldoutFailureReport(
        model_id="m-spec",
        model_family="regime_specialist_ols_2d",
        model_role="specialist",
        total_samples=48,
        failed_samples=0,
        failure_rate=0.0,
        failure_threshold=0.08,
        rmse=0.006,
        mae=0.005,
        max_abs_error=0.014,
        holdout_commitment_sha256=valid_hash,
        audit_token_hash=token_hash,
        status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
    )
    assert report.to_dict()["failure_rate"] == 0.0

    # Taxa de falha inconsistente com failed_samples / total_samples deve ser rejeitada.
    with pytest.raises(RealityCompilerEvaluationError, match="failure_rate"):
        Mechanics2DHoldoutFailureReport(
            model_id="m-bad",
            model_family="shared_linear_ols_2d",
            model_role="unified",
            total_samples=10,
            failed_samples=2,
            failure_rate=0.5,
            failure_threshold=0.08,
            rmse=0.1,
            mae=0.08,
            max_abs_error=0.2,
            holdout_commitment_sha256=valid_hash,
            audit_token_hash=token_hash,
            status=EmpiricalValidityStatus.UNDERDETERMINED,
        )

    # NaN deve ser rejeitado fail-closed.
    with pytest.raises(RealityCompilerEvaluationError):
        Mechanics2DHoldoutFailureReport(
            model_id="m-nan",
            model_family="shared_linear_ols_2d",
            model_role="unified",
            total_samples=10,
            failed_samples=0,
            failure_rate=0.0,
            failure_threshold=0.08,
            rmse=math.nan,
            mae=0.05,
            max_abs_error=0.1,
            holdout_commitment_sha256=valid_hash,
            audit_token_hash=token_hash,
            status=EmpiricalValidityStatus.VERIFIED_IN_SCOPE,
        )

    # Mechanics2DBaselineComparison rejeita beats_baseline inconsistente.
    with pytest.raises(RealityCompilerEvaluationError, match="beats_baseline"):
        Mechanics2DBaselineComparison(
            candidate_model_id="m-cand",
            candidate_role="specialist",
            baseline_model_id="m-base",
            baseline_kind="kinematic",
            candidate_rmse=0.5,
            baseline_rmse=0.2,
            candidate_failure_rate=0.6,
            baseline_failure_rate=0.3,
            rmse_reduction_ratio=-1.5,
            failure_rate_delta=-0.3,
            beats_baseline=True,
            holdout_commitment_sha256=valid_hash,
        )

    # Envelope malformado também falha fail-closed.
    with pytest.raises(ScopeBoundaryError):
        Mechanics2DScopeEnvelope(domain_id="bad", allowed_dimensions=2, coordinate_axes=("x",))


@pytest.mark.parametrize("seed", [42, 7, 99])
def test_run_rc_lab_002_end_to_end_benchmark_hierarchy_and_determinism(seed: int) -> None:
    """Especialista supera unificado, que supera baselines cinemático e aleatório em 2D."""
    report_a = run_rc_lab_002(seed=seed)
    report_b = run_rc_lab_002(seed=seed)

    assert report_a.lab_id == RC_LAB_002_ID
    assert report_a.dimensional_scope_envelope.allowed_dimensions == 2
    assert set(report_a.material_regimes) == set(MaterialRegime2D)
    assert report_a.train_count == 72
    assert report_a.holdout_count == 48

    # Determinismo bit-a-bit para a mesma semente.
    assert report_a.report_sha256 == report_b.report_sha256
    assert report_a.holdout_commitment_sha256 == report_b.holdout_commitment_sha256
    assert report_a.ledger_head_hash == report_b.ledger_head_hash
    assert len(report_a.report_sha256) == 64

    # Hierarquia empírica em holdout selado: specialist < unified < kinematic < random.
    spec = report_a.specialist_report
    unif = report_a.unified_report
    kin = report_a.kinematic_baseline_report
    rnd = report_a.random_baseline_report

    assert spec.status is EmpiricalValidityStatus.VERIFIED_IN_SCOPE
    assert spec.failure_rate < unif.failure_rate
    assert spec.rmse < unif.rmse
    assert unif.rmse < kin.rmse
    assert kin.rmse < rnd.rmse
    assert rnd.status is EmpiricalValidityStatus.FALSIFIED
    assert kin.status is EmpiricalValidityStatus.FALSIFIED
    assert report_a.specialist_beats_unified is True

    # Comparações diretas com baselines cinemático e aleatório (4 registros: 2 candidatos x 2 baselines).
    assert len(report_a.baseline_comparisons) == 4
    for comp in report_a.baseline_comparisons:
        assert comp.beats_baseline is True
        assert comp.holdout_commitment_sha256 == report_a.holdout_commitment_sha256

    # Ledger negativo registra as falsificações dos baselines sem adulteração.
    assert report_a.ledger_length >= 2
    assert len(report_a.ledger_head_hash) == 64

    # Probe negativo 3D comprovado no relatório.
    assert report_a.rejection_3d_probe.rejected_3d is True
    assert report_a.rejection_3d_probe.attempted_dimensions == 3
    assert report_a.rejection_3d_probe.error_type == "ScopeBoundaryError"


def test_run_rc_lab_002_rejects_3d_directly() -> None:
    """run_rc_lab_002 rejeita entrada 3D em modo fail-closed antes de qualquer treinamento."""
    with pytest.raises(ScopeBoundaryError, match="3D"):
        run_rc_lab_002(seed=42, dimensions=3)


def test_cli_run_lab_rc_lab_002_holdout_failure_rate_and_3d_rejection() -> None:
    """Teste consumidor CLI: run-lab --lab RC-LAB-002 valida holdout failure rate e rejeição 3D."""
    # 1. Execução 2D via service_cli.main -> exit 0 com holdout_failure_rates e comparações.
    out_2d = io.StringIO()
    err_2d = io.StringIO()
    code_2d = main(
        ["run-lab", "--lab", "RC-LAB-002", "--seed", "42"],
        stdout=out_2d,
        stderr=err_2d,
    )
    assert code_2d == EXIT_OK
    assert err_2d.getvalue() == ""
    payload = json.loads(out_2d.getvalue())

    assert payload["lab_id"] == "RC-LAB-002"
    assert payload["dimensional_scope_envelope"]["allowed_dimensions"] == 2
    assert set(payload["holdout_failure_rates"].keys()) == {
        "specialist",
        "unified",
        "kinematic_baseline",
        "random_baseline",
    }
    rates = payload["holdout_failure_rates"]
    assert rates["specialist"]["failure_rate"] < rates["unified"]["failure_rate"]
    assert rates["unified"]["rmse"] < rates["kinematic_baseline"]["rmse"]
    assert rates["kinematic_baseline"]["rmse"] < rates["random_baseline"]["rmse"]
    assert payload["specialist_vs_unified"]["specialist_beats_unified"] is True
    assert payload["rejection_3d_probe"]["rejected_3d"] is True
    assert len(payload["baseline_comparisons"]) == 4
    assert all(item["beats_baseline"] is True for item in payload["baseline_comparisons"])

    # 2. Execução 3D via CLI -> exit 2 (fail-closed) com código DIMENSIONAL_SCOPE_REJECTED.
    out_3d = io.StringIO()
    err_3d = io.StringIO()
    code_3d = main(
        ["run-lab", "--lab", "RC-LAB-002", "--seed", "42", "--dimensions", "3"],
        stdout=out_3d,
        stderr=err_3d,
    )
    assert code_3d == EXIT_EPISTEMIC_OR_GATE_REJECTED
    assert out_3d.getvalue() == ""
    err_payload = json.loads(err_3d.getvalue())
    assert err_payload["error"]["code"] == "DIMENSIONAL_SCOPE_REJECTED"
    assert err_payload["error"]["details"]["dimensions"] == 3
    assert err_payload["error"]["details"]["allowed_dimensions"] == 2

    # 3. Retrocompatibilidade: run-lab sem --lab continua executando RC-LAB-001.
    out_001 = io.StringIO()
    code_001 = main(["run-lab", "--seed", "42"], stdout=out_001, stderr=io.StringIO())
    assert code_001 == EXIT_OK
    assert json.loads(out_001.getvalue())["lab_id"] == "RC-LAB-001"


def test_http_and_subprocess_cli_rc_lab_002() -> None:
    """Valida rota HTTP /lab/rc-lab-002 e execução subprocesso real do CLI."""
    svc = RealityCompilerService()

    resp_2d = svc.handle(
        ApiRequest(
            method="POST",
            path=f"{API_PREFIX}/lab/rc-lab-002",
            body={"seed": 42, "dimensions": 2},
        )
    )
    assert resp_2d.status_code == 200
    assert resp_2d.body["lab_id"] == "RC-LAB-002"
    assert resp_2d.body["rejection_3d_probe"]["rejected_3d"] is True

    resp_3d = svc.handle(
        ApiRequest(
            method="POST",
            path=f"{API_PREFIX}/lab/rc-lab-002",
            body={"seed": 42, "dimensions": 3},
        )
    )
    assert resp_3d.status_code == 422
    assert resp_3d.body["error"]["code"] == "DIMENSIONAL_SCOPE_REJECTED"

    # Execução real via subprocesso python3 -m reality_compiler.service_cli
    env = dict(os.environ)
    env["PYTHONPATH"] = _PYTHON_ROOT + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    proc_2d = subprocess.run(
        [sys.executable, "-m", "reality_compiler.service_cli", "run-lab", "--lab", "RC-LAB-002"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=15,
    )
    assert proc_2d.returncode == EXIT_OK
    parsed_2d = json.loads(proc_2d.stdout)
    assert parsed_2d["lab_id"] == "RC-LAB-002"
    assert parsed_2d["holdout_failure_rates"]["specialist"]["status"] == "VERIFIED_IN_SCOPE"

    proc_3d = subprocess.run(
        [
            sys.executable,
            "-m",
            "reality_compiler.service_cli",
            "run-lab",
            "--lab",
            "RC-LAB-002",
            "--dimensions",
            "3",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=15,
    )
    assert proc_3d.returncode == EXIT_EPISTEMIC_OR_GATE_REJECTED
    parsed_3d_err = json.loads(proc_3d.stderr)
    assert parsed_3d_err["error"]["code"] == "DIMENSIONAL_SCOPE_REJECTED"


def test_no_duplicate_top_level_definitions_in_reality_compiler_modules() -> None:
    """Garante via AST que nenhum módulo de reality_compiler sombreia classes ou funções top-level."""
    pkg_dir = Path(__file__).resolve().parents[1]
    py_files = sorted(pkg_dir.glob("*.py"))
    assert py_files, "Nenhum módulo Python encontrado em python/reality_compiler."

    duplicates_by_file: dict[str, dict[str, int]] = {}
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        counts: dict[str, int] = {}
        for node in tree.body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                counts[node.name] = counts.get(node.name, 0) + 1
        dups = {name: count for name, count in counts.items() if count > 1}
        if dups:
            duplicates_by_file[py_file.name] = dups

    assert duplicates_by_file == {}, (
        f"Definições top-level duplicadas/sombreadas detectadas: {duplicates_by_file}"
    )
