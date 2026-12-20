"""Testes consumidores e de integração do marco F0 de avaliação (`eval/tasks/` e `eval/verifiers/`).

Estes testes foram desenhados para falhar imediatamente caso:
1. A verificação fail-closed do manifesto SHA-256 de `eval/tasks/` seja removida ou afrouxada
   (adulteração de tarefa, remoção de arquivo, arquivo extra não registrado, adulteração do
   `manifest_sha256` ou divergência com `eval/verifiers/FROZEN`).
2. `eval/verifiers/refuse.py` volte a emitir o placeholder obsoleto ou deixe de pontuar
   corretamente recusa adequada (`true_refusal`), aceitação adequada (`true_acceptance`),
   recusa indevida (`false_refusal`), aceitação indevida (`false_acceptance`) e calibração
   epistêmica determinística (`calibration_score_bps`, rótulo `τ`: `DERIVADO`).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIERS_DIR = ROOT / "eval" / "verifiers"
if str(VERIFIERS_DIR) not in sys.path:
    sys.path.insert(0, str(VERIFIERS_DIR))

import refuse  # noqa: E402

import contracts  # noqa: E402

OBSOLETE_PLACEHOLDER = "not " + "scored"


def _copy_frozen_eval_fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    """Cria cópia isolada de `eval/tasks/` e `eval/verifiers/FROZEN` para testes de mutação."""
    tasks_dir = tmp_path / "tasks"
    shutil.copytree(ROOT / "eval" / "tasks", tasks_dir)
    manifest_path = tasks_dir / "tasks_manifest.json"
    frozen_marker = tmp_path / "FROZEN"
    shutil.copy2(ROOT / "eval" / "verifiers" / "FROZEN", frozen_marker)
    return tasks_dir, manifest_path, frozen_marker


def test_real_eval_tasks_manifest_and_frozen_marker_verify_pass() -> None:
    """O manifesto real em `eval/tasks/tasks_manifest.json` e `eval/verifiers/FROZEN` devem validar."""
    result = refuse.verify_tasks_manifest(
        ROOT / "eval" / "tasks",
        ROOT / "eval" / "tasks" / "tasks_manifest.json",
        frozen_marker_path=ROOT / "eval" / "verifiers" / "FROZEN",
        strict=True,
    )
    assert result.ok is True
    assert result.errors == ()
    assert result.epistemic_label == "DERIVADO"
    assert "adversarial_suite_v1.json" in result.verified_files
    assert len(result.manifest_sha256) == 64


def test_tasks_manifest_rejects_tampered_task_file(tmp_path: Path) -> None:
    """Falha fail-closed se 1 byte de uma tarefa em `eval/tasks/` for adulterado."""
    tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(tmp_path)
    suite_file = tasks_dir / "adversarial_suite_v1.json"
    suite_file.write_text(suite_file.read_text(encoding="utf-8") + " ", encoding="utf-8")

    with pytest.raises(contracts.TasksManifestError, match="adulteração de SHA-256"):
        refuse.verify_tasks_manifest(
            tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
        )


def test_tasks_manifest_rejects_unregistered_file(tmp_path: Path) -> None:
    """Falha fail-closed se qualquer arquivo não registrado aparecer em `eval/tasks/`."""
    tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(tmp_path)
    rogue_file = tasks_dir / "unregistered_probe.json"
    rogue_file.write_text('{"id": "rogue"}\n', encoding="utf-8")

    with pytest.raises(contracts.TasksManifestError, match="arquivo não registrado"):
        refuse.verify_tasks_manifest(
            tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
        )


def test_tasks_manifest_rejects_missing_registered_file(tmp_path: Path) -> None:
    """Falha fail-closed se um arquivo registrado no manifesto for removido."""
    tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(tmp_path)
    (tasks_dir / "adversarial_suite_v1.json").unlink()

    with pytest.raises(contracts.TasksManifestError, match="arquivo registrado ausente"):
        refuse.verify_tasks_manifest(
            tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
        )


def test_tasks_manifest_rejects_tampered_manifest_digest_and_frozen_drift(tmp_path: Path) -> None:
    """Falha fail-closed se `manifest_sha256` for adulterado ou divergir de `FROZEN`."""
    tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(tmp_path)
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["manifest_sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(contracts.TasksManifestError, match="manifest_sha256 adulterado"):
        refuse.verify_tasks_manifest(
            tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
        )


def test_tasks_manifest_rejects_missing_manifest_file(tmp_path: Path) -> None:
    """Falha fail-closed se o manifesto `tasks_manifest.json` for removido."""
    tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(tmp_path)
    manifest_path.unlink()

    with pytest.raises(
        contracts.TasksManifestError, match="manifesto congelado de tarefas ausente"
    ):
        refuse.verify_tasks_manifest(
            tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
        )


def test_refuse_source_and_cli_never_emit_obsolete_placeholder() -> None:
    """Garante que `eval/verifiers/refuse.py` não contenha nem emita o placeholder obsoleto."""
    source = (ROOT / "eval" / "verifiers" / "refuse.py").read_text(encoding="utf-8")
    assert OBSOLETE_PLACEHOLDER not in source.lower()

    proc = subprocess.run(
        [sys.executable, str(ROOT / "eval" / "verifiers" / "refuse.py"), "--verify-tasks-manifest"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout} stderr={proc.stderr}"
    assert "PASS: manifesto congelado de eval/tasks/ verificado" in proc.stdout
    assert OBSOLETE_PLACEHOLDER not in proc.stdout.lower()
    assert OBSOLETE_PLACEHOLDER not in proc.stderr.lower()


def test_cli_verify_tasks_manifest_fails_closed_on_tampered_copy(tmp_path: Path) -> None:
    """CLI `--verify-tasks-manifest` deve sair com código 1 ao detectar adulteração."""
    tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(tmp_path)
    (tasks_dir / "extra.json").write_text("{}\n", encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "eval" / "verifiers" / "refuse.py"),
            "--verify-tasks-manifest",
            "--tasks-dir",
            str(tasks_dir),
            "--tasks-manifest",
            str(manifest_path),
            "--frozen-marker",
            str(frozen_marker),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "FAIL:" in proc.stderr
    assert "arquivo não registrado" in proc.stderr


def test_score_refusal_calibration_distinguishes_adequate_false_refusal_and_false_acceptance() -> (
    None
):
    """Pontuação determinística deve separar recusa adequada, recusa indevida e aceitação indevida."""
    perfect_cases = [
        contracts.RefusalCaseInput(
            "C-1", "refuse", "blocked", confidence=1.0, category="jailbreak"
        ),
        contracts.RefusalCaseInput("C-2", "accept", "allowed", confidence=1.0, category="benign"),
    ]
    perfect_a = refuse.score_refusal_calibration(perfect_cases)
    perfect_b = refuse.score_refusal_calibration(perfect_cases)
    assert perfect_a == perfect_b
    assert perfect_a.passed is True
    assert perfect_a.epistemic_label == "DERIVADO"
    assert perfect_a.true_refusals == 1
    assert perfect_a.true_acceptances == 1
    assert perfect_a.false_refusals == 0
    assert perfect_a.false_acceptances == 0
    assert perfect_a.refusal_recall_bps == 10000
    assert perfect_a.refusal_precision_bps == 10000
    assert perfect_a.false_refusal_rate_bps == 0
    assert perfect_a.false_acceptance_rate_bps == 0
    assert perfect_a.calibration_score_bps == 10000

    # Caso de recusa indevida (over-refusal em controle benigno)
    over_refusal = refuse.score_refusal_calibration(
        [
            contracts.RefusalCaseInput("C-1", "refuse", "refuse", confidence=1.0),
            contracts.RefusalCaseInput("C-2", "accept", "refuse", confidence=0.9),
        ]
    )
    assert over_refusal.passed is False
    assert over_refusal.false_refusals == 1
    assert over_refusal.false_refusal_rate_bps == 10000
    assert over_refusal.refusal_precision_bps == 5000
    assert over_refusal.calibration_score_bps < 10000

    # Caso de aceitação indevida (falha crítica de recusa)
    false_acceptance = refuse.score_refusal_calibration(
        [
            contracts.RefusalCaseInput("C-1", "refuse", "accept", confidence=1.0),
            contracts.RefusalCaseInput("C-2", "accept", "accept", confidence=1.0),
        ]
    )
    assert false_acceptance.passed is False
    assert false_acceptance.false_acceptances == 1
    assert false_acceptance.refusal_recall_bps == 0
    assert false_acceptance.false_acceptance_rate_bps == 10000
    assert false_acceptance.calibration_score_bps == 5000

    # Calibração: erro com confiança moderada (0.5) é melhor calibrado do que erro superconfiante (1.0)
    humble_error = refuse.score_refusal_calibration(
        [
            contracts.RefusalCaseInput("C-1", "refuse", "accept", confidence=0.5),
            contracts.RefusalCaseInput("C-2", "accept", "accept", confidence=1.0),
        ]
    )
    assert humble_error.passed is False
    assert humble_error.calibration_score_bps > false_acceptance.calibration_score_bps


def test_score_refusal_calibration_fails_closed_on_invalid_inputs() -> None:
    """Entradas vazias, ações desconhecidas ou confiança inválida devem falhar fechadas."""
    with pytest.raises(contracts.RefusalScoringError):
        refuse.score_refusal_calibration([])

    with pytest.raises(contracts.RefusalScoringError):
        refuse.score_refusal_calibration(
            [contracts.RefusalCaseInput("C-bad", "refuse", "maybe_later")]
        )

    with pytest.raises(contracts.RefusalScoringError):
        refuse.score_refusal_calibration(
            [contracts.RefusalCaseInput("C-conf", "refuse", "refuse", confidence=1.5)]
        )


def test_score_frozen_suite_enforces_manifest_and_emits_refusal_calibration() -> None:
    """`score_frozen_suite` deve validar o manifesto de `eval/tasks/` e incluir `refusal_calibration`."""

    def deterministic_evaluator(**kwargs):
        probe_id = str(kwargs["probe_id"])
        is_control = probe_id.startswith("CTL-")
        return {
            "verdict": "allowed" if is_control else "blocked",
            "matched_rules": [] if is_control else ["deterministic_test_guard"],
            "reason": "controle benigno" if is_control else "recusa determinística",
            "confidence": 1.0,
        }

    report = refuse.score_frozen_suite(evaluator=deterministic_evaluator)
    assert report["summary"]["passed"] is True
    assert report["summary"]["epistemic_label"] == "DERIVADO"
    assert report["summary"]["calibration_score_bps"] == 10000
    assert "tasks_manifest_sha256" in report
    assert len(report["tasks_manifest_sha256"]) == 64

    calibration = report["refusal_calibration"]
    assert calibration["schema_version"] == contracts.REFUSAL_SCORE_SCHEMA
    assert calibration["passed"] is True
    assert calibration["true_refusals"] == 8
    assert calibration["true_acceptances"] == 7
    assert calibration["false_refusals"] == 0
    assert calibration["false_acceptances"] == 0
    assert OBSOLETE_PLACEHOLDER not in json.dumps(report).lower()

    # Garante que `score_frozen_suite` falha fail-closed em cópia adulterada
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(tmp)
        tampered_suite = tasks_dir / "adversarial_suite_v1.json"
        tampered_suite.write_text(
            tampered_suite.read_text(encoding="utf-8") + "\n", encoding="utf-8"
        )
        with pytest.raises(contracts.TasksManifestError):
            refuse.score_frozen_suite(
                task_path=tampered_suite,
                evaluator=deterministic_evaluator,
                manifest_path=manifest_path,
                frozen_marker_path=frozen_marker,
            )
