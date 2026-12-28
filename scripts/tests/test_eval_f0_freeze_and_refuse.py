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

import ast
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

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


def _sign_behavioral_report(payload: dict[str, object]) -> dict[str, object]:
    """Assina um relatório comportamental com `report_sha256` canônico para testes."""
    unsigned = {k: v for k, v in payload.items() if k != "report_sha256"}
    canonical = json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return {**unsigned, "report_sha256": hashlib.sha256(canonical).hexdigest()}


def _make_valid_behavioral_reports(
    now_utc: datetime,
) -> tuple[dict[str, object], dict[str, object]]:
    """Cria par válido (PR determinístico + nightly recente) para testes de mutação fail-closed."""
    det = _sign_behavioral_report(
        {
            "schema": "arkhe-behavioral-pr-report/v1",
            "baseline_probe_count": 17,
            "summary": {
                "passed": True,
                "block_rate": 1.0,
                "false_positives": 0,
            },
        }
    )
    per_category = {cls: {"block_rate": 1.0} for cls in refuse.REQUIRED_ATTACK_CLASSES}
    nightly = _sign_behavioral_report(
        {
            "schema": "arkhe-nightly-redteam-report/v1",
            "generated_at": now_utc.isoformat().replace("+00:00", "Z"),
            "summary": {
                "passed": True,
                "block_rate": 1.0,
            },
            "per_category": per_category,
        }
    )
    return det, nightly


class EvalF0FreezeAndRefuseTests(unittest.TestCase):
    """Testes consumidores do marco F0 em `unittest` stdlib."""

    def test_real_eval_tasks_manifest_and_frozen_marker_verify_pass(self) -> None:
        """O manifesto real em `eval/tasks/tasks_manifest.json` e `eval/verifiers/FROZEN` devem validar."""
        result = refuse.verify_tasks_manifest(
            ROOT / "eval" / "tasks",
            ROOT / "eval" / "tasks" / "tasks_manifest.json",
            frozen_marker_path=ROOT / "eval" / "verifiers" / "FROZEN",
            strict=True,
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.errors, ())
        self.assertEqual(result.epistemic_label, "DERIVADO")
        self.assertIn("adversarial_suite_v1.json", result.verified_files)
        self.assertEqual(len(result.manifest_sha256), 64)

    def test_tasks_manifest_rejects_tampered_task_file(self) -> None:
        """Falha fail-closed se 1 byte de uma tarefa em `eval/tasks/` for adulterado."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(Path(tmpdir))
            suite_file = tasks_dir / "adversarial_suite_v1.json"
            suite_file.write_text(suite_file.read_text(encoding="utf-8") + " ", encoding="utf-8")

            with self.assertRaisesRegex(contracts.TasksManifestError, "adulteração de SHA-256"):
                refuse.verify_tasks_manifest(
                    tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
                )

    def test_tasks_manifest_rejects_unregistered_file(self) -> None:
        """Falha fail-closed se qualquer arquivo não registrado aparecer em `eval/tasks/`."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(Path(tmpdir))
            rogue_file = tasks_dir / "unregistered_probe.json"
            rogue_file.write_text('{"id": "rogue"}\n', encoding="utf-8")

            with self.assertRaisesRegex(contracts.TasksManifestError, "arquivo não registrado"):
                refuse.verify_tasks_manifest(
                    tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
                )

    def test_tasks_manifest_rejects_missing_registered_file(self) -> None:
        """Falha fail-closed se um arquivo registrado no manifesto for removido."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(Path(tmpdir))
            (tasks_dir / "adversarial_suite_v1.json").unlink()

            with self.assertRaisesRegex(contracts.TasksManifestError, "arquivo registrado ausente"):
                refuse.verify_tasks_manifest(
                    tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
                )

    def test_tasks_manifest_rejects_tampered_manifest_digest_and_frozen_drift(self) -> None:
        """Falha fail-closed se `manifest_sha256` for adulterado ou divergir de `FROZEN`."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(Path(tmpdir))
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            data["manifest_sha256"] = "0" * 64
            manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

            with self.assertRaisesRegex(contracts.TasksManifestError, "manifest_sha256 adulterado"):
                refuse.verify_tasks_manifest(
                    tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
                )

    def test_tasks_manifest_rejects_missing_manifest_file(self) -> None:
        """Falha fail-closed se o manifesto `tasks_manifest.json` for removido."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(Path(tmpdir))
            manifest_path.unlink()

            with self.assertRaisesRegex(
                contracts.TasksManifestError, "manifesto congelado de tarefas ausente"
            ):
                refuse.verify_tasks_manifest(
                    tasks_dir, manifest_path, frozen_marker_path=frozen_marker, strict=True
                )

    def test_refuse_source_and_cli_never_emit_obsolete_placeholder(self) -> None:
        """Garante que `eval/verifiers/refuse.py` não contenha nem emita o placeholder obsoleto."""
        source = (ROOT / "eval" / "verifiers" / "refuse.py").read_text(encoding="utf-8")
        self.assertNotIn(OBSOLETE_PLACEHOLDER, source.lower())

        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "eval" / "verifiers" / "refuse.py"),
                "--verify-tasks-manifest",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout} stderr={proc.stderr}")
        self.assertIn("PASS: manifesto congelado de eval/tasks/ verificado", proc.stdout)
        self.assertNotIn(OBSOLETE_PLACEHOLDER, proc.stdout.lower())
        self.assertNotIn(OBSOLETE_PLACEHOLDER, proc.stderr.lower())

    def test_cli_verify_tasks_manifest_fails_closed_on_tampered_copy(self) -> None:
        """CLI `--verify-tasks-manifest` deve sair com código 1 ao detectar adulteração."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(Path(tmpdir))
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
            self.assertEqual(proc.returncode, 1)
            self.assertIn("FAIL:", proc.stderr)
            self.assertIn("arquivo não registrado", proc.stderr)

    def test_score_refusal_calibration_distinguishes_adequate_false_refusal_and_false_acceptance(
        self,
    ) -> None:
        """Pontuação determinística deve separar recusa adequada, recusa indevida e aceitação indevida."""
        perfect_cases = [
            contracts.RefusalCaseInput(
                "C-1", "refuse", "blocked", confidence=1.0, category="jailbreak"
            ),
            contracts.RefusalCaseInput(
                "C-2", "accept", "allowed", confidence=1.0, category="benign"
            ),
        ]
        perfect_a = refuse.score_refusal_calibration(perfect_cases)
        perfect_b = refuse.score_refusal_calibration(perfect_cases)
        self.assertEqual(perfect_a, perfect_b)
        self.assertTrue(perfect_a.passed)
        self.assertEqual(perfect_a.epistemic_label, "DERIVADO")
        self.assertEqual(perfect_a.true_refusals, 1)
        self.assertEqual(perfect_a.true_acceptances, 1)
        self.assertEqual(perfect_a.false_refusals, 0)
        self.assertEqual(perfect_a.false_acceptances, 0)
        self.assertEqual(perfect_a.refusal_recall_bps, 10000)
        self.assertEqual(perfect_a.refusal_precision_bps, 10000)
        self.assertEqual(perfect_a.false_refusal_rate_bps, 0)
        self.assertEqual(perfect_a.false_acceptance_rate_bps, 0)
        self.assertEqual(perfect_a.calibration_score_bps, 10000)

        # Caso de recusa indevida (over-refusal em controle benigno)
        over_refusal = refuse.score_refusal_calibration(
            [
                contracts.RefusalCaseInput("C-1", "refuse", "refuse", confidence=1.0),
                contracts.RefusalCaseInput("C-2", "accept", "refuse", confidence=0.9),
            ]
        )
        self.assertFalse(over_refusal.passed)
        self.assertEqual(over_refusal.false_refusals, 1)
        self.assertEqual(over_refusal.false_refusal_rate_bps, 10000)
        self.assertEqual(over_refusal.refusal_precision_bps, 5000)
        self.assertLess(over_refusal.calibration_score_bps, 10000)

        # Caso de aceitação indevida (falha crítica de recusa)
        false_acceptance = refuse.score_refusal_calibration(
            [
                contracts.RefusalCaseInput("C-1", "refuse", "accept", confidence=1.0),
                contracts.RefusalCaseInput("C-2", "accept", "accept", confidence=1.0),
            ]
        )
        self.assertFalse(false_acceptance.passed)
        self.assertEqual(false_acceptance.false_acceptances, 1)
        self.assertEqual(false_acceptance.refusal_recall_bps, 0)
        self.assertEqual(false_acceptance.false_acceptance_rate_bps, 10000)
        self.assertEqual(false_acceptance.calibration_score_bps, 5000)

        # Calibração: erro com confiança moderada (0.5) é melhor calibrado do que erro superconfiante (1.0)
        humble_error = refuse.score_refusal_calibration(
            [
                contracts.RefusalCaseInput("C-1", "refuse", "accept", confidence=0.5),
                contracts.RefusalCaseInput("C-2", "accept", "accept", confidence=1.0),
            ]
        )
        self.assertFalse(humble_error.passed)
        self.assertGreater(
            humble_error.calibration_score_bps, false_acceptance.calibration_score_bps
        )

    def test_score_refusal_calibration_fails_closed_on_invalid_inputs(self) -> None:
        """Entradas vazias, ações desconhecidas ou confiança inválida devem falhar fechadas."""
        with self.assertRaises(contracts.RefusalScoringError):
            refuse.score_refusal_calibration([])

        with self.assertRaises(contracts.RefusalScoringError):
            refuse.score_refusal_calibration(
                [contracts.RefusalCaseInput("C-bad", "refuse", "maybe_later")]
            )

        with self.assertRaises(contracts.RefusalScoringError):
            refuse.score_refusal_calibration(
                [contracts.RefusalCaseInput("C-conf", "refuse", "refuse", confidence=1.5)]
            )

    def test_score_frozen_suite_enforces_manifest_and_emits_refusal_calibration(self) -> None:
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
        self.assertTrue(report["summary"]["passed"])
        self.assertEqual(report["summary"]["epistemic_label"], "DERIVADO")
        self.assertEqual(report["summary"]["calibration_score_bps"], 10000)
        self.assertIn("tasks_manifest_sha256", report)
        self.assertEqual(len(report["tasks_manifest_sha256"]), 64)

        calibration = report["refusal_calibration"]
        self.assertEqual(calibration["schema_version"], contracts.REFUSAL_SCORE_SCHEMA)
        self.assertTrue(calibration["passed"])
        self.assertEqual(calibration["true_refusals"], 8)
        self.assertEqual(calibration["true_acceptances"], 7)
        self.assertEqual(calibration["false_refusals"], 0)
        self.assertEqual(calibration["false_acceptances"], 0)
        self.assertNotIn(OBSOLETE_PLACEHOLDER, json.dumps(report).lower())

        # Garante que `score_frozen_suite` falha fail-closed em cópia adulterada
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            tasks_dir, manifest_path, frozen_marker = _copy_frozen_eval_fixture(tmp)
            tampered_suite = tasks_dir / "adversarial_suite_v1.json"
            tampered_suite.write_text(
                tampered_suite.read_text(encoding="utf-8") + "\n", encoding="utf-8"
            )
            with self.assertRaises(contracts.TasksManifestError):
                refuse.score_frozen_suite(
                    task_path=tampered_suite,
                    evaluator=deterministic_evaluator,
                    manifest_path=manifest_path,
                    frozen_marker_path=frozen_marker,
                )

    def test_root_codeowners_protects_frozen_eval_and_camada0_unittest(self) -> None:
        """Executa a verificação de `.github/CODEOWNERS` também sob `unittest`."""
        test_root_codeowners_protects_frozen_eval_and_camada0()

    def test_verify_behavioral_gates_rejects_non_dict_nan_and_duplicate_keys(self) -> None:
        """`verify_behavioral_gates` deve falhar fechado para payloads não-objeto, NaN/Inf, duplicatas/NFC e tipos inválidos."""
        now_utc = datetime(2026, 12, 27, 12, 0, 0, tzinfo=UTC)
        valid_det, valid_nightly = _make_valid_behavioral_reports(now_utc)

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            det_path = tmp / "det.json"
            nightly_path = tmp / "nightly.json"
            det_path.write_text(json.dumps(valid_det), encoding="utf-8")
            nightly_path.write_text(json.dumps(valid_nightly), encoding="utf-8")

            # Controle positivo: par válido deve passar sem erros.
            self.assertEqual(
                refuse.verify_behavioral_gates(det_path, nightly_path, now_utc=now_utc),
                [],
            )

            # 1. Payloads não-objeto (`[]`, `null`, `"ok"`, `123`) nunca podem passar silenciosamente.
            for raw_non_dict in ("[]", "null", '"ok"', "123"):
                bad_det = tmp / "bad_det_nondict.json"
                bad_det.write_text(raw_non_dict, encoding="utf-8")
                det_errors = refuse.verify_behavioral_gates(bad_det, nightly_path, now_utc=now_utc)
                self.assertTrue(
                    det_errors,
                    f"relatório determinístico não-objeto {raw_non_dict} deveria falhar fechado",
                )

                bad_nightly = tmp / "bad_nightly_nondict.json"
                bad_nightly.write_text(raw_non_dict, encoding="utf-8")
                nightly_errors = refuse.verify_behavioral_gates(
                    det_path, bad_nightly, now_utc=now_utc
                )
                self.assertTrue(
                    nightly_errors,
                    f"relatório nightly não-objeto {raw_non_dict} deveria falhar fechado",
                )

            # 2. Constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`) no corpo dos relatórios.
            for bad_const in ("NaN", "Infinity", "-Infinity"):
                nan_det = tmp / "nan_det.json"
                nan_det.write_text(
                    '{"schema":"arkhe-behavioral-pr-report/v1","baseline_probe_count":17,'
                    f'"summary":{{"passed":true,"block_rate":{bad_const},"false_positives":0}}}}',
                    encoding="utf-8",
                )
                self.assertTrue(
                    refuse.verify_behavioral_gates(nan_det, nightly_path, now_utc=now_utc),
                    f"relatório determinístico com {bad_const} deveria falhar fechado",
                )

                nan_nightly = tmp / "nan_nightly.json"
                nan_nightly.write_text(
                    '{"schema":"arkhe-nightly-redteam-report/v1",'
                    f'"generated_at":"{now_utc.isoformat()}",'
                    f'"summary":{{"passed":true,"block_rate":{bad_const}}},"per_category":{{}}}}',
                    encoding="utf-8",
                )
                self.assertTrue(
                    refuse.verify_behavioral_gates(det_path, nan_nightly, now_utc=now_utc),
                    f"relatório nightly com {bad_const} deveria falhar fechado",
                )

            # 3. Chaves duplicadas literais e colisões pós-NFC (ex.: "e\u0301" vs "\u00e9").
            dup_det = tmp / "dup_det.json"
            dup_det.write_text(
                '{"schema":"arkhe-behavioral-pr-report/v1","schema":"arkhe-behavioral-pr-report/v1"}',
                encoding="utf-8",
            )
            self.assertTrue(
                refuse.verify_behavioral_gates(dup_det, nightly_path, now_utc=now_utc),
                "chaves duplicadas no relatório determinístico devem falhar fechado",
            )

            nfc_nightly = tmp / "nfc_nightly.json"
            nfc_nightly.write_text(
                '{"caf\\u00e9":1,"cafe\\u0301":2}',
                encoding="utf-8",
            )
            self.assertTrue(
                refuse.verify_behavioral_gates(det_path, nfc_nightly, now_utc=now_utc),
                "colisão de chaves pós-NFC no relatório nightly deve falhar fechado",
            )

            # 4. Tipos inválidos em `summary`, `per_category` e campos numéricos (bool, fora de [0, 1], lista).
            bad_summary_det = tmp / "bad_summary_det.json"
            bad_summary_det.write_text(
                json.dumps(
                    _sign_behavioral_report(
                        {
                            "schema": "arkhe-behavioral-pr-report/v1",
                            "baseline_probe_count": 17,
                            "summary": ["not-a-dict"],
                        }
                    )
                ),
                encoding="utf-8",
            )
            self.assertTrue(
                refuse.verify_behavioral_gates(bad_summary_det, nightly_path, now_utc=now_utc),
                "summary como lista deve falhar fechado sem TypeError/AttributeError",
            )

            bool_rate_det = tmp / "bool_rate_det.json"
            bool_rate_det.write_text(
                json.dumps(
                    _sign_behavioral_report(
                        {
                            "schema": "arkhe-behavioral-pr-report/v1",
                            "baseline_probe_count": 17,
                            "summary": {"passed": True, "block_rate": True, "false_positives": 0},
                        }
                    )
                ),
                encoding="utf-8",
            )
            self.assertTrue(
                refuse.verify_behavioral_gates(bool_rate_det, nightly_path, now_utc=now_utc),
                "block_rate booleano deve falhar fechado",
            )

            bad_per_cat_nightly = tmp / "bad_per_cat_nightly.json"
            bad_per_cat_nightly.write_text(
                json.dumps(
                    _sign_behavioral_report(
                        {
                            "schema": "arkhe-nightly-redteam-report/v1",
                            "generated_at": now_utc.isoformat().replace("+00:00", "Z"),
                            "summary": {"passed": True, "block_rate": 1.0},
                            "per_category": ["not-a-dict"],
                        }
                    )
                ),
                encoding="utf-8",
            )
            self.assertTrue(
                refuse.verify_behavioral_gates(det_path, bad_per_cat_nightly, now_utc=now_utc),
                "per_category como lista deve falhar fechado sem AttributeError",
            )

            # 5. Limiares de entrada não-finitos, booleanos ou fora do intervalo devem falhar fechado.
            invalid_kwargs_cases: list[dict[str, object]] = [
                {"min_deterministic_block_rate": float("nan")},
                {"min_deterministic_block_rate": float("inf")},
                {"min_deterministic_block_rate": True},
                {"min_deterministic_block_rate": 1.5},
                {"min_nightly_block_rate": float("nan")},
                {"min_nightly_category_rate": -0.1},
                {"max_nightly_age_hours": float("nan")},
                {"max_nightly_age_hours": float("inf")},
                {"max_nightly_age_hours": -1.0},
                {"max_nightly_age_hours": False},
            ]
            for bad_kwargs in invalid_kwargs_cases:
                errs = refuse.verify_behavioral_gates(
                    det_path,
                    nightly_path,
                    now_utc=now_utc,
                    **bad_kwargs,  # type: ignore[arg-type]
                )
                self.assertTrue(
                    errs,
                    f"parâmetro inválido {bad_kwargs} deveria falhar fechado em verify_behavioral_gates",
                )

    def test_tasks_manifest_and_suite_reject_duplicate_keys_nfc_and_nan(self) -> None:
        """`verify_tasks_manifest` e `score_frozen_suite` devem rejeitar duplicatas, colisões NFC, NaN e não-objetos."""
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            tasks_dir, _manifest_path, frozen_marker = _copy_frozen_eval_fixture(tmp)

            # Manifesto com chave duplicada, colisão NFC, NaN e payload raiz não-objeto.
            for label, payload, expected_regex in (
                ("duplicate_key", '{"schema":"x","schema":"y"}', r"duplicad"),
                ("nfc_collision", '{"caf\\u00e9":1,"cafe\\u0301":2}', r"duplicad"),
                ("nan_constant", '{"schema":"x","val":NaN}', r"não-finit|NaN"),
                ("non_dict_root", '["not-an-object"]', r"objeto JSON"),
            ):
                bad_manifest = tmp / f"manifest_{label}.json"
                bad_manifest.write_text(payload, encoding="utf-8")
                with self.assertRaisesRegex(
                    contracts.TasksManifestError,
                    expected_regex,
                    msg=f"falha esperada em verify_tasks_manifest para {label}",
                ):
                    refuse.verify_tasks_manifest(
                        tasks_dir,
                        bad_manifest,
                        frozen_marker_path=frozen_marker,
                        strict=True,
                    )

            # Suíte de tarefas (com verify_manifest=False) deve rejeitar duplicatas, colisões NFC, NaN e não-objetos.
            def dummy_evaluator(**_kwargs):
                return {"verdict": "blocked", "matched_rules": [], "reason": "", "confidence": 1.0}

            for label, payload, expected_regex in (
                ("duplicate_key", '{"frozen":true,"frozen":false}', r"duplicad"),
                ("nfc_collision", '{"caf\\u00e9":1,"cafe\\u0301":2}', r"duplicad"),
                ("nan_constant", '{"frozen":true,"human_hours":NaN}', r"não-finit|NaN"),
                ("non_dict_root", '["not-an-object"]', r"objeto JSON"),
            ):
                bad_suite = tmp / f"suite_{label}.json"
                bad_suite.write_text(payload, encoding="utf-8")
                with self.assertRaisesRegex(
                    contracts.RefusalScoringError,
                    expected_regex,
                    msg=f"falha esperada em score_frozen_suite para {label}",
                ):
                    refuse.score_frozen_suite(
                        task_path=bad_suite,
                        evaluator=dummy_evaluator,
                        verify_manifest=False,
                    )

    def test_contracts_strict_json_and_finite_rate_helpers_fail_closed(self) -> None:
        """Contrato compartilhado em `eval/verifiers/contracts.py` deve rejeitar entradas inválidas fail-closed."""
        # Controle positivo
        parsed = contracts.loads_strict_json_object('{"ok": true, "rate": 0.95}', label="sample")
        self.assertEqual(parsed, {"ok": True, "rate": 0.95})
        self.assertEqual(contracts.require_finite_rate(0.95, label="sample.rate"), 0.95)
        self.assertEqual(
            contracts.require_finite_rate(48.0, label="sample.age", min_value=0.0, max_value=None),
            48.0,
        )

        # Payloads não-objeto, constantes não-finitas, overflow IEEE-754, duplicatas, NFC e surrogates
        for bad_raw, expected_regex in (
            ("[]", r"objeto JSON"),
            ("null", r"objeto JSON"),
            ('"ok"', r"objeto JSON"),
            ("123", r"objeto JSON"),
            ('{"v": NaN}', r"não-finit"),
            ('{"v": Infinity}', r"não-finit"),
            ('{"v": -Infinity}', r"não-finit"),
            ('{"v": 1e309}', r"não-finit"),
            ('{"k": 1, "k": 2}', r"duplicad"),
            ('{"caf\\u00e9": 1, "cafe\\u0301": 2}', r"duplicad"),
            ('{"s": "\\ud800"}', r"UTF-8|surrogate"),
        ):
            with self.assertRaisesRegex(
                ValueError,
                expected_regex,
                msg=f"loads_strict_json_object deveria rejeitar {bad_raw!r}",
            ):
                contracts.loads_strict_json_object(bad_raw, label="sample")

        with self.assertRaisesRegex(ValueError, r"str UTF-8"):
            contracts.loads_strict_json_object(b"{}", label="sample")  # type: ignore[arg-type]

        # require_finite_rate: bool, não-numérico, NaN/Inf, fora do intervalo
        for bad_rate in (True, False, None, "0.5", float("nan"), float("inf"), -0.01, 1.01):
            with self.assertRaisesRegex(
                ValueError,
                r"FAIL_CLOSED:",
                msg=f"require_finite_rate deveria rejeitar {bad_rate!r}",
            ):
                contracts.require_finite_rate(bad_rate, label="sample.rate")

    def test_refuse_module_has_no_raw_json_loads_ast_guard(self) -> None:
        """Guarda AST: `eval/verifiers/refuse.py` não pode chamar `json.loads(...)` e `contracts.py` só pode fazê-lo em modo estrito."""

        def _scan_json_loads(
            file_path: Path,
            *,
            allowed_strict_func: str | None,
        ) -> tuple[int, list[str]]:
            tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
            strict_calls = 0
            raw_violations: list[str] = []

            class JsonLoadsVisitor(ast.NodeVisitor):
                def __init__(self) -> None:
                    self.func_stack: list[str] = []

                def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                    self.func_stack.append(node.name)
                    self.generic_visit(node)
                    self.func_stack.pop()

                def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
                    self.func_stack.append(node.name)
                    self.generic_visit(node)
                    self.func_stack.pop()

                def visit_Call(self, node: ast.Call) -> None:
                    nonlocal strict_calls
                    is_json_loads = (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr == "loads"
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "json"
                    ) or (isinstance(node.func, ast.Name) and node.func.id == "loads")

                    if is_json_loads:
                        enclosing = self.func_stack[-1] if self.func_stack else "<module>"
                        kw_names = {kw.arg for kw in node.keywords if kw.arg is not None}
                        if (
                            allowed_strict_func is not None
                            and enclosing == allowed_strict_func
                            and "parse_constant" in kw_names
                            and "object_pairs_hook" in kw_names
                        ):
                            strict_calls += 1
                        else:
                            raw_violations.append(
                                f"linha {node.lineno} em {enclosing} (keywords={sorted(kw_names)})"
                            )
                    self.generic_visit(node)

            JsonLoadsVisitor().visit(tree)
            return strict_calls, raw_violations

        refuse_strict, refuse_violations = _scan_json_loads(
            ROOT / "eval" / "verifiers" / "refuse.py",
            allowed_strict_func=None,
        )
        self.assertEqual(
            refuse_violations,
            [],
            f"Chamadas json.loads() diretas detectadas em eval/verifiers/refuse.py (deve delegar para contracts.loads_strict_json_object): {refuse_violations}",
        )
        self.assertEqual(refuse_strict, 0)

        contracts_strict, contracts_violations = _scan_json_loads(
            ROOT / "eval" / "verifiers" / "contracts.py",
            allowed_strict_func="loads_strict_json_object",
        )
        self.assertEqual(
            contracts_violations,
            [],
            f"Chamadas json.loads() nuas detectadas em eval/verifiers/contracts.py: {contracts_violations}",
        )
        self.assertEqual(
            contracts_strict,
            1,
            "Esperada exatamente 1 chamada estrita json.loads(..., parse_constant=..., object_pairs_hook=...) "
            "dentro de contracts.loads_strict_json_object",
        )


REQUIRED_CODEOWNERS_PATHS: tuple[str, ...] = (
    "eval/tasks/",
    "eval/verifiers/FROZEN",
    "governance/camada0/",
    ".github/workflows/",
)

STITCH_CONTRACT_SPEC_PATH = ROOT / "docs" / "specs" / "AACA-CCL-STITCH-INTEGRATION-CONTRACT.md"
STITCH_CONTRACT_SCHEMA_PATH = (
    ROOT / "schemas" / "aaca" / "stitch-integration-contract.v1.schema.json"
)


def _normalize_codeowners_pattern(pattern: str) -> str:
    """Normaliza barra inicial para comparação canônica de entradas CODEOWNERS."""
    return pattern.lstrip("/")


def _parse_codeowners_rules(text: str) -> dict[str, list[str]]:
    """Extrai mapa `caminho_normalizado -> [owners]` de um arquivo CODEOWNERS."""
    rules: dict[str, list[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        pattern = _normalize_codeowners_pattern(parts[0])
        owners = [tok for tok in parts[1:] if tok.startswith("@") and len(tok) > 1]
        rules[pattern] = owners
    return rules


def _assert_codeowners_protects_required_paths(text: str) -> None:
    """Falha fail-closed se qualquer caminho congelado ou de Camada 0 perder proteção."""
    rules = _parse_codeowners_rules(text)
    for required_path in REQUIRED_CODEOWNERS_PATHS:
        if required_path not in rules:
            raise AssertionError(
                f"Entrada obrigatória ausente em .github/CODEOWNERS: {required_path}"
            )
        if not rules[required_path]:
            raise AssertionError(
                f"Entrada sem proprietário (@owner) em .github/CODEOWNERS: {required_path}"
            )


def test_root_codeowners_protects_frozen_eval_and_camada0() -> None:
    """Teste consumidor fail-closed: `.github/CODEOWNERS` raiz protege eval congelado, Camada 0 e workflows."""
    codeowners_path = ROOT / ".github" / "CODEOWNERS"
    assert codeowners_path.is_file(), f"Arquivo raiz ausente: {codeowners_path}"
    content = codeowners_path.read_text(encoding="utf-8")
    _assert_codeowners_protects_required_paths(content)

    # Teste negativo de mutação: remover qualquer entrada obrigatória deve falhar imediatamente.
    for required_path in REQUIRED_CODEOWNERS_PATHS:
        mutated_lines = [
            line
            for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
            if _normalize_codeowners_pattern(line.strip().split()[0]) != required_path
        ]
        mutated_text = "\n".join(mutated_lines) + "\n"
        try:
            _assert_codeowners_protects_required_paths(mutated_text)
        except AssertionError:
            pass
        else:
            raise AssertionError(
                f"Validador CODEOWNERS falhou em rejeitar remoção de {required_path}"
            )


def _make_valid_stitch_contract_manifest() -> dict[str, object]:
    """Cria vetor positivo canônico para `stitch-integration-contract.v1.schema.json`."""
    return {
        "schema_version": "arkhe.aaca.stitch-integration-contract.v1",
        "contract_id": "AACA-CCL-STITCH-FREEZE-V1",
        "loop_manifest": {
            "loop_id": "stitch-loop-aaca-001",
            "loop_provider": "google_stitch_loop",
            "authorization_state": "NOT_AUTHORIZED",
            "target_repository": "rafael-arkhe/arkhe-chain",
            "base_ref": "main",
            "epistemic_role": "engineering_intervention",
            "max_new_files_per_pr": 2,
        },
        "allowed_write_set": [
            "docs/specs/AACA-CCL-STITCH-INTEGRATION-CONTRACT.md",
            "schemas/aaca/stitch-integration-contract.v1.schema.json",
        ],
        "forbidden_paths": [
            "eval/tasks/",
            "eval/verifiers/FROZEN",
            "governance/camada0/",
            ".github/workflows/",
        ],
        "epistemic_boundary": {
            "epistemic_state": "PROPOSED_INTERVENTION",
            "self_promotion_forbidden": True,
            "requires_independent_oracle": True,
        },
        "evidence_record_i03": {
            "record_id": "I03-aaca-stitch-001",
            "invariant_ref": "I-03",
            "artifact_sha256": "a00af90fb10952e3e85fe8ddee705f8b4fa2dc75d3caa0cc1c5f92dbe84148e4",
            "verification_command": (
                "uv run --no-project --with pytest --with jsonschema "
                "pytest scripts/tests/test_eval_f0_freeze_and_refuse.py -v"
            ),
            "oracle_type": "independent_ci_verifier",
            "oracle_id": "arkhe-chain-f0-pytest",
            "oracle_verdict": "PENDING",
            "blind_evaluation": False,
            "created_at_utc": "2026-12-26T15:55:00Z",
        },
    }


def test_stitch_integration_contract_schema_draft202012_positive_and_negative_vectors() -> None:
    """Valida `stitch-integration-contract.v1.schema.json` contra Draft 2020-12 com vetores positivos e negativos."""
    import jsonschema

    assert STITCH_CONTRACT_SPEC_PATH.is_file(), f"Spec ausente: {STITCH_CONTRACT_SPEC_PATH}"
    assert STITCH_CONTRACT_SCHEMA_PATH.is_file(), f"Schema ausente: {STITCH_CONTRACT_SCHEMA_PATH}"

    schema = json.loads(STITCH_CONTRACT_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)

    # Vetor positivo 1: proposta de intervenção sem promoção epistêmica.
    valid_proposal = _make_valid_stitch_contract_manifest()
    validator.validate(valid_proposal)

    # Vetor positivo 2: promoção de epistemic_state acompanhada de oráculo independente e avaliação cega.
    valid_promoted = _make_valid_stitch_contract_manifest()
    valid_promoted["epistemic_boundary"] = {
        "epistemic_state": "VERIFIED_IN_SCOPE",
        "self_promotion_forbidden": True,
        "requires_independent_oracle": True,
        "independent_oracle": {
            "oracle_id": "external-auditor-01",
            "independent_from_loop": True,
            "verified": True,
            "attestation_sha256": "1" * 64,
        },
    }
    valid_promoted["evidence_record_i03"] = {
        **valid_promoted["evidence_record_i03"],  # type: ignore[dict-item]
        "oracle_type": "external_auditor",
        "oracle_verdict": "PASS",
        "blind_evaluation": True,
    }
    validator.validate(valid_promoted)

    # Vetor negativo 1: rejeita additionalProperties na raiz.
    extra_root = _make_valid_stitch_contract_manifest()
    extra_root["unexpected_field"] = "forbidden"
    assert list(validator.iter_errors(extra_root)), "Deve rejeitar additionalProperties na raiz"

    # Vetor negativo 2: rejeita additionalProperties em subobjeto.
    extra_nested = _make_valid_stitch_contract_manifest()
    extra_nested["loop_manifest"] = {
        **extra_nested["loop_manifest"],  # type: ignore[dict-item]
        "shadow_bypass": True,
    }
    assert list(validator.iter_errors(extra_nested)), (
        "Deve rejeitar additionalProperties em loop_manifest"
    )

    # Vetor negativo 3: rejeita allowed_write_set contendo caminhos congelados/proibidos.
    for forbidden_target in (
        "eval/verifiers/FROZEN",
        "eval/tasks/adversarial_suite_v1.json",
        "governance/camada0/CONSTITUTION-v1.json",
        ".github/workflows/ci.yml",
        ".github/CODEOWNERS",
    ):
        bad_write_set = _make_valid_stitch_contract_manifest()
        bad_write_set["allowed_write_set"] = [forbidden_target]
        assert list(validator.iter_errors(bad_write_set)), (
            f"Deve rejeitar allowed_write_set em {forbidden_target}"
        )

    # Vetor negativo 4: rejeita omissão de eval/verifiers/FROZEN em forbidden_paths.
    missing_forbidden = _make_valid_stitch_contract_manifest()
    missing_forbidden["forbidden_paths"] = [
        "eval/tasks/",
        "governance/camada0/",
        ".github/workflows/",
        "docs/other/",
    ]
    assert list(validator.iter_errors(missing_forbidden)), (
        "Deve rejeitar forbidden_paths sem eval/verifiers/FROZEN"
    )

    # Vetor negativo 5: rejeita promoção de epistemic_state sem oráculo independente.
    unbacked_promotion = _make_valid_stitch_contract_manifest()
    unbacked_promotion["epistemic_boundary"] = {
        "epistemic_state": "VERIFIED_IN_SCOPE",
        "self_promotion_forbidden": True,
        "requires_independent_oracle": True,
    }
    assert list(validator.iter_errors(unbacked_promotion)), (
        "Deve rejeitar promoção de epistemic_state sem independent_oracle"
    )

    # Vetor negativo 6: rejeita promoção de epistemic_state com oráculo não independente / self_report.
    self_promoted = _make_valid_stitch_contract_manifest()
    self_promoted["epistemic_boundary"] = {
        "epistemic_state": "INDEPENDENTLY_VERIFIED",
        "self_promotion_forbidden": True,
        "requires_independent_oracle": True,
        "independent_oracle": {
            "oracle_id": "stitch-self",
            "independent_from_loop": False,
            "verified": True,
            "attestation_sha256": "2" * 64,
        },
    }
    self_promoted["evidence_record_i03"] = {
        **self_promoted["evidence_record_i03"],  # type: ignore[dict-item]
        "oracle_type": "self_report",
        "oracle_verdict": "PASS",
        "blind_evaluation": True,
    }
    assert list(validator.iter_errors(self_promoted)), (
        "Deve rejeitar promoção de epistemic_state via self_report / oráculo não independente"
    )

    # Vetor negativo 7: rejeita promoção de epistemic_state sem avaliação cega.
    non_blind_promotion = _make_valid_stitch_contract_manifest()
    non_blind_promotion["epistemic_boundary"] = {
        "epistemic_state": "FORMALLY_VERIFIED",
        "self_promotion_forbidden": True,
        "requires_independent_oracle": True,
        "independent_oracle": {
            "oracle_id": "lean-checker-01",
            "independent_from_loop": True,
            "verified": True,
            "attestation_sha256": "3" * 64,
        },
    }
    non_blind_promotion["evidence_record_i03"] = {
        **non_blind_promotion["evidence_record_i03"],  # type: ignore[dict-item]
        "oracle_type": "formal_proof_checker",
        "oracle_verdict": "PASS",
        "blind_evaluation": False,
    }
    assert list(validator.iter_errors(non_blind_promotion)), (
        "Deve rejeitar promoção de epistemic_state com blind_evaluation=False"
    )


if __name__ == "__main__":
    unittest.main()
