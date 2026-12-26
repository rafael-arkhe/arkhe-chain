"""Testes unitários e de consumidor para o agregador leve DB-T -> cargo test."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import rust_db_t_aggregator as agg  # noqa: E402

MAPPED_FILES: tuple[str, ...] = (
    "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
    "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
    "apps/arkhe-ask/tests/crash_recovery.rs",
)


def _copy_real_fixture_repo(dest: Path) -> Path:
    manifest_src = ROOT / agg.DEFAULT_MANIFEST_REL
    manifest_dst = dest / agg.DEFAULT_MANIFEST_REL
    manifest_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(manifest_src, manifest_dst)
    for rel in MAPPED_FILES:
        src = ROOT / rel
        dst = dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    return dest


def _stub_cargo_runner(
    *,
    failing_functions: set[str] | None = None,
    missing_functions: set[str] | None = None,
    recorded_commands: list[list[str]] | None = None,
) -> agg.CommandRunner:
    fail_set = failing_functions or set()
    missing_set = missing_functions or set()

    def _run(cmd: Sequence[str], cwd: Path) -> agg.CommandResult:
        cmd_list = list(cmd)
        if recorded_commands is not None:
            recorded_commands.append(cmd_list)
        exact_idx = cmd_list.index("--exact")
        fn_name = cmd_list[exact_idx + 1]
        if fn_name in missing_set:
            return agg.CommandResult(
                returncode=0,
                stdout="running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored;\n",
                stderr="",
            )
        if fn_name in fail_set:
            return agg.CommandResult(
                returncode=101,
                stdout=(
                    f"running 1 test\ntest {fn_name} ... FAILED\n\n"
                    "test result: FAILED. 0 passed; 1 failed; 0 ignored;\n"
                ),
                stderr="",
            )
        return agg.CommandResult(
            returncode=0,
            stdout=(
                f"running 1 test\ntest {fn_name} ... ok\n\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored;\n"
            ),
            stderr="",
        )

    return _run


class RustDbTAggregatorTests(unittest.TestCase):
    def test_real_repository_manifest_validates_and_maps_expected_seven_protocols(self) -> None:
        doc, digest, violations = agg.validate_manifest(ROOT)
        self.assertEqual(
            violations,
            [],
            msg="\n".join(v.format_annotation() for v in violations),
        )
        self.assertIsNotNone(doc)
        self.assertIsNotNone(digest)
        assert doc is not None

        mapped_ids = [
            entry["protocol_id"] for entry in doc["protocols"] if entry["status"] == "MAPPED"
        ]
        not_run_ids = [
            entry["protocol_id"] for entry in doc["protocols"] if entry["status"] == "NOT_RUN"
        ]
        self.assertEqual(
            mapped_ids,
            ["DB-T02", "DB-T03", "DB-T13", "DB-T14b", "DB-T15", "DB-T23", "DB-T29"],
        )
        self.assertEqual(len(not_run_ids), 25)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = agg.main(["--repo-root", str(ROOT), "--validate-only", "--json"])
        self.assertEqual(rc, 0, msg=stderr.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["summary"]["total_protocols"], 32)
        self.assertEqual(report["summary"]["mapped_protocols"], 7)
        self.assertEqual(report["summary"]["unmapped_protocols"], 25)
        self.assertEqual(report["summary"]["mapped_coverage"], 0.21875)
        self.assertEqual(report["summary"]["failure_injection_coverage"], 0.0)

    def test_rust_db_t_mapping_fails_when_mapped_test_removed(self) -> None:
        """Teste consumidor obrigatório: falha fechado se qualquer teste Rust mapeado for removido."""
        # Caso 1: remoção de uma função de teste Rust mapeada (DB-T03)
        with (
            self.subTest(case="mapped_rust_test_function_removed"),
            tempfile.TemporaryDirectory() as td,
        ):
            repo = _copy_real_fixture_repo(Path(td))
            wal_file = repo / MAPPED_FILES[0]
            original = wal_file.read_text(encoding="utf-8")
            target_fn = "ledger_enforces_wal_synchronous_full_and_recovers_after_abrupt_drop"
            self.assertIn(target_fn, original)
            wal_file.write_text(
                original.replace(target_fn, "renamed_unmapped_helper"),
                encoding="utf-8",
            )

            _, _, violations = agg.validate_manifest(repo)
            self.assertTrue(
                any(
                    v.protocol_id == "DB-T03" and v.code == agg.ERR_MAPPED_TEST_MISSING
                    for v in violations
                ),
                msg=f"Esperada violação ERR_MAPPED_TEST_MISSING para DB-T03; obtido: {violations}",
            )

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = agg.main(["--repo-root", str(repo), "--validate-only"])
            self.assertEqual(rc, 1)
            self.assertIn(agg.ERR_MAPPED_TEST_MISSING, stderr.getvalue())

        # Caso 2: remoção completa de um arquivo de teste Rust mapeado (DB-T29)
        with (
            self.subTest(case="mapped_rust_test_file_removed"),
            tempfile.TemporaryDirectory() as td,
        ):
            repo = _copy_real_fixture_repo(Path(td))
            (repo / MAPPED_FILES[2]).unlink()

            report = agg.collect_results(repo, run_cargo=False)
            self.assertEqual(report["status"], "FAIL")
            self.assertTrue(
                any(
                    v["protocol_id"] == "DB-T29" and v["code"] == agg.ERR_MAPPED_FILE_MISSING
                    for v in report["violations"]
                )
            )

        # Caso 3: remoção do atributo #[tokio::test] mantendo a função como helper morto (DB-T13)
        with (
            self.subTest(case="mapped_test_attribute_removed"),
            tempfile.TemporaryDirectory() as td,
        ):
            repo = _copy_real_fixture_repo(Path(td))
            outbox_file = repo / MAPPED_FILES[1]
            original = outbox_file.read_text(encoding="utf-8")
            target_block = (
                "#[tokio::test]\n"
                "async fn exec_dispatch_marks_reconciliation_required_on_ambiguous_http_500_and_blocks_duplicate_retry("
            )
            self.assertIn(target_block, original)
            outbox_file.write_text(
                original.replace(
                    target_block,
                    "async fn exec_dispatch_marks_reconciliation_required_on_ambiguous_http_500_and_blocks_duplicate_retry(",
                ),
                encoding="utf-8",
            )

            _, _, violations = agg.validate_manifest(repo)
            self.assertTrue(
                any(
                    v.protocol_id == "DB-T13" and v.code == agg.ERR_MAPPED_TEST_MISSING
                    for v in violations
                )
            )

        # Caso 4: cargo test retorna 0 passed (teste mapeado ausente na execução real)
        with (
            self.subTest(case="cargo_test_reports_zero_executed"),
            tempfile.TemporaryDirectory() as td,
        ):
            repo = _copy_real_fixture_repo(Path(td))
            report = agg.collect_results(
                repo,
                run_cargo=True,
                include_ignored=False,
                runner=_stub_cargo_runner(
                    missing_functions={
                        "exec_dispatch_happy_path_commits_and_replays_idempotently_without_duplicate_http"
                    }
                ),
            )
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["summary"]["failed_protocols"], 1)
            by_id = {entry["protocol_id"]: entry for entry in report["protocols"]}
            self.assertEqual(by_id["DB-T23"]["execution_status"], "FAILED")

        # Caso 5: remoção da função de teste Rust mapeada para DB-T14b
        with (
            self.subTest(case="mapped_rust_test_function_removed_db_t14b"),
            tempfile.TemporaryDirectory() as td,
        ):
            repo = _copy_real_fixture_repo(Path(td))
            outbox_file = repo / MAPPED_FILES[1]
            original = outbox_file.read_text(encoding="utf-8")
            target_fn = (
                "durability_profile_replicated_control_plane_rejects_local_wal_for_f3_"
                "in_outbox_and_federation"
            )
            self.assertIn(target_fn, original)
            outbox_file.write_text(
                original.replace(target_fn, "removed_db_t14b_control"),
                encoding="utf-8",
            )

            _, _, violations = agg.validate_manifest(repo)
            self.assertTrue(
                any(
                    v.protocol_id == "DB-T14b" and v.code == agg.ERR_MAPPED_TEST_MISSING
                    for v in violations
                ),
                msg=f"Esperada violação ERR_MAPPED_TEST_MISSING para DB-T14b; obtido: {violations}",
            )

    def test_collector_aggregates_passed_ignored_and_failure_injection_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_real_fixture_repo(Path(td))

            # Sem --include-ignored: DB-T02, DB-T03, DB-T13, DB-T14b, DB-T15 e DB-T23 passam;
            # DB-T29 fica IGNORED (6/32 = 18.75%)
            cmds_default: list[list[str]] = []
            report_default = agg.collect_results(
                repo,
                run_cargo=True,
                include_ignored=False,
                runner=_stub_cargo_runner(recorded_commands=cmds_default),
            )
            self.assertEqual(report_default["status"], "PASS")
            summary_default = report_default["summary"]
            self.assertEqual(summary_default["total_protocols"], 32)
            self.assertEqual(summary_default["mapped_protocols"], 7)
            self.assertEqual(summary_default["unmapped_protocols"], 25)
            self.assertEqual(summary_default["passed_protocols"], 6)
            self.assertEqual(summary_default["failed_protocols"], 0)
            self.assertEqual(summary_default["ignored_protocols"], 1)
            self.assertEqual(summary_default["not_run_protocols"], 25)
            self.assertEqual(summary_default["mapped_coverage"], 0.21875)
            self.assertEqual(summary_default["failure_injection_coverage"], round(6 / 32, 6))
            by_id_default = {entry["protocol_id"]: entry for entry in report_default["protocols"]}
            self.assertEqual(by_id_default["DB-T29"]["execution_status"], "IGNORED")
            self.assertEqual(
                by_id_default["DB-T29"]["external_dependencies"], ["postgres", "kafka"]
            )
            self.assertEqual(len(cmds_default), 12)

            # Com --include-ignored: todos os 7 passam (7/32 = 21.875%) e DB-T29 recebe --ignored
            cmds_all: list[list[str]] = []
            report_all = agg.collect_results(
                repo,
                run_cargo=True,
                include_ignored=True,
                runner=_stub_cargo_runner(recorded_commands=cmds_all),
            )
            self.assertEqual(report_all["status"], "PASS")
            summary_all = report_all["summary"]
            self.assertEqual(summary_all["passed_protocols"], 7)
            self.assertEqual(summary_all["ignored_protocols"], 0)
            self.assertEqual(summary_all["not_run_protocols"], 25)
            self.assertEqual(summary_all["failure_injection_coverage"], 0.21875)
            self.assertEqual(len(cmds_all), 13)
            crash_cmds = [cmd for cmd in cmds_all if "crash_recovery" in cmd]
            self.assertEqual(len(crash_cmds), 1)
            self.assertIn("--ignored", crash_cmds[0])

            # Falha em um teste mapeado marca protocolo como FAILED e reduz cobertura
            report_fail = agg.collect_results(
                repo,
                run_cargo=True,
                include_ignored=True,
                runner=_stub_cargo_runner(
                    failing_functions={"durability_policy_fails_closed_when_pragmas_are_relaxed"}
                ),
            )
            self.assertEqual(report_fail["status"], "FAIL")
            self.assertEqual(report_fail["summary"]["passed_protocols"], 6)
            self.assertEqual(report_fail["summary"]["failed_protocols"], 1)
            self.assertEqual(report_fail["summary"]["failure_injection_coverage"], round(6 / 32, 6))

    def test_manifest_rejects_protocol_gaps_path_traversal_and_ignore_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_real_fixture_repo(Path(td))
            manifest_path = repo / agg.DEFAULT_MANIFEST_REL
            base_doc: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))

            # Caso 1: lacuna no catálogo DB-T01..DB-T31 + DB-T14b
            with self.subTest(case="missing_protocol_id"):
                broken = json.loads(json.dumps(base_doc))
                broken["protocols"] = [
                    p for p in broken["protocols"] if p["protocol_id"] != "DB-T14b"
                ]
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(any(v.code == agg.ERR_PROTOCOL_SET_MISMATCH for v in violations))

            # Caso 1b: substituição indevida de DB-T14b por DB-T32 deve falhar fechado
            with self.subTest(case="unexpected_db_t32_replaces_db_t14b"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T14b":
                        entry["protocol_id"] = "DB-T32"
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(any(v.code == agg.ERR_PROTOCOL_SET_MISMATCH for v in violations))

            # Caso 2: path traversal em source_file
            with self.subTest(case="path_traversal"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T03":
                        entry["cargo_test"]["source_file"] = "../outside/wal.rs"
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(any(v.code == agg.ERR_PATH_TRAVERSAL for v in violations))

            # Caso 3: divergência de requires_ignored em relação ao #[ignore] real
            with self.subTest(case="requires_ignored_drift"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T29":
                        entry["cargo_test"]["requires_ignored"] = False
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T29" and v.code == agg.ERR_IGNORED_MISMATCH
                        for v in violations
                    )
                )


if __name__ == "__main__":
    unittest.main()
