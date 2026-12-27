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
    "evidence/arkhe-wormgraph/src/fencing.rs",
    "evidence/arkhe-wormgraph/src/retention.rs",
    "orchestration/arkhe-runtime/tests/http_auth_fencing_replay.rs",
)

EXPECTED_MAPPED_PROTOCOLS: list[str] = [
    "DB-T02",
    "DB-T03",
    "DB-T08",
    "DB-T12",
    "DB-T13",
    "DB-T14b",
    "DB-T15",
    "DB-T21",
    "DB-T23",
    "DB-T26",
    "DB-T27",
    "DB-T29",
    "DB-T30",
]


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
        if "--lib" in cmd_list:
            lib_idx = cmd_list.index("--lib")
            fn_name = cmd_list[lib_idx + 1]
        else:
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
    def test_real_repository_manifest_validates_and_maps_expected_protocols(self) -> None:
        doc, digest, violations = agg.validate_manifest(ROOT)
        self.assertEqual(
            violations,
            [],
            msg="\n".join(v.format_annotation() for v in violations),
        )
        self.assertIsNotNone(doc)
        self.assertIsNotNone(digest)
        assert doc is not None
        self.assertEqual(doc["schema_version"], "1.2")

        all_ids = [entry["protocol_id"] for entry in doc["protocols"]]
        self.assertIn("DB-T14b", all_ids)
        self.assertNotIn("DB-T32", all_ids)
        self.assertEqual(all_ids, list(agg.EXPECTED_PROTOCOL_IDS))

        mapped_ids = [
            entry["protocol_id"] for entry in doc["protocols"] if entry["status"] == "MAPPED"
        ]
        not_run_ids = [
            entry["protocol_id"] for entry in doc["protocols"] if entry["status"] == "NOT_RUN"
        ]
        self.assertEqual(mapped_ids, EXPECTED_MAPPED_PROTOCOLS)
        self.assertEqual(len(not_run_ids), 19)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = agg.main(["--repo-root", str(ROOT), "--validate-only", "--json"])
        self.assertEqual(rc, 0, msg=stderr.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["schema_version"], "1.2")
        self.assertEqual(report["summary"]["total_protocols"], 32)
        self.assertEqual(report["summary"]["mapped_protocols"], 13)
        self.assertEqual(report["summary"]["unmapped_protocols"], 19)
        self.assertEqual(report["summary"]["mapped_coverage"], round(13 / 32, 6))
        self.assertEqual(report["summary"]["failure_injection_coverage"], 0.0)

        by_id = {entry["protocol_id"]: entry for entry in report["protocols"]}
        self.assertEqual(by_id["DB-T08"]["test_kind"], "lib")
        self.assertEqual(
            by_id["DB-T08"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-wormgraph",
                "--lib",
                "fencing::tests::control_ctx_promote_enforces_serializable_isolation",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(by_id["DB-T02"]["test_kind"], "integration")
        self.assertEqual(
            by_id["DB-T02"]["tests"][0]["name"],
            "outbox_wal_tail_suppression_is_detected_fail_closed",
        )
        self.assertEqual(by_id["DB-T12"]["test_kind"], "integration")
        self.assertEqual(
            by_id["DB-T12"]["tests"][0]["name"],
            "rejects_stale_fencing_epoch_and_replayed_mutating_token",
        )
        self.assertEqual(by_id["DB-T14b"]["test_kind"], "integration")
        self.assertEqual(
            by_id["DB-T14b"]["tests"][0]["name"],
            "probabilistic_filter_corruption_triggers_err_db_asi_filter_corruption_and_authoritative_fallback",
        )
        self.assertEqual(by_id["DB-T15"]["test_kind"], "lib")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T15"]["tests"]],
            [
                "retention::tests::safe_reclaim_watermark_enforces_monotonic_tuple_and_anchored_ceiling"
            ],
        )
        self.assertEqual(by_id["DB-T21"]["test_kind"], "lib")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T21"]["tests"]],
            [
                "retention::tests::retention_policy_vacuum_reclaim_uses_only_logical_tuple_never_wall_clock"
            ],
        )
        self.assertEqual(by_id["DB-T30"]["test_kind"], "integration")
        self.assertEqual(
            by_id["DB-T30"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-runtime",
                "--test",
                "exec_dispatch_outbox_reconciliation",
                "--",
                "--exact",
                "test_outbox_crash_mid_recovery_keeps_readyz_blocked_and_converges",
            ],
        )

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

        # Caso 5: remoção de DB-T14b ou reintrodução do ID inválido DB-T32 falha fechado
        with (
            self.subTest(case="db_t14b_replaced_with_invalid_db_t32"),
            tempfile.TemporaryDirectory() as td,
        ):
            repo = _copy_real_fixture_repo(Path(td))
            manifest_path = repo / agg.DEFAULT_MANIFEST_REL
            broken = json.loads(manifest_path.read_text(encoding="utf-8"))
            for entry in broken["protocols"]:
                if entry["protocol_id"] == "DB-T14b":
                    entry["protocol_id"] = "DB-T32"
            manifest_path.write_text(json.dumps(broken), encoding="utf-8")

            _, _, violations = agg.validate_manifest(repo)
            self.assertTrue(
                any(
                    v.code == agg.ERR_PROTOCOL_SET_MISMATCH
                    and "DB-T14b" in v.message
                    and "DB-T32" in v.message
                    for v in violations
                ),
                msg=f"Esperada rejeição de DB-T32 / ausência de DB-T14b; obtido: {violations}",
            )

        # Caso 6: remoção de qualquer teste Rust mapeado dedicado (1:1 sem sobreposição) falha fechado
        dedicated_rust_cases: tuple[tuple[str, str, tuple[str, ...]], ...] = (
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "outbox_wal_tail_suppression_is_detected_fail_closed",
                ("DB-T02",),
            ),
            (
                "evidence/arkhe-wormgraph/src/fencing.rs",
                "control_ctx_promote_enforces_serializable_isolation",
                ("DB-T08",),
            ),
            (
                "orchestration/arkhe-runtime/tests/http_auth_fencing_replay.rs",
                "rejects_stale_fencing_epoch_and_replayed_mutating_token",
                ("DB-T12",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "probabilistic_filter_corruption_triggers_err_db_asi_filter_corruption_and_authoritative_fallback",
                ("DB-T14b",),
            ),
            (
                "evidence/arkhe-wormgraph/src/retention.rs",
                "safe_reclaim_watermark_enforces_monotonic_tuple_and_anchored_ceiling",
                ("DB-T15",),
            ),
            (
                "evidence/arkhe-wormgraph/src/retention.rs",
                "retention_policy_vacuum_reclaim_uses_only_logical_tuple_never_wall_clock",
                ("DB-T21",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "fencing_epoch_guard_tuple_rejects_stale_commit_seq_with_err_stale_commit_seq_over_http",
                ("DB-T26",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "durability_profile_replicated_control_plane_rejects_local_wal_for_f3_in_outbox_and_federation",
                ("DB-T27",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "test_outbox_crash_mid_recovery_keeps_readyz_blocked_and_converges",
                ("DB-T30",),
            ),
        )
        for rel_file, fn_name, expected_protocols in dedicated_rust_cases:
            with (
                self.subTest(case=f"dedicated_removed_{fn_name}"),
                tempfile.TemporaryDirectory() as td,
            ):
                repo = _copy_real_fixture_repo(Path(td))
                target_file = repo / rel_file
                original = target_file.read_text(encoding="utf-8")
                self.assertIn(fn_name, original)
                target_file.write_text(
                    original.replace(fn_name, f"deleted_{fn_name}"),
                    encoding="utf-8",
                )
                _, _, violations = agg.validate_manifest(repo)
                for proto_id in expected_protocols:
                    self.assertTrue(
                        any(
                            v.protocol_id == proto_id and v.code == agg.ERR_MAPPED_TEST_MISSING
                            for v in violations
                        ),
                        msg=(
                            f"Esperada violação ERR_MAPPED_TEST_MISSING para {proto_id} "
                            f"ao remover {fn_name}; obtido: {violations}"
                        ),
                    )

    def test_collector_aggregates_passed_ignored_and_failure_injection_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_real_fixture_repo(Path(td))

            # Sem --include-ignored: 12 protocolos passam; DB-T29 fica IGNORED (12/32 = 37.5%)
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
            self.assertEqual(summary_default["mapped_protocols"], 13)
            self.assertEqual(summary_default["unmapped_protocols"], 19)
            self.assertEqual(summary_default["passed_protocols"], 12)
            self.assertEqual(summary_default["failed_protocols"], 0)
            self.assertEqual(summary_default["ignored_protocols"], 1)
            self.assertEqual(summary_default["not_run_protocols"], 19)
            self.assertEqual(summary_default["mapped_coverage"], round(13 / 32, 6))
            self.assertEqual(summary_default["failure_injection_coverage"], round(12 / 32, 6))
            by_id_default = {entry["protocol_id"]: entry for entry in report_default["protocols"]}
            self.assertEqual(by_id_default["DB-T29"]["execution_status"], "IGNORED")
            self.assertEqual(
                by_id_default["DB-T29"]["external_dependencies"], ["postgres", "kafka"]
            )
            self.assertEqual(len(cmds_default), 19)
            lib_cmds = [cmd for cmd in cmds_default if "--lib" in cmd]
            self.assertEqual(len(lib_cmds), 4)
            for cmd in lib_cmds:
                self.assertEqual(cmd[:5], ["cargo", "test", "--locked", "-p", "arkhe-wormgraph"])
                self.assertEqual(cmd[5], "--lib")
                self.assertEqual(cmd[7:], ["--", "--exact"])

            # Com --include-ignored: todos os 13 passam (13/32 = 40.625%) e DB-T29 recebe --ignored
            cmds_all: list[list[str]] = []
            report_all = agg.collect_results(
                repo,
                run_cargo=True,
                include_ignored=True,
                runner=_stub_cargo_runner(recorded_commands=cmds_all),
            )
            self.assertEqual(report_all["status"], "PASS")
            summary_all = report_all["summary"]
            self.assertEqual(summary_all["passed_protocols"], 13)
            self.assertEqual(summary_all["ignored_protocols"], 0)
            self.assertEqual(summary_all["not_run_protocols"], 19)
            self.assertEqual(summary_all["failure_injection_coverage"], round(13 / 32, 6))
            self.assertEqual(len(cmds_all), 20)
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
            self.assertEqual(report_fail["summary"]["passed_protocols"], 12)
            self.assertEqual(report_fail["summary"]["failed_protocols"], 1)
            self.assertEqual(
                report_fail["summary"]["failure_injection_coverage"], round(12 / 32, 6)
            )

    def test_manifest_rejects_protocol_gaps_path_traversal_and_ignore_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_real_fixture_repo(Path(td))
            manifest_path = repo / agg.DEFAULT_MANIFEST_REL
            base_doc: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))

            # Caso 1: lacuna no catálogo DB-T01..DB-T31 + DB-T14b (ausência de DB-T14b)
            with self.subTest(case="missing_protocol_id_db_t14b"):
                broken = json.loads(json.dumps(base_doc))
                broken["protocols"] = [
                    p for p in broken["protocols"] if p["protocol_id"] != "DB-T14b"
                ]
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(any(v.code == agg.ERR_PROTOCOL_SET_MISMATCH for v in violations))

            # Caso 1b: substituição de DB-T14b pelo ID inválido DB-T32 deve falhar fechado
            with self.subTest(case="invalid_db_t32_rejected"):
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

            # Caso 4: test_kind inválido ou incompatível com test_target
            with self.subTest(case="invalid_test_kind"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T08":
                        entry["cargo_test"]["test_kind"] = "bin"
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T08" and v.code == agg.ERR_SCHEMA_VIOLATION
                        for v in violations
                    )
                )

            with self.subTest(case="lib_with_non_null_test_target"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T08":
                        entry["cargo_test"]["test_target"] = "fencing"
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T08" and v.code == agg.ERR_SCHEMA_VIOLATION
                        for v in violations
                    )
                )

            # Caso 5: função de teste Rust duplicada entre protocolos distintos falha fechado
            with self.subTest(case="duplicate_rust_test_across_protocols"):
                broken = json.loads(json.dumps(base_doc))
                db_t26_cfg = next(
                    entry["cargo_test"]
                    for entry in broken["protocols"]
                    if entry["protocol_id"] == "DB-T26"
                )
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T11":
                        entry["status"] = "MAPPED"
                        entry["phase"] = "phase-2-rust-reuse"
                        entry["cargo_test"] = json.loads(json.dumps(db_t26_cfg))
                        entry.pop("reason", None)
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T26"
                        and v.code == agg.ERR_DUPLICATE_RUST_TEST_MAPPING
                        and "DB-T11" in v.message
                        for v in violations
                    ),
                    msg=(
                        "Esperada rejeição ERR_DUPLICATE_RUST_TEST_MAPPING ao reutilizar "
                        f"função de teste entre DB-T11 e DB-T26; obtido: {violations}"
                    ),
                )

            # Caso 5b: função de teste Rust duplicada dentro do mesmo protocolo falha fechado
            with self.subTest(case="duplicate_rust_test_within_same_protocol"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T02":
                        fn_name = entry["cargo_test"]["test_functions"][0]
                        entry["cargo_test"]["test_functions"].append(fn_name)
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T02" and v.code == agg.ERR_DUPLICATE_RUST_TEST_MAPPING
                        for v in violations
                    ),
                    msg=(
                        "Esperada rejeição ERR_DUPLICATE_RUST_TEST_MAPPING para função "
                        f"duplicada em DB-T02; obtido: {violations}"
                    ),
                )


if __name__ == "__main__":
    unittest.main()
