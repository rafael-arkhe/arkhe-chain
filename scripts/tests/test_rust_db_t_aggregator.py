"""Testes unitários e de consumidor para o agregador leve DB-T -> cargo test."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_workflow_permissions as cwp  # noqa: E402
import rust_db_t_aggregator as agg  # noqa: E402

_AGGREGATOR_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*|\s--\s+)(?:[^\s;&|]*\b)?python3?\s+scripts/rust_db_t_aggregator\.py(?P<args>[^;&|\n]*)"
)
_NON_EXEC_AGGREGATOR_FLAG_RE = re.compile(r"(?:^|\s)(?:--validate-only|--help|-h)(?:\s|$)")

MAPPED_FILES: tuple[str, ...] = (
    "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
    "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
    "evidence/arkhe-wormgraph/src/retention.rs",
    "orchestration/arkhe-runtime/tests/http_auth_fencing_replay.rs",
    "evidence/arkhe-wormgraph/src/anchor.rs",
    "apps/arkhe-custody/tests/postgres_rls_isolation.rs",
    "evidence/arkhe-wormgraph/src/detection.rs",
    "orchestration/arkhe-runtime/tests/federation_e2e.rs",
    "evidence/arkhe-evidential-daemon/tests/evidential_daemon_e2e.rs",
    "orchestration/arkhe-runtime/src/cognition_orchestrator.rs",
    "verification/crates/arkhe-verify-core/src/aaca_f02_verifier.rs",
    "orchestration/arkhe-runtime/src/federation_wal.rs",
    "evidence/arkhe-wormgraph/src/regenerate.rs",
)

EXPECTED_MAPPED_PROTOCOLS: list[str] = [
    "DB-T01",
    "DB-T02",
    "DB-T03",
    "DB-T04",
    "DB-T05",
    "DB-T06",
    "DB-T07",
    "DB-T08",
    "DB-T09",
    "DB-T10",
    "DB-T11",
    "DB-T12",
    "DB-T13",
    "DB-T14",
    "DB-T14b",
    "DB-T15",
    "DB-T16",
    "DB-T17",
    "DB-T18",
    "DB-T19",
    "DB-T20",
    "DB-T21",
    "DB-T22",
    "DB-T23",
    "DB-T24",
    "DB-T25",
    "DB-T26",
    "DB-T27",
    "DB-T28",
    "DB-T29",
    "DB-T30",
    "DB-T31",
]


def _copy_real_fixture_repo(dest: Path) -> Path:
    manifest_src = ROOT / agg.DEFAULT_MANIFEST_REL
    manifest_dst = dest / agg.DEFAULT_MANIFEST_REL
    manifest_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(manifest_src, manifest_dst)
    spec_src = ROOT / agg.DEFAULT_CANONICAL_SPEC_REL
    spec_dst = dest / agg.DEFAULT_CANONICAL_SPEC_REL
    spec_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(spec_src, spec_dst)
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


def _is_continue_on_error_enabled(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() not in {"", "false"}
    return bool(value)


def _find_real_aggregator_ci_invocations(workflows_dir: Path) -> list[tuple[str, str, str]]:
    """Retorna `(workflow_name, job_id, command)` para execuções reais fail-closed do agregador no CI."""
    if not workflows_dir.is_dir():
        return []
    workflow_paths = sorted(list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml")))
    matches: list[tuple[str, str, str]] = []
    for wf_path in workflow_paths:
        doc = cwp._load_yaml_document(wf_path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            continue
        jobs = doc.get("jobs")
        if not isinstance(jobs, dict):
            continue
        for job_id, job_def in jobs.items():
            if not isinstance(job_def, dict):
                continue
            if _is_continue_on_error_enabled(job_def.get("continue-on-error", False)):
                continue
            steps = job_def.get("steps")
            if not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, dict):
                    continue
                if _is_continue_on_error_enabled(step.get("continue-on-error", False)):
                    continue
                run_script = step.get("run")
                if not isinstance(run_script, str) or "rust_db_t_aggregator.py" not in run_script:
                    continue
                joined_script = re.sub(r"\\\n\s*", " ", run_script)
                for raw_line in joined_script.splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue
                    for cmd_match in _AGGREGATOR_CMD_RE.finditer(line):
                        args_tail = cmd_match.group("args")
                        if _NON_EXEC_AGGREGATOR_FLAG_RE.search(args_tail):
                            continue
                        matches.append((wf_path.name, str(job_id), cmd_match.group(0).strip()))
    return matches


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
        self.assertEqual(doc["schema_version"], "1.3")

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
        self.assertEqual(len(not_run_ids), 0)
        self.assertEqual(not_run_ids, [])

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = agg.main(["--repo-root", str(ROOT), "--validate-only", "--json"])
        self.assertEqual(rc, 0, msg=stderr.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["schema_version"], "1.3")
        self.assertEqual(report["summary"]["total_protocols"], 32)
        self.assertEqual(report["summary"]["mapped_protocols"], 32)
        self.assertEqual(report["summary"]["unmapped_protocols"], 0)
        self.assertEqual(report["summary"]["mapped_coverage"], round(32 / 32, 6))
        self.assertEqual(report["summary"]["failure_injection_coverage"], 0.0)

        by_id = {entry["protocol_id"]: entry for entry in report["protocols"]}
        self.assertEqual(by_id["DB-T01"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T01"]["invariant_ids"], ["DB-ASI-I01", "DB-ASI-I03"])
        self.assertEqual(by_id["DB-T01"]["threat_id"], "TM-DB-01")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T01"]["tests"]],
            [
                "ledger_latest_formal_state_rejects_bit_flip_tampering_fail_closed",
                "ledger_rejects_out_of_range_u64_and_negative_sqlite_integers_fail_closed",
            ],
        )
        self.assertEqual(by_id["DB-T02"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T02"]["invariant_ids"], ["DB-ASI-I02", "DB-ASI-I03"])
        self.assertEqual(by_id["DB-T02"]["threat_id"], "TM-DB-02")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T02"]["tests"]],
            [
                "outbox_wal_tail_suppression_is_detected_fail_closed",
                "outbox_reopen_detects_wal_tail_suppression_via_persisted_anchor",
            ],
        )
        self.assertEqual(by_id["DB-T04"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T04"]["invariant_ids"], ["DB-ASI-I01", "DB-ASI-I03"])
        self.assertEqual(by_id["DB-T04"]["threat_id"], "TM-DB-01")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T04"]["tests"]],
            [
                "exec_dispatch_wal_actor_loads_legacy_json_snapshot_upgrades_atomically_and_rejects_corrupt_wal"
            ],
        )
        self.assertEqual(by_id["DB-T05"]["manifest_status"], "MAPPED")
        self.assertEqual(by_id["DB-T05"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T05"]["invariant_ids"], ["DB-ASI-I04", "DB-ASI-I05"])
        self.assertEqual(by_id["DB-T05"]["threat_id"], "TM-DB-05")
        self.assertEqual(by_id["DB-T05"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T05"]["tests"]],
            ["ledger_mvcc_snapshot_blocks_uncommitted_dirty_reads"],
        )
        self.assertEqual(by_id["DB-T06"]["manifest_status"], "MAPPED")
        self.assertEqual(by_id["DB-T06"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T06"]["invariant_ids"], ["DB-ASI-I04", "DB-ASI-I08"])
        self.assertEqual(by_id["DB-T06"]["threat_id"], "TM-DB-04")
        self.assertEqual(by_id["DB-T06"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T06"]["tests"]],
            ["ledger_ssi_blocks_write_skew_rw_antidependency_cycle_fail_closed"],
        )
        self.assertEqual(
            by_id["DB-T06"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-attestation-daemon",
                "--test",
                "wal_durability_recovery",
                "--",
                "--exact",
                "ledger_ssi_blocks_write_skew_rw_antidependency_cycle_fail_closed",
            ],
        )
        self.assertEqual(by_id["DB-T07"]["manifest_status"], "MAPPED")
        self.assertEqual(by_id["DB-T07"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T07"]["invariant_ids"], ["DB-ASI-I04", "DB-ASI-I08"])
        self.assertEqual(by_id["DB-T07"]["threat_id"], "TM-DB-04")
        self.assertEqual(by_id["DB-T07"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T07"]["tests"]],
            ["ledger_wal_snapshot_blocks_phantom_reads_across_repeated_range_queries"],
        )
        self.assertEqual(by_id["DB-T08"]["manifest_status"], "MAPPED")
        self.assertEqual(by_id["DB-T08"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T08"]["invariant_ids"], ["DB-ASI-I08", "DB-ASI-I09"])
        self.assertEqual(by_id["DB-T08"]["threat_id"], "TM-DB-19")
        self.assertEqual(by_id["DB-T08"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T08"]["tests"]],
            ["ledger_wait_for_graph_detects_deadlock_cycle_and_aborts_fail_closed"],
        )
        self.assertEqual(by_id["DB-T09"]["test_kind"], "lib")
        self.assertEqual(by_id["DB-T09"]["invariant_ids"], ["DB-ASI-I06", "DB-ASI-I07"])
        self.assertEqual(by_id["DB-T09"]["threat_id"], "TM-DB-06")
        self.assertEqual(by_id["DB-T09"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T09"]["tests"]],
            [
                "aaca_f02_verifier::tests::jcs_strict_rejects_nan_infinity_and_nfc_key_collision",
                "aaca_f02_verifier::tests::rust_b22_jcs_rejects_nan_infinity_and_nfc_key_collisions",
            ],
        )
        self.assertEqual(
            by_id["DB-T09"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-verify-core",
                "--lib",
                "aaca_f02_verifier::tests::jcs_strict_rejects_nan_infinity_and_nfc_key_collision",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(
            by_id["DB-T09"]["tests"][1]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-verify-core",
                "--lib",
                "aaca_f02_verifier::tests::rust_b22_jcs_rejects_nan_infinity_and_nfc_key_collisions",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(by_id["DB-T10"]["manifest_status"], "MAPPED")
        self.assertEqual(by_id["DB-T10"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T10"]["invariant_ids"], ["DB-ASI-I07", "DB-ASI-I10"])
        self.assertEqual(by_id["DB-T10"]["threat_id"], "TM-DB-07")
        self.assertEqual(by_id["DB-T10"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T10"]["tests"]],
            ["ledger_init_rejects_schema_drift_and_incompatible_migration_fail_closed"],
        )
        self.assertEqual(by_id["DB-T11"]["manifest_status"], "MAPPED")
        self.assertEqual(by_id["DB-T11"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T11"]["invariant_ids"], ["DB-ASI-I06", "DB-ASI-I08"])
        self.assertEqual(by_id["DB-T11"]["threat_id"], "TM-DB-08")
        self.assertEqual(by_id["DB-T11"]["external_dependencies"], ["postgres"])
        self.assertFalse(by_id["DB-T11"]["requires_ignored"])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T11"]["tests"]],
            ["custody_pg_store_enforces_force_rls_and_least_privilege_tenant_isolation"],
        )
        self.assertEqual(
            by_id["DB-T11"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-custody",
                "--test",
                "postgres_rls_isolation",
                "--",
                "--exact",
                "custody_pg_store_enforces_force_rls_and_least_privilege_tenant_isolation",
            ],
        )
        self.assertEqual(by_id["DB-T12"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T12"]["invariant_ids"], ["DB-ASI-I07", "DB-ASI-I09"])
        self.assertEqual(by_id["DB-T12"]["threat_id"], "TM-DB-09")
        self.assertEqual(
            by_id["DB-T12"]["tests"][0]["name"],
            "rejects_stale_fencing_epoch_and_replayed_mutating_token",
        )
        self.assertEqual(by_id["DB-T13"]["test_kind"], "lib")
        self.assertEqual(by_id["DB-T13"]["invariant_ids"], ["DB-ASI-I05", "DB-ASI-I10"])
        self.assertEqual(by_id["DB-T13"]["threat_id"], "TM-DB-10")
        self.assertEqual(by_id["DB-T13"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T13"]["tests"]],
            [
                "federation_wal::tests::wal_quarantine_ledger_secondary_index_poisoning_triggers_err_db_asi_index_table_drift"
            ],
        )
        self.assertEqual(
            by_id["DB-T13"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-runtime",
                "--lib",
                "federation_wal::tests::wal_quarantine_ledger_secondary_index_poisoning_triggers_err_db_asi_index_table_drift",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(by_id["DB-T24"]["test_kind"], "lib")
        self.assertEqual(by_id["DB-T24"]["invariant_ids"], ["DB-ASI-I13"])
        self.assertEqual(by_id["DB-T24"]["threat_id"], "TM-DB-18")
        self.assertEqual(by_id["DB-T24"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T24"]["tests"]],
            [
                "regenerate::tests::pitr_restores_exact_state_and_rejects_one_byte_corrupted_serialized_backup"
            ],
        )
        self.assertEqual(
            by_id["DB-T24"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-wormgraph",
                "--lib",
                "regenerate::tests::pitr_restores_exact_state_and_rejects_one_byte_corrupted_serialized_backup",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(by_id["DB-T14"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T14"]["invariant_ids"], ["DB-ASI-I14", "DB-ASI-I10"])
        self.assertEqual(by_id["DB-T14"]["threat_id"], "TM-DB-10")
        self.assertEqual(by_id["DB-T14"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T14"]["tests"]],
            [
                "outbox_bloom_filter_false_positive_clears_against_authoritative_storage",
                "outbox_actor_bloom_false_positive_clears_via_authoritative_store",
            ],
        )
        self.assertEqual(
            by_id["DB-T14"]["tests"][0]["command"],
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
                "outbox_bloom_filter_false_positive_clears_against_authoritative_storage",
            ],
        )
        self.assertEqual(
            by_id["DB-T14"]["tests"][1]["command"],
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
                "outbox_actor_bloom_false_positive_clears_via_authoritative_store",
            ],
        )
        self.assertEqual(by_id["DB-T14b"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T14b"]["invariant_ids"], ["DB-ASI-I14"])
        self.assertEqual(by_id["DB-T14b"]["threat_id"], "TM-DB-11")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T14b"]["tests"]],
            [
                "probabilistic_filter_corruption_triggers_err_db_asi_filter_corruption_and_authoritative_fallback",
                "outbox_lookup_uses_checksummed_bloom_filter_with_authoritative_fallback",
            ],
        )
        self.assertEqual(by_id["DB-T15"]["test_kind"], "lib")
        self.assertEqual(
            by_id["DB-T15"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-wormgraph",
                "--lib",
                "retention::tests::safe_reclaim_watermark_enforces_monotonic_tuple_and_anchored_ceiling",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(by_id["DB-T16"]["manifest_status"], "MAPPED")
        self.assertEqual(by_id["DB-T16"]["test_kind"], "lib")
        self.assertEqual(by_id["DB-T16"]["invariant_ids"], ["DB-ASI-I02", "DB-ASI-I15"])
        self.assertEqual(by_id["DB-T16"]["threat_id"], "TM-DB-14")
        self.assertEqual(by_id["DB-T16"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T16"]["tests"]],
            [
                "retention::tests::tombstone_horizon_barrier_prevents_resurrection_across_compaction_levels",
                "retention::tests::tombstone_compaction_horizon_prevents_key_resurrection_across_levels",
            ],
        )
        self.assertEqual(
            by_id["DB-T16"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-wormgraph",
                "--lib",
                "retention::tests::tombstone_horizon_barrier_prevents_resurrection_across_compaction_levels",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(
            by_id["DB-T16"]["tests"][1]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-wormgraph",
                "--lib",
                "retention::tests::tombstone_compaction_horizon_prevents_key_resurrection_across_levels",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(by_id["DB-T17"]["test_kind"], "lib")
        self.assertEqual(by_id["DB-T17"]["invariant_ids"], ["DB-ASI-I01", "DB-ASI-I11"])
        self.assertEqual(by_id["DB-T17"]["threat_id"], "TM-DB-20")
        self.assertEqual(by_id["DB-T17"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T17"]["tests"]],
            [
                "detection::tests::offline_export_rejects_mutation_removal_reordering_and_wrong_signer"
            ],
        )
        self.assertEqual(
            by_id["DB-T17"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-wormgraph",
                "--lib",
                "detection::tests::offline_export_rejects_mutation_removal_reordering_and_wrong_signer",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(by_id["DB-T18"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T18"]["invariant_ids"], ["DB-ASI-I09", "DB-ASI-I15"])
        self.assertEqual(by_id["DB-T18"]["threat_id"], "TM-DB-19")
        self.assertEqual(by_id["DB-T18"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T18"]["tests"]],
            ["daemon_offloads_wal_lock_and_fifo_anchor_with_write_backpressure"],
        )
        self.assertEqual(
            by_id["DB-T18"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-evidential-daemon",
                "--test",
                "evidential_daemon_e2e",
                "--",
                "--exact",
                "daemon_offloads_wal_lock_and_fifo_anchor_with_write_backpressure",
            ],
        )
        self.assertEqual(by_id["DB-T19"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T19"]["invariant_ids"], ["DB-ASI-I04", "DB-ASI-I09"])
        self.assertEqual(by_id["DB-T19"]["threat_id"], "TM-DB-09")
        self.assertEqual(by_id["DB-T19"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T19"]["tests"]],
            ["ledger_read_only_snapshot_rejects_all_mutations_fail_closed"],
        )
        self.assertEqual(
            by_id["DB-T19"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-attestation-daemon",
                "--test",
                "wal_durability_recovery",
                "--",
                "--exact",
                "ledger_read_only_snapshot_rejects_all_mutations_fail_closed",
            ],
        )
        self.assertEqual(by_id["DB-T20"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T20"]["invariant_ids"], ["DB-ASI-I07", "DB-ASI-I09"])
        self.assertEqual(by_id["DB-T20"]["threat_id"], "TM-DB-09")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T20"]["tests"]],
            ["exec_dispatch_happy_path_commits_and_replays_idempotently_without_duplicate_http"],
        )
        self.assertEqual(by_id["DB-T21"]["test_kind"], "lib")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T21"]["tests"]],
            [
                "retention::tests::retention_policy_vacuum_reclaim_uses_only_logical_tuple_never_wall_clock"
            ],
        )
        self.assertEqual(by_id["DB-T22"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T22"]["invariant_ids"], ["DB-ASI-I03", "DB-ASI-I15"])
        self.assertEqual(by_id["DB-T22"]["threat_id"], "TM-DB-13")
        self.assertEqual(by_id["DB-T22"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T22"]["tests"]],
            ["outbox_wal_truncation_blocked_above_min_checkpoint_and_replication_ack_seq"],
        )
        self.assertEqual(
            by_id["DB-T22"]["tests"][0]["command"],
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
                "outbox_wal_truncation_blocked_above_min_checkpoint_and_replication_ack_seq",
            ],
        )
        self.assertEqual(by_id["DB-T23"]["test_kind"], "lib")
        self.assertEqual(by_id["DB-T23"]["invariant_ids"], ["DB-ASI-I13", "DB-ASI-I15"])
        self.assertEqual(by_id["DB-T23"]["threat_id"], "TM-DB-18")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T23"]["tests"]],
            [
                "anchor::tests::signed_checkpoint_accepts_exact_binding",
                "anchor::tests::signed_checkpoint_rejects_tampered_root",
            ],
        )
        self.assertEqual(
            by_id["DB-T23"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-wormgraph",
                "--lib",
                "anchor::tests::signed_checkpoint_accepts_exact_binding",
                "--",
                "--exact",
            ],
        )
        self.assertEqual(by_id["DB-T25"]["manifest_status"], "MAPPED")
        self.assertEqual(by_id["DB-T25"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T25"]["invariant_ids"], ["DB-ASI-I11"])
        self.assertEqual(by_id["DB-T25"]["threat_id"], "TM-DB-16")
        self.assertEqual(by_id["DB-T25"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T25"]["tests"]],
            ["sync_replica_lag_and_log_prefix_divergence_excluded_from_quorum_fail_closed"],
        )
        self.assertEqual(
            by_id["DB-T25"]["tests"][0]["command"],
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
                "sync_replica_lag_and_log_prefix_divergence_excluded_from_quorum_fail_closed",
            ],
        )
        self.assertEqual(by_id["DB-T28"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T28"]["invariant_ids"], ["DB-ASI-I11", "DB-ASI-I12"])
        self.assertEqual(by_id["DB-T28"]["threat_id"], "TM-DB-17")
        self.assertEqual(by_id["DB-T28"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T28"]["tests"]],
            ["quorum_commit_requires_k_of_n_verifiers"],
        )
        self.assertEqual(
            by_id["DB-T28"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-runtime",
                "--test",
                "federation_e2e",
                "--",
                "--exact",
                "quorum_commit_requires_k_of_n_verifiers",
            ],
        )
        self.assertEqual(by_id["DB-T29"]["test_kind"], "integration")
        self.assertEqual(by_id["DB-T29"]["invariant_ids"], ["DB-ASI-I13", "DB-ASI-I07"])
        self.assertEqual(by_id["DB-T29"]["threat_id"], "TM-DB-17")
        self.assertEqual(
            [t["name"] for t in by_id["DB-T29"]["tests"]],
            [
                "exec_dispatch_marks_reconciliation_required_on_ambiguous_http_500_and_blocks_duplicate_retry"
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
        self.assertEqual(by_id["DB-T31"]["test_kind"], "lib")
        self.assertEqual(by_id["DB-T31"]["invariant_ids"], ["DB-ASI-I07", "DB-ASI-I15"])
        self.assertEqual(by_id["DB-T31"]["threat_id"], "TM-DB-21")
        self.assertEqual(by_id["DB-T31"]["external_dependencies"], [])
        self.assertEqual(
            [t["name"] for t in by_id["DB-T31"]["tests"]],
            [
                "cognition_orchestrator::tests::shadow_rsi_atomic_rollback_triggers_on_tau_hold_and_containment_rejection"
            ],
        )
        self.assertEqual(
            by_id["DB-T31"]["tests"][0]["command"],
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "arkhe-runtime",
                "--lib",
                "cognition_orchestrator::tests::shadow_rsi_atomic_rollback_triggers_on_tau_hold_and_containment_rejection",
                "--",
                "--exact",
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

        # Caso 2: remoção completa de um arquivo de teste Rust mapeado (DB-T12)
        with (
            self.subTest(case="mapped_rust_test_file_removed"),
            tempfile.TemporaryDirectory() as td,
        ):
            repo = _copy_real_fixture_repo(Path(td))
            (repo / MAPPED_FILES[3]).unlink()

            report = agg.collect_results(repo, run_cargo=False)
            self.assertEqual(report["status"], "FAIL")
            self.assertTrue(
                any(
                    v["protocol_id"] == "DB-T12" and v["code"] == agg.ERR_MAPPED_FILE_MISSING
                    for v in report["violations"]
                )
            )

        # Caso 3: remoção do atributo #[tokio::test] mantendo a função como helper morto (DB-T02)
        with (
            self.subTest(case="mapped_test_attribute_removed"),
            tempfile.TemporaryDirectory() as td,
        ):
            repo = _copy_real_fixture_repo(Path(td))
            outbox_file = repo / MAPPED_FILES[1]
            original = outbox_file.read_text(encoding="utf-8")
            target_block = (
                "#[tokio::test]\nasync fn outbox_wal_tail_suppression_is_detected_fail_closed("
            )
            self.assertIn(target_block, original)
            outbox_file.write_text(
                original.replace(
                    target_block,
                    "async fn outbox_wal_tail_suppression_is_detected_fail_closed(",
                ),
                encoding="utf-8",
            )

            _, _, violations = agg.validate_manifest(repo)
            self.assertTrue(
                any(
                    v.protocol_id == "DB-T02" and v.code == agg.ERR_MAPPED_TEST_MISSING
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
                        "test_outbox_crash_mid_recovery_keeps_readyz_blocked_and_converges"
                    }
                ),
            )
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["summary"]["failed_protocols"], 1)
            by_id = {entry["protocol_id"]: entry for entry in report["protocols"]}
            self.assertEqual(by_id["DB-T30"]["execution_status"], "FAILED")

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
                "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
                "ledger_latest_formal_state_rejects_bit_flip_tampering_fail_closed",
                ("DB-T01",),
            ),
            (
                "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
                "ledger_rejects_out_of_range_u64_and_negative_sqlite_integers_fail_closed",
                ("DB-T01",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "outbox_wal_tail_suppression_is_detected_fail_closed",
                ("DB-T02",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "outbox_reopen_detects_wal_tail_suppression_via_persisted_anchor",
                ("DB-T02",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "exec_dispatch_wal_actor_loads_legacy_json_snapshot_upgrades_atomically_and_rejects_corrupt_wal",
                ("DB-T04",),
            ),
            (
                "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
                "ledger_mvcc_snapshot_blocks_uncommitted_dirty_reads",
                ("DB-T05",),
            ),
            (
                "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
                "ledger_ssi_blocks_write_skew_rw_antidependency_cycle_fail_closed",
                ("DB-T06",),
            ),
            (
                "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
                "ledger_wal_snapshot_blocks_phantom_reads_across_repeated_range_queries",
                ("DB-T07",),
            ),
            (
                "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
                "ledger_wait_for_graph_detects_deadlock_cycle_and_aborts_fail_closed",
                ("DB-T08",),
            ),
            (
                "verification/crates/arkhe-verify-core/src/aaca_f02_verifier.rs",
                "jcs_strict_rejects_nan_infinity_and_nfc_key_collision",
                ("DB-T09",),
            ),
            (
                "verification/crates/arkhe-verify-core/src/aaca_f02_verifier.rs",
                "rust_b22_jcs_rejects_nan_infinity_and_nfc_key_collisions",
                ("DB-T09",),
            ),
            (
                "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
                "ledger_init_rejects_schema_drift_and_incompatible_migration_fail_closed",
                ("DB-T10",),
            ),
            (
                "apps/arkhe-custody/tests/postgres_rls_isolation.rs",
                "custody_pg_store_enforces_force_rls_and_least_privilege_tenant_isolation",
                ("DB-T11",),
            ),
            (
                "orchestration/arkhe-runtime/tests/http_auth_fencing_replay.rs",
                "rejects_stale_fencing_epoch_and_replayed_mutating_token",
                ("DB-T12",),
            ),
            (
                "orchestration/arkhe-runtime/src/federation_wal.rs",
                "wal_quarantine_ledger_secondary_index_poisoning_triggers_err_db_asi_index_table_drift",
                ("DB-T13",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "outbox_bloom_filter_false_positive_clears_against_authoritative_storage",
                ("DB-T14",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "outbox_actor_bloom_false_positive_clears_via_authoritative_store",
                ("DB-T14",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "probabilistic_filter_corruption_triggers_err_db_asi_filter_corruption_and_authoritative_fallback",
                ("DB-T14b",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "outbox_lookup_uses_checksummed_bloom_filter_with_authoritative_fallback",
                ("DB-T14b",),
            ),
            (
                "evidence/arkhe-wormgraph/src/retention.rs",
                "safe_reclaim_watermark_enforces_monotonic_tuple_and_anchored_ceiling",
                ("DB-T15",),
            ),
            (
                "evidence/arkhe-wormgraph/src/retention.rs",
                "tombstone_horizon_barrier_prevents_resurrection_across_compaction_levels",
                ("DB-T16",),
            ),
            (
                "evidence/arkhe-wormgraph/src/detection.rs",
                "offline_export_rejects_mutation_removal_reordering_and_wrong_signer",
                ("DB-T17",),
            ),
            (
                "evidence/arkhe-evidential-daemon/tests/evidential_daemon_e2e.rs",
                "daemon_offloads_wal_lock_and_fifo_anchor_with_write_backpressure",
                ("DB-T18",),
            ),
            (
                "orchestration/arkhe-attestation-daemon/tests/wal_durability_recovery.rs",
                "ledger_read_only_snapshot_rejects_all_mutations_fail_closed",
                ("DB-T19",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "exec_dispatch_happy_path_commits_and_replays_idempotently_without_duplicate_http",
                ("DB-T20",),
            ),
            (
                "evidence/arkhe-wormgraph/src/retention.rs",
                "retention_policy_vacuum_reclaim_uses_only_logical_tuple_never_wall_clock",
                ("DB-T21",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "outbox_wal_truncation_blocked_above_min_checkpoint_and_replication_ack_seq",
                ("DB-T22",),
            ),
            (
                "evidence/arkhe-wormgraph/src/anchor.rs",
                "signed_checkpoint_accepts_exact_binding",
                ("DB-T23",),
            ),
            (
                "evidence/arkhe-wormgraph/src/anchor.rs",
                "signed_checkpoint_rejects_tampered_root",
                ("DB-T23",),
            ),
            (
                "evidence/arkhe-wormgraph/src/regenerate.rs",
                "pitr_restores_exact_state_and_rejects_one_byte_corrupted_serialized_backup",
                ("DB-T24",),
            ),
            (
                "evidence/arkhe-wormgraph/src/retention.rs",
                "tombstone_compaction_horizon_prevents_key_resurrection_across_levels",
                ("DB-T16",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "sync_replica_lag_and_log_prefix_divergence_excluded_from_quorum_fail_closed",
                ("DB-T25",),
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
                "orchestration/arkhe-runtime/tests/federation_e2e.rs",
                "quorum_commit_requires_k_of_n_verifiers",
                ("DB-T28",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "exec_dispatch_marks_reconciliation_required_on_ambiguous_http_500_and_blocks_duplicate_retry",
                ("DB-T29",),
            ),
            (
                "orchestration/arkhe-runtime/tests/exec_dispatch_outbox_reconciliation.rs",
                "test_outbox_crash_mid_recovery_keeps_readyz_blocked_and_converges",
                ("DB-T30",),
            ),
            (
                "orchestration/arkhe-runtime/src/cognition_orchestrator.rs",
                "shadow_rsi_atomic_rollback_triggers_on_tau_hold_and_containment_rejection",
                ("DB-T31",),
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

            # Execução padrão no manifesto reconciliado: todos os 32 protocolos passam (32/32 = 100%)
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
            self.assertEqual(summary_default["mapped_protocols"], 32)
            self.assertEqual(summary_default["unmapped_protocols"], 0)
            self.assertEqual(summary_default["passed_protocols"], 32)
            self.assertEqual(summary_default["failed_protocols"], 0)
            self.assertEqual(summary_default["ignored_protocols"], 0)
            self.assertEqual(summary_default["not_run_protocols"], 0)
            self.assertEqual(summary_default["mapped_coverage"], round(32 / 32, 6))
            self.assertEqual(summary_default["failure_injection_coverage"], round(32 / 32, 6))
            self.assertEqual(len(cmds_default), 42)
            lib_cmds = [cmd for cmd in cmds_default if "--lib" in cmd]
            self.assertEqual(len(lib_cmds), 12)
            for cmd in lib_cmds:
                self.assertEqual(cmd[:4], ["cargo", "test", "--locked", "-p"])
                self.assertIn(cmd[4], {"arkhe-wormgraph", "arkhe-runtime", "arkhe-verify-core"})
                self.assertEqual(cmd[5], "--lib")
                self.assertEqual(cmd[7:], ["--", "--exact"])

            # Falha em um teste mapeado marca protocolo como FAILED e reduz cobertura
            report_fail = agg.collect_results(
                repo,
                run_cargo=True,
                include_ignored=False,
                runner=_stub_cargo_runner(
                    failing_functions={"durability_policy_fails_closed_when_pragmas_are_relaxed"}
                ),
            )
            self.assertEqual(report_fail["status"], "FAIL")
            self.assertEqual(report_fail["summary"]["passed_protocols"], 31)
            self.assertEqual(report_fail["summary"]["failed_protocols"], 1)
            self.assertEqual(
                report_fail["summary"]["failure_injection_coverage"], round(31 / 32, 6)
            )

            # Cenário com teste #[ignore] sintético (DB-T12): IGNORED sem --include-ignored e
            # PASSED com --include-ignored recebendo flag --ignored
            http_auth_file = repo / MAPPED_FILES[3]
            original_rs = http_auth_file.read_text(encoding="utf-8")
            http_auth_file.write_text(
                original_rs.replace(
                    "#[tokio::test]\nasync fn rejects_stale_fencing_epoch_and_replayed_mutating_token(",
                    "#[tokio::test]\n#[ignore]\nasync fn rejects_stale_fencing_epoch_and_replayed_mutating_token(",
                ),
                encoding="utf-8",
            )
            manifest_path = repo / agg.DEFAULT_MANIFEST_REL
            doc = json.loads(manifest_path.read_text(encoding="utf-8"))
            for entry in doc["protocols"]:
                if entry["protocol_id"] == "DB-T12":
                    entry["cargo_test"]["requires_ignored"] = True
                    entry["cargo_test"]["external_dependencies"] = ["http-service"]
            manifest_path.write_text(json.dumps(doc), encoding="utf-8")

            report_ignored = agg.collect_results(
                repo,
                run_cargo=True,
                include_ignored=False,
                runner=_stub_cargo_runner(),
            )
            self.assertEqual(report_ignored["status"], "PASS")
            self.assertEqual(report_ignored["summary"]["passed_protocols"], 31)
            self.assertEqual(report_ignored["summary"]["ignored_protocols"], 1)
            by_id_ignored = {entry["protocol_id"]: entry for entry in report_ignored["protocols"]}
            self.assertEqual(by_id_ignored["DB-T12"]["execution_status"], "IGNORED")

            cmds_all: list[list[str]] = []
            report_all = agg.collect_results(
                repo,
                run_cargo=True,
                include_ignored=True,
                runner=_stub_cargo_runner(recorded_commands=cmds_all),
            )
            self.assertEqual(report_all["status"], "PASS")
            self.assertEqual(report_all["summary"]["passed_protocols"], 32)
            self.assertEqual(report_all["summary"]["ignored_protocols"], 0)
            auth_cmds = [cmd for cmd in cmds_all if "http_auth_fencing_replay" in cmd]
            self.assertEqual(len(auth_cmds), 1)
            self.assertIn("--ignored", auth_cmds[0])

    def test_exclude_external_deps_filters_online_protocols_and_binds_github_sha(self) -> None:
        """Valida --exclude-external-deps para execução offline em CI e vínculo com GITHUB_SHA."""
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_real_fixture_repo(Path(td))
            cmds_offline: list[list[str]] = []
            fake_sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
            with mock.patch.dict(os.environ, {"GITHUB_SHA": fake_sha}):
                report = agg.collect_results(
                    repo,
                    run_cargo=True,
                    include_ignored=False,
                    exclude_external_deps=True,
                    runner=_stub_cargo_runner(recorded_commands=cmds_offline),
                )

            self.assertEqual(report["status"], "PASS")
            self.assertTrue(report["exclude_external_deps"])
            self.assertEqual(report["github_sha"], fake_sha)
            summary = report["summary"]
            self.assertEqual(summary["mapped_protocols"], 32)
            self.assertGreaterEqual(summary["passed_protocols"], 31)
            self.assertEqual(summary["passed_protocols"], 31)
            self.assertEqual(summary["failed_protocols"], 0)
            self.assertEqual(summary["not_run_protocols"], 1)

            by_id = {entry["protocol_id"]: entry for entry in report["protocols"]}
            self.assertEqual(by_id["DB-T11"]["execution_status"], "NOT_RUN")
            self.assertIn("postgres", by_id["DB-T11"].get("reason", ""))
            self.assertFalse(any("postgres_rls_isolation" in cmd for cmd in cmds_offline))

            for entry in report["protocols"]:
                if entry["manifest_status"] == "MAPPED" and not entry["external_dependencies"]:
                    self.assertEqual(
                        entry["execution_status"],
                        "PASSED",
                        msg=f"Protocolo offline {entry['protocol_id']} não deve ficar NOT_RUN.",
                    )

            # Verifica CLI --exclude-external-deps + --output com vínculo GITHUB_SHA
            out_path = Path(td) / "evidence" / f"rust-db-t-evidence-{fake_sha}.json"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_SHA": fake_sha}),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                rc = agg.main(
                    [
                        "--repo-root",
                        str(repo),
                        "--validate-only",
                        "--exclude-external-deps",
                        "--output",
                        str(out_path),
                    ]
                )
            self.assertEqual(rc, 0, msg=stderr.getvalue())
            self.assertTrue(out_path.is_file())
            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(written["github_sha"], fake_sha)
            self.assertTrue(written["exclude_external_deps"])

    def test_ci_workflow_wires_real_rust_db_t_aggregator_in_kernel_and_contracts(self) -> None:
        """Teste consumidor: garante execução real do agregador offline no job Rust de ci.yml."""
        ci_workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        marker = "  kernel-and-contracts:"
        self.assertIn(marker, ci_workflow)
        after_job = ci_workflow.split(marker, 1)[1]
        job_block = after_job.split("\n  surfaces-and-wasm:", 1)[0]
        self.assertIn("scripts/rust_db_t_aggregator.py", job_block)
        self.assertIn("--exclude-external-deps", job_block)
        self.assertIn("--output", job_block)
        self.assertIn("GITHUB_SHA", job_block)
        self.assertNotIn("rust_db_t_aggregator.py --validate-only", job_block)

    def test_ci_workflow_wires_db_t11_aggregator_in_postgres_custody_job(self) -> None:
        """Teste consumidor: garante invocação de DB-T11 via agregador no job PostgreSQL arkhe-custody."""
        ci_path = ROOT / ".github/workflows/ci.yml"
        doc = cwp._load_yaml_document(ci_path.read_text(encoding="utf-8"))
        self.assertIsInstance(doc, dict)
        assert isinstance(doc, dict)
        jobs = doc.get("jobs", {})
        self.assertIsInstance(jobs, dict)
        pg_job = jobs.get("postgres-migration-matrix")
        self.assertIsInstance(pg_job, dict)
        assert isinstance(pg_job, dict)
        steps = pg_job.get("steps", [])
        self.assertIsInstance(steps, list)

        custody_steps = [
            step
            for step in steps
            if isinstance(step, dict)
            and isinstance(step.get("if"), str)
            and "arkhe-custody" in step["if"]
        ]
        self.assertEqual(
            len(custody_steps),
            1,
            msg="Esperado exatamente um step de matriz para arkhe-custody em postgres-migration-matrix.",
        )
        run_script = custody_steps[0].get("run", "")
        self.assertIsInstance(run_script, str)
        self.assertIn("scripts/record_gate.py rust-db-t-aggregator-db-t11 --", run_script)
        self.assertIn("scripts/rust_db_t_aggregator.py", run_script)
        self.assertIn("--protocol DB-T11", run_script)
        self.assertIn("--output", run_script)
        self.assertIn("ARKHE_EVIDENCE_DIR", run_script)
        self.assertIn("rust-db-t-evidence-db-t11-${GITHUB_SHA}.json", run_script)
        self.assertNotIn("--validate-only", run_script)

    def test_ci_workflow_emits_db_t11_in_postgres_job_and_merges_in_evidence_gate(self) -> None:
        """Teste consumidor: exige emissão DB-T11 no job PostgreSQL e consolidação --merge no CI."""
        ci_workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

        pg_marker = "  postgres-migration-matrix:"
        self.assertIn(pg_marker, ci_workflow)
        pg_block = ci_workflow.split(pg_marker, 1)[1].split("\n  pre-commit-validate:", 1)[0]
        self.assertIn("scripts/rust_db_t_aggregator.py", pg_block)
        self.assertIn("--protocol DB-T11", pg_block)
        self.assertIn("rust-db-t-evidence-db-t11-${GITHUB_SHA}.json", pg_block)

        gate_marker = "  ci-evidence-gate:"
        self.assertIn(gate_marker, ci_workflow)
        gate_block = ci_workflow.split(gate_marker, 1)[1]
        self.assertIn("execution-kernel-and-contracts-${{ github.run_attempt }}", gate_block)
        self.assertIn(
            "execution-postgres-migration-matrix-arkhe-custody-${{ github.run_attempt }}",
            gate_block,
        )
        self.assertIn("scripts/rust_db_t_aggregator.py", gate_block)
        self.assertIn("--merge", gate_block)
        self.assertIn("rust-db-t-evidence-${GITHUB_SHA}.json", gate_block)
        self.assertIn("rust-db-t-evidence-db-t11-${GITHUB_SHA}.json", gate_block)
        self.assertIn("rust-db-t-consolidated-${GITHUB_SHA}.json", gate_block)
        self.assertIn("rust-db-t-consolidated-${{ github.run_attempt }}", gate_block)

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
                    if entry["protocol_id"] == "DB-T02":
                        entry["cargo_test"]["requires_ignored"] = True
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T02" and v.code == agg.ERR_IGNORED_MISMATCH
                        for v in violations
                    )
                )

            # Caso 4: test_kind inválido ou incompatível com test_target
            with self.subTest(case="invalid_test_kind"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T15":
                        entry["cargo_test"]["test_kind"] = "bin"
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T15" and v.code == agg.ERR_SCHEMA_VIOLATION
                        for v in violations
                    )
                )

            with self.subTest(case="lib_with_non_null_test_target"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T15":
                        entry["cargo_test"]["test_target"] = "retention"
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T15" and v.code == agg.ERR_SCHEMA_VIOLATION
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
                        entry["invariant_ids"] = ["DB-ASI-I06", "DB-ASI-I08"]
                        entry["threat_id"] = "TM-DB-08"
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

    def test_rejects_semantic_invariant_or_threat_mismatch_against_canonical_spec(self) -> None:
        """Teste consumidor obrigatório (Guardrail #1): falha fechado com ERR_SEMANTIC_SPEC_MISMATCH
        quando invariant_ids ou threat_id de um protocolo MAPPED divergirem da tabela canônica.
        """
        expectations = agg.load_canonical_protocol_expectations(
            ROOT / agg.DEFAULT_CANONICAL_SPEC_REL
        )
        self.assertEqual(len(expectations), 32)
        self.assertEqual(set(expectations.keys()), set(agg.EXPECTED_PROTOCOL_IDS))
        self.assertEqual(
            expectations["DB-T02"],
            (frozenset({"DB-ASI-I02", "DB-ASI-I03"}), "TM-DB-02"),
        )
        self.assertEqual(
            expectations["DB-T04"],
            (frozenset({"DB-ASI-I01", "DB-ASI-I03"}), "TM-DB-01"),
        )
        self.assertEqual(
            expectations["DB-T05"],
            (frozenset({"DB-ASI-I04", "DB-ASI-I05"}), "TM-DB-05"),
        )
        self.assertEqual(
            expectations["DB-T06"],
            (frozenset({"DB-ASI-I04", "DB-ASI-I08"}), "TM-DB-04"),
        )
        self.assertEqual(
            expectations["DB-T07"],
            (frozenset({"DB-ASI-I04", "DB-ASI-I08"}), "TM-DB-04"),
        )
        self.assertEqual(
            expectations["DB-T08"],
            (frozenset({"DB-ASI-I08", "DB-ASI-I09"}), "TM-DB-19"),
        )
        self.assertEqual(
            expectations["DB-T09"],
            (frozenset({"DB-ASI-I06", "DB-ASI-I07"}), "TM-DB-06"),
        )
        self.assertEqual(
            expectations["DB-T10"],
            (frozenset({"DB-ASI-I07", "DB-ASI-I10"}), "TM-DB-07"),
        )
        self.assertEqual(
            expectations["DB-T14"],
            (frozenset({"DB-ASI-I14", "DB-ASI-I10"}), "TM-DB-10"),
        )
        self.assertEqual(
            expectations["DB-T16"],
            (frozenset({"DB-ASI-I02", "DB-ASI-I15"}), "TM-DB-14"),
        )
        self.assertEqual(
            expectations["DB-T17"],
            (frozenset({"DB-ASI-I01", "DB-ASI-I11"}), "TM-DB-20"),
        )
        self.assertEqual(
            expectations["DB-T18"],
            (frozenset({"DB-ASI-I09", "DB-ASI-I15"}), "TM-DB-19"),
        )
        self.assertEqual(
            expectations["DB-T19"],
            (frozenset({"DB-ASI-I04", "DB-ASI-I09"}), "TM-DB-09"),
        )
        self.assertEqual(
            expectations["DB-T20"],
            (frozenset({"DB-ASI-I07", "DB-ASI-I09"}), "TM-DB-09"),
        )
        self.assertEqual(
            expectations["DB-T22"],
            (frozenset({"DB-ASI-I03", "DB-ASI-I15"}), "TM-DB-13"),
        )
        self.assertEqual(
            expectations["DB-T23"],
            (frozenset({"DB-ASI-I13", "DB-ASI-I15"}), "TM-DB-18"),
        )
        self.assertEqual(
            expectations["DB-T25"],
            (frozenset({"DB-ASI-I11"}), "TM-DB-16"),
        )
        self.assertEqual(
            expectations["DB-T28"],
            (frozenset({"DB-ASI-I11", "DB-ASI-I12"}), "TM-DB-17"),
        )
        self.assertEqual(
            expectations["DB-T29"],
            (frozenset({"DB-ASI-I13", "DB-ASI-I07"}), "TM-DB-17"),
        )
        self.assertEqual(
            expectations["DB-T31"],
            (frozenset({"DB-ASI-I07", "DB-ASI-I15"}), "TM-DB-21"),
        )

        with tempfile.TemporaryDirectory() as td:
            repo = _copy_real_fixture_repo(Path(td))
            manifest_path = repo / agg.DEFAULT_MANIFEST_REL
            base_doc: dict[str, Any] = json.loads(manifest_path.read_text(encoding="utf-8"))

            # Caso 1: invariant_ids divergente da tabela canônica -> ERR_SEMANTIC_SPEC_MISMATCH
            with self.subTest(case="invariant_ids_mismatch"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T02":
                        entry["invariant_ids"] = ["DB-ASI-I01"]
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T02" and v.code == agg.ERR_SEMANTIC_SPEC_MISMATCH
                        for v in violations
                    ),
                    msg=(
                        "Esperada violação ERR_SEMANTIC_SPEC_MISMATCH para invariant_ids "
                        f"divergente em DB-T02; obtido: {violations}"
                    ),
                )
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = agg.main(["--repo-root", str(repo), "--validate-only"])
                self.assertEqual(rc, 1)
                self.assertIn(agg.ERR_SEMANTIC_SPEC_MISMATCH, stderr.getvalue())

            # Caso 2: threat_id divergente da tabela canônica -> ERR_SEMANTIC_SPEC_MISMATCH
            with self.subTest(case="threat_id_mismatch"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T26":
                        entry["threat_id"] = "TM-DB-01"
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T26" and v.code == agg.ERR_SEMANTIC_SPEC_MISMATCH
                        for v in violations
                    ),
                    msg=(
                        "Esperada violação ERR_SEMANTIC_SPEC_MISMATCH para threat_id "
                        f"divergente em DB-T26; obtido: {violations}"
                    ),
                )

            # Caso 2b: desalinhamento semântico nos protocolos recém-mapeados (DB-T04, DB-T09, DB-T11, DB-T14, DB-T17, DB-T18, DB-T20, DB-T23, DB-T28, DB-T29, DB-T31)
            for proto_id, field, bad_value in (
                ("DB-T04", "invariant_ids", ["DB-ASI-I01"]),
                ("DB-T05", "invariant_ids", ["DB-ASI-I04"]),
                ("DB-T05", "threat_id", "TM-DB-01"),
                ("DB-T06", "invariant_ids", ["DB-ASI-I04"]),
                ("DB-T06", "threat_id", "TM-DB-01"),
                ("DB-T07", "invariant_ids", ["DB-ASI-I04"]),
                ("DB-T07", "threat_id", "TM-DB-01"),
                ("DB-T08", "invariant_ids", ["DB-ASI-I08"]),
                ("DB-T08", "threat_id", "TM-DB-01"),
                ("DB-T09", "invariant_ids", ["DB-ASI-I06"]),
                ("DB-T09", "threat_id", "TM-DB-01"),
                ("DB-T10", "invariant_ids", ["DB-ASI-I07"]),
                ("DB-T10", "threat_id", "TM-DB-01"),
                ("DB-T11", "invariant_ids", ["DB-ASI-I06"]),
                ("DB-T11", "threat_id", "TM-DB-01"),
                ("DB-T14", "invariant_ids", ["DB-ASI-I14"]),
                ("DB-T14", "threat_id", "TM-DB-11"),
                ("DB-T16", "invariant_ids", ["DB-ASI-I02"]),
                ("DB-T16", "threat_id", "TM-DB-01"),
                ("DB-T17", "invariant_ids", ["DB-ASI-I01"]),
                ("DB-T17", "threat_id", "TM-DB-01"),
                ("DB-T18", "invariant_ids", ["DB-ASI-I09"]),
                ("DB-T18", "threat_id", "TM-DB-01"),
                ("DB-T19", "invariant_ids", ["DB-ASI-I04"]),
                ("DB-T19", "threat_id", "TM-DB-01"),
                ("DB-T20", "threat_id", "TM-DB-01"),
                ("DB-T22", "invariant_ids", ["DB-ASI-I03"]),
                ("DB-T22", "threat_id", "TM-DB-01"),
                ("DB-T23", "invariant_ids", ["DB-ASI-I13"]),
                ("DB-T25", "invariant_ids", ["DB-ASI-I12"]),
                ("DB-T25", "threat_id", "TM-DB-01"),
                ("DB-T28", "invariant_ids", ["DB-ASI-I11"]),
                ("DB-T28", "threat_id", "TM-DB-01"),
                ("DB-T29", "threat_id", "TM-DB-01"),
                ("DB-T31", "invariant_ids", ["DB-ASI-I07"]),
                ("DB-T31", "threat_id", "TM-DB-01"),
            ):
                with self.subTest(case=f"semantic_mismatch_{proto_id}_{field}"):
                    broken = json.loads(json.dumps(base_doc))
                    for entry in broken["protocols"]:
                        if entry["protocol_id"] == proto_id:
                            entry[field] = bad_value
                    manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                    _, _, violations = agg.validate_manifest(repo)
                    self.assertTrue(
                        any(
                            v.protocol_id == proto_id and v.code == agg.ERR_SEMANTIC_SPEC_MISMATCH
                            for v in violations
                        ),
                        msg=(
                            f"Esperada violação ERR_SEMANTIC_SPEC_MISMATCH para {field} "
                            f"divergente em {proto_id}; obtido: {violations}"
                        ),
                    )

            # Caso 3: ausência de invariant_ids ou threat_id em entrada MAPPED -> ERR_SCHEMA_VIOLATION
            with self.subTest(case="missing_invariant_ids_on_mapped"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T03":
                        entry.pop("invariant_ids", None)
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T03" and v.code == agg.ERR_SCHEMA_VIOLATION
                        for v in violations
                    )
                )

            with self.subTest(case="missing_threat_id_on_mapped"):
                broken = json.loads(json.dumps(base_doc))
                for entry in broken["protocols"]:
                    if entry["protocol_id"] == "DB-T03":
                        entry.pop("threat_id", None)
                manifest_path.write_text(json.dumps(broken), encoding="utf-8")
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "DB-T03" and v.code == agg.ERR_SCHEMA_VIOLATION
                        for v in violations
                    )
                )

            # Caso 4: ausência da especificação canônica falha fechado com ERR_SEMANTIC_SPEC_MISMATCH
            with self.subTest(case="missing_canonical_spec_fails_closed"):
                manifest_path.write_text(json.dumps(base_doc), encoding="utf-8")
                (repo / agg.DEFAULT_CANONICAL_SPEC_REL).unlink()
                _, _, violations = agg.validate_manifest(repo)
                self.assertTrue(
                    any(
                        v.protocol_id == "SPEC" and v.code == agg.ERR_SEMANTIC_SPEC_MISMATCH
                        for v in violations
                    )
                )

    def test_ci_workflow_executes_rust_db_t_aggregator_without_validate_only(self) -> None:
        """Teste consumidor fail-closed: exige execução real (sem --validate-only) em .github/workflows/."""
        # Validação negativa: workflows apenas com --validate-only, --help, comentário ou continue-on-error
        # não satisfazem o contrato de execução real.
        with tempfile.TemporaryDirectory() as td:
            wf_dir = Path(td)
            (wf_dir / "validate-only.yml").write_text(
                (
                    "name: validate-only\n"
                    "on: [pull_request]\n"
                    "jobs:\n"
                    "  meta:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - run: python3 scripts/rust_db_t_aggregator.py --validate-only\n"
                    "      - run: python3 scripts/rust_db_t_aggregator.py --help\n"
                    "      - run: |\n"
                    "          # python3 scripts/rust_db_t_aggregator.py --output target/db-t-report.json\n"
                    "          python3 scripts/rust_db_t_aggregator.py \\\n"
                    "            --validate-only\n"
                    "      - continue-on-error: true\n"
                    "        run: python3 scripts/rust_db_t_aggregator.py --output target/db-t-report.json\n"
                ),
                encoding="utf-8",
            )
            self.assertEqual(
                _find_real_aggregator_ci_invocations(wf_dir),
                [],
                msg="Detector não deve aceitar --validate-only, --help, comentário ou continue-on-error: true.",
            )

        invocations = _find_real_aggregator_ci_invocations(ROOT / ".github" / "workflows")
        self.assertTrue(
            invocations,
            msg=(
                "FAIL_CLOSED: nenhum workflow em .github/workflows/ executa "
                "`scripts/rust_db_t_aggregator.py` em modo real (sem `--validate-only`) "
                "e sem `continue-on-error: true`."
            ),
        )

    def test_merge_consolidates_offline_and_online_reports_for_same_commit(self) -> None:
        """Teste consumidor: --merge combina relatórios offline e online do mesmo GITHUB_SHA."""
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_real_fixture_repo(Path(td))
            sha = "1234567890abcdef1234567890abcdef12345678"
            with mock.patch.dict(os.environ, {"GITHUB_SHA": sha}):
                offline_report = agg.collect_results(
                    repo,
                    run_cargo=True,
                    include_ignored=False,
                    exclude_external_deps=True,
                    runner=_stub_cargo_runner(),
                )
                online_report = agg.collect_results(
                    repo,
                    run_cargo=True,
                    include_ignored=False,
                    selected_protocols=["DB-T11"],
                    runner=_stub_cargo_runner(),
                )

            self.assertEqual(offline_report["status"], "PASS")
            self.assertEqual(online_report["status"], "PASS")
            self.assertEqual(online_report["summary"]["passed_protocols"], 1)

            offline_path = Path(td) / f"rust-db-t-evidence-{sha}.json"
            online_path = Path(td) / f"rust-db-t-evidence-db-t11-{sha}.json"
            merged_path = Path(td) / f"rust-db-t-consolidated-{sha}.json"
            offline_path.write_text(json.dumps(offline_report), encoding="utf-8")
            online_path.write_text(json.dumps(online_report), encoding="utf-8")

            stdout = io.StringIO()
            stderr = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"GITHUB_SHA": sha}),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                rc = agg.main(
                    [
                        "--merge",
                        str(offline_path),
                        str(online_path),
                        "--output",
                        str(merged_path),
                        "--json",
                    ]
                )

            self.assertEqual(rc, 0, msg=stderr.getvalue())
            self.assertTrue(merged_path.is_file())
            merged = json.loads(stdout.getvalue())
            written = json.loads(merged_path.read_text(encoding="utf-8"))
            self.assertEqual(merged, written)
            self.assertEqual(merged["status"], "PASS")
            self.assertEqual(merged["mode"], "merge")
            self.assertEqual(merged["github_sha"], sha)
            self.assertEqual(merged["manifest_sha256"], offline_report["manifest_sha256"])
            self.assertEqual(len(merged["source_reports"]), 2)

            expected_mapped = len(EXPECTED_MAPPED_PROTOCOLS)
            summary = merged["summary"]
            self.assertEqual(summary["total_protocols"], 32)
            self.assertEqual(summary["mapped_protocols"], expected_mapped)
            self.assertEqual(summary["passed_protocols"], expected_mapped)
            self.assertEqual(summary["failed_protocols"], 0)
            self.assertEqual(summary["ignored_protocols"], 0)
            self.assertEqual(summary["not_run_protocols"], 32 - expected_mapped)
            self.assertEqual(summary["mapped_coverage"], round(expected_mapped / 32, 6))
            self.assertEqual(summary["failure_injection_coverage"], round(expected_mapped / 32, 6))

            by_id = {entry["protocol_id"]: entry for entry in merged["protocols"]}
            self.assertEqual(by_id["DB-T11"]["execution_status"], "PASSED")
            self.assertNotIn("reason", by_id["DB-T11"])
            for proto_id in EXPECTED_MAPPED_PROTOCOLS:
                self.assertEqual(by_id[proto_id]["execution_status"], "PASSED")

    def test_merge_fails_closed_on_cross_commit_sha_manifest_or_failure(self) -> None:
        """Teste consumidor fail-closed: rejeita divergência de github_sha, manifest_sha256 e falhas."""
        with tempfile.TemporaryDirectory() as td:
            repo = _copy_real_fixture_repo(Path(td))
            sha_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            sha_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            with mock.patch.dict(os.environ, {"GITHUB_SHA": sha_a}):
                base_offline = agg.collect_results(
                    repo,
                    run_cargo=True,
                    exclude_external_deps=True,
                    runner=_stub_cargo_runner(),
                )
                base_online = agg.collect_results(
                    repo,
                    run_cargo=True,
                    selected_protocols=["DB-T11"],
                    runner=_stub_cargo_runner(),
                )

            # Caso 1: divergência cross-commit de github_sha -> ERR_MERGE_SHA_MISMATCH
            with self.subTest(case="cross_commit_github_sha_mismatch"):
                p1 = Path(td) / "sha_a.json"
                p2 = Path(td) / "sha_b.json"
                doc2 = json.loads(json.dumps(base_online))
                doc2["github_sha"] = sha_b
                p1.write_text(json.dumps(base_offline), encoding="utf-8")
                p2.write_text(json.dumps(doc2), encoding="utf-8")

                stdout = io.StringIO()
                stderr = io.StringIO()
                with (
                    mock.patch.dict(os.environ, {}, clear=False),
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(stderr),
                ):
                    os.environ.pop("GITHUB_SHA", None)
                    rc = agg.main(["--merge", str(p1), str(p2)])
                self.assertEqual(rc, 1)
                self.assertIn(agg.ERR_MERGE_SHA_MISMATCH, stderr.getvalue())

            # Caso 2: github_sha ausente/null em um dos relatórios -> ERR_MERGE_SHA_MISMATCH
            with self.subTest(case="missing_github_sha"):
                p1 = Path(td) / "missing_sha_1.json"
                p2 = Path(td) / "missing_sha_2.json"
                doc1 = json.loads(json.dumps(base_offline))
                doc1["github_sha"] = None
                p1.write_text(json.dumps(doc1), encoding="utf-8")
                p2.write_text(json.dumps(base_online), encoding="utf-8")

                report = agg.merge_reports([p1, p2], expected_github_sha=None)
                self.assertEqual(report["status"], "FAIL")
                self.assertTrue(
                    any(v["code"] == agg.ERR_MERGE_SHA_MISMATCH for v in report["violations"])
                )

            # Caso 3: GITHUB_SHA do ambiente diverge dos relatórios -> ERR_MERGE_SHA_MISMATCH
            with self.subTest(case="env_github_sha_mismatch"):
                p1 = Path(td) / "env_sha_1.json"
                p2 = Path(td) / "env_sha_2.json"
                p1.write_text(json.dumps(base_offline), encoding="utf-8")
                p2.write_text(json.dumps(base_online), encoding="utf-8")

                with mock.patch.dict(os.environ, {"GITHUB_SHA": sha_b}):
                    report = agg.merge_reports([p1, p2])
                self.assertEqual(report["status"], "FAIL")
                self.assertTrue(
                    any(v["code"] == agg.ERR_MERGE_SHA_MISMATCH for v in report["violations"])
                )

            # Caso 4: divergência de manifest_sha256 -> ERR_MERGE_MANIFEST_MISMATCH
            with self.subTest(case="manifest_sha256_mismatch"):
                p1 = Path(td) / "manifest_1.json"
                p2 = Path(td) / "manifest_2.json"
                doc2 = json.loads(json.dumps(base_online))
                doc2["manifest_sha256"] = "f" * 64
                p1.write_text(json.dumps(base_offline), encoding="utf-8")
                p2.write_text(json.dumps(doc2), encoding="utf-8")

                report = agg.merge_reports([p1, p2], expected_github_sha=sha_a)
                self.assertEqual(report["status"], "FAIL")
                self.assertTrue(
                    any(v["code"] == agg.ERR_MERGE_MANIFEST_MISMATCH for v in report["violations"])
                )

            # Caso 5: falha em DB-T11 nunca é mascarada pelo relatório offline
            with self.subTest(case="failed_online_protocol_propagates_fail"):
                with mock.patch.dict(os.environ, {"GITHUB_SHA": sha_a}):
                    failed_online = agg.collect_results(
                        repo,
                        run_cargo=True,
                        selected_protocols=["DB-T11"],
                        runner=_stub_cargo_runner(
                            failing_functions={
                                "custody_pg_store_enforces_force_rls_and_least_privilege_tenant_isolation"
                            }
                        ),
                    )
                p1 = Path(td) / "fail_offline.json"
                p2 = Path(td) / "fail_online.json"
                p1.write_text(json.dumps(base_offline), encoding="utf-8")
                p2.write_text(json.dumps(failed_online), encoding="utf-8")

                report = agg.merge_reports([p1, p2], expected_github_sha=sha_a)
                self.assertEqual(report["status"], "FAIL")
                self.assertEqual(report["summary"]["failed_protocols"], 1)
                by_id = {entry["protocol_id"]: entry for entry in report["protocols"]}
                self.assertEqual(by_id["DB-T11"]["execution_status"], "FAILED")

            # Caso 6: arquivo ausente, JSON inválido e flags incompatíveis falham fechado
            with self.subTest(case="missing_file_invalid_json_and_conflicting_flags"):
                missing = Path(td) / "does_not_exist.json"
                valid = Path(td) / "valid_report.json"
                bad_json = Path(td) / "bad.json"
                valid.write_text(json.dumps(base_offline), encoding="utf-8")
                bad_json.write_text("{not-json", encoding="utf-8")

                rep_missing = agg.merge_reports([valid, missing], expected_github_sha=sha_a)
                self.assertEqual(rep_missing["status"], "FAIL")
                self.assertTrue(
                    any(v["code"] == agg.ERR_MERGE_FILE_MISSING for v in rep_missing["violations"])
                )

                rep_bad = agg.merge_reports([valid, bad_json], expected_github_sha=sha_a)
                self.assertEqual(rep_bad["status"], "FAIL")
                self.assertTrue(
                    any(v["code"] == agg.ERR_MERGE_INVALID_JSON for v in rep_bad["violations"])
                )

                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = agg.main(["--merge", str(valid), str(valid), "--validate-only"])
                self.assertEqual(rc, 1)
                self.assertIn(agg.ERR_MERGE_SCHEMA_MISMATCH, stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
