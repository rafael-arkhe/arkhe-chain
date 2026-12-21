import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_ci_ignored_tests as gate


class CheckCiIgnoredTestsSuite(unittest.TestCase):
    def test_repository_inventory_passes_with_expected_counts(self):
        covered, allowlisted, uncovered, stale = gate.evaluate_inventory()
        self.assertEqual(uncovered, [], f"Unexpected uncovered tests: {uncovered}")
        self.assertEqual(stale, [], f"Unexpected stale allowlist entries: {stale}")
        self.assertGreaterEqual(len(covered), 42)
        self.assertIn(
            (
                "arkhe-state",
                "postgres_resume",
                "postgres_journal_resume_reads_fenced_dispatch_state_without_reexecution",
            ),
            {t.key for t in covered},
        )
        self.assertIn(
            (
                "arkhe-wormgraph",
                "postgres_batch_and_conflict",
                "postgres_batches_parent_checks_and_refetches_only_on_conflict",
            ),
            {t.key for t in covered},
        )
        self.assertIn(
            (
                "arkhe-provenance-mcp",
                "consolidated_billing",
                "meter_sync_worker_postgres_batches_updates_per_tenant_under_rls",
            ),
            {t.key for t in covered},
        )
        self.assertIn(
            (
                "arkhe-runtime",
                "async_dispatch_e2e",
                "postgres_concurrent_enqueue_and_work_status_e2e",
            ),
            {t.key for t in covered},
        )
        self.assertEqual(len(allowlisted), 9)
        self.assertIn(
            (
                "arkhe-spdx-prover",
                "lib",
                "zk_spdx_proving_and_verification_succeeds_without_disclosing_sbom",
            ),
            {t.key for t in allowlisted},
        )
        self.assertNotIn(
            (
                "arkhe-verify-core",
                "lib",
                "zk_spdx_proving_and_verification_succeeds_without_disclosing_sbom",
            ),
            gate.ALLOWLIST,
        )
        self.assertNotIn(
            (
                "arkhe-kernel",
                "authenticated_dispatch",
                "benchmark_sync_baseline_vs_async_worker",
            ),
            gate.ALLOWLIST,
        )
        self.assertNotIn(
            (
                "arkhe-runtime",
                "async_dispatch_e2e",
                "postgres_concurrent_enqueue_and_work_status_e2e",
            ),
            gate.ALLOWLIST,
        )
        self.assertEqual(
            {t.function for t in allowlisted},
            {
                "azure_generate_returns_text",
                "full_pipeline_real_llm_rejects_hallucination",
                "process_crash_child",
                "cg7_cross_process_uds_mcu_child_helper",
                "cross_process_kill_switch_child_helper",
                "tdx_hardware_e2e_confidential_spdx_admitted_by_kernel",
                "bench_16_writers_16_readers_solana_swap_gateway",
                "bench_concurrent_route_inference_and_chain_status",
                "zk_spdx_proving_and_verification_succeeds_without_disclosing_sbom",
            },
        )
        self.assertEqual(gate.main([]), 0)

    def test_fails_when_test_target_removed_from_workflow(self):
        workflow_text = gate.DEFAULT_CI_WORKFLOW.read_text(encoding="utf-8")
        # Drop pg_broker_postgres from ci.yml
        modified = "\n".join(
            line for line in workflow_text.splitlines() if "pg_broker_postgres" not in line
        )
        self.assertNotEqual(workflow_text, modified)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_workflow = Path(tmp) / "ci.yml"
            tmp_workflow.write_text(modified, encoding="utf-8")

            covered, allowlisted, uncovered, stale = gate.evaluate_inventory(
                workflow_path=tmp_workflow
            )
            self.assertEqual(stale, [])
            self.assertEqual(len(allowlisted), 9)
            self.assertGreaterEqual(len(covered), 41)
            self.assertEqual(
                [(t.package, t.target, t.function) for t in uncovered],
                [
                    (
                        "arkhe-runtime",
                        "pg_broker_postgres",
                        "multi_node_pg_broker_atomic_mandate_nonce_and_kill_switch",
                    ),
                    (
                        "arkhe-runtime",
                        "pg_broker_postgres",
                        "concurrent_insert_race_rejects_mismatched_mandate_or_nonce",
                    ),
                    (
                        "arkhe-runtime",
                        "pg_broker_postgres",
                        "crash_recovery_reconciles_or_escalates_uncertain_slots_with_monotonic_fence",
                    ),
                ],
            )
            self.assertEqual(gate.main(["--workflow", str(tmp_workflow)]), 1)

    def test_fails_when_async_dispatch_e2e_removed_from_workflow(self):
        workflow_text = gate.DEFAULT_CI_WORKFLOW.read_text(encoding="utf-8")
        modified = "\n".join(
            line for line in workflow_text.splitlines() if "async_dispatch_e2e" not in line
        )
        self.assertNotEqual(workflow_text, modified)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_workflow = Path(tmp) / "ci.yml"
            tmp_workflow.write_text(modified, encoding="utf-8")

            _, allowlisted, uncovered, stale = gate.evaluate_inventory(workflow_path=tmp_workflow)
            self.assertEqual(stale, [])
            self.assertEqual(len(allowlisted), 9)
            self.assertEqual(
                [(t.package, t.target, t.function) for t in uncovered],
                [
                    (
                        "arkhe-runtime",
                        "async_dispatch_e2e",
                        "postgres_concurrent_enqueue_and_work_status_e2e",
                    ),
                ],
            )
            self.assertEqual(gate.main(["--workflow", str(tmp_workflow)]), 1)

    def test_discovers_ignored_tests_in_packaging_core_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
            pkg_root = root / "packaging" / "core"
            crate_dir = pkg_root / "crates" / "arkhe-cloud-test"
            (crate_dir / "tests").mkdir(parents=True)
            (pkg_root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/arkhe-cloud-test"]\n',
                encoding="utf-8",
            )
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-cloud-test"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (crate_dir / "tests" / "rls.rs").write_text(
                '#[tokio::test]\n#[ignore = "needs postgres"]\nasync fn cloud_rls_test() {}\n',
                encoding="utf-8",
            )
            workflow = root / "ci.yml"
            workflow.write_text("jobs:\n  test:\n    steps: []\n", encoding="utf-8")

            _, _, uncovered, _ = gate.evaluate_inventory(
                repo_root=root,
                workflow_path=workflow,
                crates=None,
                allowlist={},
            )
            self.assertEqual(
                [(t.package, t.target, t.function) for t in uncovered],
                [("arkhe-cloud-test", "rls", "cloud_rls_test")],
            )

    def test_discovers_ignored_tests_in_prover_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
            prover_root = root / "prover"
            prover_root.mkdir()
            (prover_root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["../verification/crates/arkhe-spdx-prover"]\n',
                encoding="utf-8",
            )
            crate_dir = root / "verification" / "crates" / "arkhe-spdx-prover"
            (crate_dir / "src").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-spdx-prover"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (crate_dir / "src" / "lib.rs").write_text(
                '#[test]\n#[ignore = "compute-intensive"]\n'
                "fn zk_spdx_proving_and_verification_succeeds_without_disclosing_sbom() {}\n",
                encoding="utf-8",
            )
            workflow = root / "ci.yml"
            workflow.write_text("jobs:\n  test:\n    steps: []\n", encoding="utf-8")

            _, _, uncovered, _ = gate.evaluate_inventory(
                repo_root=root,
                workflow_path=workflow,
                crates=None,
                allowlist={},
            )
            self.assertEqual(
                [(t.package, t.target, t.function) for t in uncovered],
                [
                    (
                        "arkhe-spdx-prover",
                        "lib",
                        "zk_spdx_proving_and_verification_succeeds_without_disclosing_sbom",
                    )
                ],
            )
            self.assertEqual(
                uncovered[0].rel_path,
                "verification/crates/arkhe-spdx-prover/src/lib.rs",
            )

    def test_dynamically_discovers_unmapped_ignored_test_from_workspace_cargo_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["custom/arkhe-new-service"]\n',
                encoding="utf-8",
            )
            crate_dir = root / "custom" / "arkhe-new-service"
            (crate_dir / "tests").mkdir(parents=True)
            (crate_dir / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-new-service"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (crate_dir / "tests" / "pg_integration.rs").write_text(
                '#[tokio::test]\n#[ignore = "needs postgres"]\nasync fn unmapped_workspace_test() {}\n',
                encoding="utf-8",
            )
            workflow = root / "ci.yml"
            workflow.write_text("jobs:\n  test:\n    steps: []\n", encoding="utf-8")

            covered, allowlisted, uncovered, stale = gate.evaluate_inventory(
                repo_root=root,
                workflow_path=workflow,
                crates=None,
                allowlist={},
            )
            self.assertEqual(covered, [])
            self.assertEqual(allowlisted, [])
            self.assertEqual(stale, [])
            self.assertEqual(
                [(t.package, t.target, t.function) for t in uncovered],
                [("arkhe-new-service", "pg_integration", "unmapped_workspace_test")],
            )
            self.assertEqual(
                gate.main(["--repo-root", str(root), "--workflow", str(workflow)]),
                1,
            )

    def test_fails_when_non_allowlisted_test_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            test_file = root / "apps" / "arkhe-ask" / "tests" / "sample.rs"
            test_file.parent.mkdir(parents=True)
            test_file.write_text(
                '#[tokio::test]\n#[ignore = "needs db"]\nasync fn must_run_in_ci() {}\n',
                encoding="utf-8",
            )
            workflow = root / "ci.yml"
            workflow.write_text(
                "      - run: python scripts/record_gate.py g -- cargo test --locked -p arkhe-ask --test sample -- --ignored --skip must_run_in_ci\n",
                encoding="utf-8",
            )

            _, _, uncovered, _ = gate.evaluate_inventory(
                repo_root=root,
                workflow_path=workflow,
                crates={"arkhe-ask": Path("apps/arkhe-ask")},
                allowlist={},
            )
            self.assertEqual(
                [(t.package, t.target, t.function) for t in uncovered],
                [("arkhe-ask", "sample", "must_run_in_ci")],
            )

    def test_fails_when_new_ignored_test_has_no_ci_entry_or_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            test_file = root / "evidence" / "arkhe-wormgraph" / "tests" / "new_pg.rs"
            test_file.parent.mkdir(parents=True)
            test_file.write_text(
                "#[tokio::test]\n#[ignore]\nasync fn unguarded_postgres_test() {}\n",
                encoding="utf-8",
            )
            workflow = root / "ci.yml"
            workflow.write_text("jobs:\n  test:\n    steps: []\n", encoding="utf-8")

            _, _, uncovered, _ = gate.evaluate_inventory(
                repo_root=root,
                workflow_path=workflow,
                crates={"arkhe-wormgraph": Path("evidence/arkhe-wormgraph")},
                allowlist={},
            )
            self.assertEqual(len(uncovered), 1)
            self.assertEqual(uncovered[0].function, "unguarded_postgres_test")

    def test_discovers_ignored_tests_in_registered_independent_workspaces(self):
        import json

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
            (root / "config").mkdir()
            (root / "config" / "architecture.json").write_text(
                json.dumps({"independent_workspaces": [{"path": "packaging/core"}]}),
                encoding="utf-8",
            )
            indep = root / "packaging" / "core"
            (indep / "crates" / "billing" / "tests").mkdir(parents=True)
            (indep / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/billing"]\n',
                encoding="utf-8",
            )
            (indep / "crates" / "billing" / "Cargo.toml").write_text(
                '[package]\nname = "arkhe-billing-test"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (indep / "crates" / "billing" / "tests" / "rls.rs").write_text(
                '#[tokio::test]\n#[ignore = "needs postgres"]\nasync fn indep_rls_test() {}\n',
                encoding="utf-8",
            )
            workflow = root / "ci.yml"
            workflow.write_text("jobs:\n  test:\n    steps: []\n", encoding="utf-8")

            _, _, uncovered, _ = gate.evaluate_inventory(
                repo_root=root,
                workflow_path=workflow,
                crates=None,
                allowlist={},
            )
            self.assertEqual(
                [(t.package, t.target, t.function) for t in uncovered],
                [("arkhe-billing-test", "rls", "indep_rls_test")],
            )


if __name__ == "__main__":
    unittest.main()
