#!/usr/bin/env python3
"""Testes consumidores fail-closed para `scripts/static_audit.py` e alvo `make check-contracts`."""

from __future__ import annotations

import importlib
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent
STATIC_AUDIT_SCRIPT = SCRIPTS_DIR / "static_audit.py"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
PYTHON_MONOREPO_CI_PATH = REPO_ROOT / ".github" / "workflows" / "python-monorepo-ci.yml"

COGNITION_CRATES = (
    "arkhe-perception",
    "arkhe-rag",
    "arkhe-metacognition",
    "arkhe-world-model",
    "arkhe-learning",
    "arkhe-agent",
)


def _create_minimal_repo(root: Path, status_content: str) -> None:
    """Cria uma árvore mínima válida de repositório para testar `static_audit.py` isoladamente."""
    files = {
        "Cargo.toml": "[workspace]\nmembers = []\n",
        "kernel/arkhe-kernel/src/lib.rs": "// kernel\n",
        "kernel/arkhe-core/src/worker.rs": "pub struct WorkerExecutionRecord;\n",
        "evidence/arkhe-wormgraph/src/lib.rs": "pub trait EvidenceCommitter {}\n",
        "work/arkhe-work/src/lib.rs": "// work\n",
        "governance/arkhe-governance/src/lib.rs": "// governance\n",
        "docker-compose.yml": "services: {}\n",
        "docs/STATUS.md": status_content,
    }
    for crate in COGNITION_CRATES:
        files[f"cognition/{crate}/src/lib.rs"] = f"// {crate}\n"

    for rel_path, content in files.items():
        target = root / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


class TestStaticAudit(unittest.TestCase):
    """Valida a auditoria estática em pt-BR (ADR-021) e o alvo `make check-contracts`."""

    def test_static_audit_passes_on_repository_head(self) -> None:
        """Executa `scripts/static_audit.py` contra o repositório real e exige `returncode == 0`."""
        completed = subprocess.run(
            [sys.executable, str(STATIC_AUDIT_SCRIPT)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            completed.returncode,
            0,
            msg=(
                "scripts/static_audit.py falhou na raiz do repositório.\n"
                f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
            ),
        )
        self.assertIn("PASS status honesty", completed.stdout)
        self.assertNotIn("FAIL ", completed.stdout)

    def test_static_audit_fails_closed_without_honesty_marker(self) -> None:
        """Exige falha (`returncode == 1`) quando `docs/STATUS.md` omite marcador de não-demonstração."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            _create_minimal_repo(
                tmp_root,
                status_content="# Status\n\nTodos os componentes estão ativos.\n",
            )

            completed = subprocess.run(
                [sys.executable, str(STATIC_AUDIT_SCRIPT), "--root", str(tmp_root)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                completed.returncode,
                1,
                msg=(
                    "scripts/static_audit.py deveria falhar (exit 1) sem marcador de honestidade.\n"
                    f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
                ),
            )
            self.assertIn("FAIL status honesty", completed.stdout)
            self.assertIn("PASS workspace exists", completed.stdout)

            if str(SCRIPTS_DIR) not in sys.path:
                sys.path.insert(0, str(SCRIPTS_DIR))
            static_audit = importlib.import_module("static_audit")
            checks_without_marker = static_audit.run_audit(tmp_root)
            self.assertFalse(checks_without_marker["status honesty"])

            (tmp_root / "docs/STATUS.md").write_text(
                "# Status\n\n| Alegação de AGI | PENDENTE / NÃO DEMONSTRADA |\n",
                encoding="utf-8",
            )
            checks_with_marker = static_audit.run_audit(tmp_root)
            self.assertTrue(checks_with_marker["status honesty"])
            self.assertTrue(all(checks_with_marker.values()))

    def test_makefile_exposes_check_contracts_target(self) -> None:
        """Valida que `Makefile` expõe `check-contracts` invocando os 3 portões `--check-breaking`."""
        makefile_text = MAKEFILE_PATH.read_text(encoding="utf-8")

        self.assertRegex(
            makefile_text,
            r"(?m)^\.PHONY:.*\bcheck-contracts\b",
            msg="Makefile deve listar `check-contracts` em `.PHONY`.",
        )
        self.assertRegex(
            makefile_text,
            r"(?m)^BASE_REF\s*\?=\s*origin/main\s*$",
            msg="Makefile deve definir `BASE_REF ?= origin/main`.",
        )

        match = re.search(
            r"(?ms)^check-contracts:\s*\n((?:\t[^\n]*\n?)+)",
            makefile_text,
        )
        self.assertIsNotNone(match, msg="Alvo `check-contracts:` não encontrado no Makefile.")
        assert match is not None
        recipe = match.group(1)

        expected_invocations = (
            "contracts/agievm/scripts/export_abis.py --check-breaking",
            "contracts/agi-n1/scripts/export_abis.py --check-breaking",
            "scripts/verify_federation_contract.py --check-breaking",
        )
        for invocation in expected_invocations:
            self.assertIn(
                invocation,
                recipe,
                msg=f"Alvo `check-contracts` deve invocar `{invocation}`.",
            )

    def test_static_audit_fails_closed_on_unhardened_reqwest_client_builder(self) -> None:
        """Exige falha (`returncode == 1`) quando código de produção usa `reqwest::Client::builder()` sem `.dns_resolver(`."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            _create_minimal_repo(
                tmp_root,
                status_content="# Status\n\n| Alegação de AGI | PENDENTE / NÃO DEMONSTRADA |\n",
            )
            prod_file = tmp_root / "integration/demo/src/client.rs"
            prod_file.parent.mkdir(parents=True, exist_ok=True)
            prod_file.write_text(
                "pub fn bad() {\n"
                "    let _ = reqwest::Client::builder()\n"
                "        .redirect(reqwest::redirect::Policy::none())\n"
                "        .build();\n"
                "}\n",
                encoding="utf-8",
            )

            completed = subprocess.run(
                [sys.executable, str(STATIC_AUDIT_SCRIPT), "--root", str(tmp_root)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                completed.returncode,
                1,
                msg=(
                    "scripts/static_audit.py deveria falhar (exit 1) para reqwest::Client::builder() sem .dns_resolver(.\n"
                    f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
                ),
            )
            self.assertIn("FAIL hardened http egress clients", completed.stdout)
            self.assertIn("integration/demo/src/client.rs:2", completed.stdout)

            # Ao adicionar `.dns_resolver(...)` e `.no_proxy()`, a auditoria deve passar.
            prod_file.write_text(
                "pub fn good() {\n"
                "    let _ = reqwest::Client::builder()\n"
                "        .redirect(reqwest::redirect::Policy::none())\n"
                "        .no_proxy()\n"
                "        .dns_resolver(std::sync::Arc::new(SafeEgressResolver::new(false)))\n"
                "        .build();\n"
                "}\n",
                encoding="utf-8",
            )
            passed = subprocess.run(
                [sys.executable, str(STATIC_AUDIT_SCRIPT), "--root", str(tmp_root)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                passed.returncode,
                0,
                msg=f"Esperado sucesso com .dns_resolver(.\nstdout:\n{passed.stdout}\nstderr:\n{passed.stderr}",
            )
            self.assertIn("PASS hardened http egress clients", passed.stdout)

    def test_static_audit_ignores_test_only_reqwest_client_builder(self) -> None:
        """Permite `reqwest::Client::builder()` sem `.dns_resolver(` em `tests/` e blocos `#[cfg(test)]`."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            _create_minimal_repo(
                tmp_root,
                status_content="# Status\n\n| Alegação de AGI | PENDENTE / NÃO DEMONSTRADA |\n",
            )
            test_file = tmp_root / "integration/demo/tests/http_e2e.rs"
            test_file.parent.mkdir(parents=True, exist_ok=True)
            test_file.write_text(
                "fn helper() { let _ = reqwest::Client::builder().build(); }\n",
                encoding="utf-8",
            )
            unit_file = tmp_root / "integration/demo/src/lib.rs"
            unit_file.parent.mkdir(parents=True, exist_ok=True)
            unit_file.write_text(
                "pub fn prod() {}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn helper() { let _ = reqwest::Client::builder().build(); }\n"
                "}\n",
                encoding="utf-8",
            )
            if str(SCRIPTS_DIR) not in sys.path:
                sys.path.insert(0, str(SCRIPTS_DIR))
            static_audit = importlib.import_module("static_audit")
            self.assertEqual(static_audit.audit_unhardened_http_clients(tmp_root, frozenset()), [])

    def test_static_audit_flags_imported_client_builder_blocking_and_missing_no_proxy(
        self,
    ) -> None:
        """Falha fechado para `Client::builder()` importado, `reqwest::blocking::Client::builder()` e ausência de `.no_proxy()`."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            _create_minimal_repo(
                tmp_root,
                status_content="# Status\n\n| Alegação de AGI | PENDENTE / NÃO DEMONSTRADA |\n",
            )

            imported_file = tmp_root / "integration/demo/src/imported.rs"
            imported_file.parent.mkdir(parents=True, exist_ok=True)
            imported_file.write_text(
                "use reqwest::Client;\n"
                "pub fn bad_imported() {\n"
                "    let _ = Client::builder()\n"
                "        .redirect(reqwest::redirect::Policy::none())\n"
                "        .build();\n"
                "}\n",
                encoding="utf-8",
            )

            blocking_file = tmp_root / "integration/demo/src/blocking.rs"
            blocking_file.write_text(
                "pub fn bad_blocking() {\n"
                "    let _ = reqwest::blocking::Client::builder()\n"
                "        .redirect(reqwest::redirect::Policy::none())\n"
                "        .build();\n"
                "}\n",
                encoding="utf-8",
            )

            missing_no_proxy_file = tmp_root / "integration/demo/src/missing_no_proxy.rs"
            missing_no_proxy_file.write_text(
                "pub fn bad_missing_no_proxy() {\n"
                "    let _ = reqwest::Client::builder()\n"
                "        .redirect(reqwest::redirect::Policy::none())\n"
                "        .dns_resolver(std::sync::Arc::new(SafeEgressResolver::new(false)))\n"
                "        .build();\n"
                "}\n",
                encoding="utf-8",
            )

            non_reqwest_file = tmp_root / "integration/demo/src/other.rs"
            non_reqwest_file.write_text(
                "pub fn ok_other_client() {\n    let _ = Client::builder().build();\n}\n",
                encoding="utf-8",
            )

            if str(SCRIPTS_DIR) not in sys.path:
                sys.path.insert(0, str(SCRIPTS_DIR))
            static_audit = importlib.import_module("static_audit")
            violations = static_audit.audit_unhardened_http_clients(tmp_root, frozenset())
            self.assertEqual(
                violations,
                [
                    "integration/demo/src/blocking.rs:2",
                    "integration/demo/src/imported.rs:3",
                    "integration/demo/src/missing_no_proxy.rs:2",
                ],
            )

            # Ao endurecer com `.no_proxy()` e `.dns_resolver(...)`, todas as violações desaparecem.
            imported_file.write_text(
                "use reqwest::Client;\n"
                "pub fn ok_imported() {\n"
                "    let _ = Client::builder()\n"
                "        .no_proxy()\n"
                "        .dns_resolver(std::sync::Arc::new(SafeEgressResolver::new(false)))\n"
                "        .build();\n"
                "}\n",
                encoding="utf-8",
            )
            blocking_file.write_text(
                "pub fn ok_blocking() {\n"
                "    let _ = reqwest::blocking::Client::builder()\n"
                "        .no_proxy()\n"
                "        .dns_resolver(std::sync::Arc::new(SafeEgressResolver::new(false)))\n"
                "        .build();\n"
                "}\n",
                encoding="utf-8",
            )
            missing_no_proxy_file.write_text(
                "pub fn ok_with_no_proxy() {\n"
                "    let _ = reqwest::Client::builder()\n"
                "        .no_proxy()\n"
                "        .dns_resolver(std::sync::Arc::new(SafeEgressResolver::new(false)))\n"
                "        .build();\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(static_audit.audit_unhardened_http_clients(tmp_root, frozenset()), [])

    def test_static_audit_allowlist_forbids_migrated_production_crates(self) -> None:
        """Os clientes migrados e o construtor central nunca podem constar na allowlist legada."""
        if str(SCRIPTS_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPTS_DIR))
        static_audit = importlib.import_module("static_audit")
        forbidden_in_allowlist = (
            "kernel/arkhe-core/src/egress.rs",
            "apps/arkhe-custody/src/service.rs",
            "integrations/arkhe-anchor-gateway/src/witness.rs",
            "integrations/arkhe-bugbounty/src/mcp.rs",
            "integrations/arkhe-ollama/src/lib.rs",
            "integrations/arkhe-ollama/src/providers.rs",
            "integrations/arkhe-ritual/src/anchor_gateway.rs",
            "integrations/arkhe-p2p/src/transport.rs",
            "integrations/superapp-pilot/src/lib.rs",
            "orchestration/arkhe-runtime-client/src/http_egress.rs",
            "orchestration/arkhe-runtime-client/src/lib.rs",
            "orchestration/arkhe-runtime/src/evm_governance_hub.rs",
            "orchestration/arkhe-runtime/src/solana_swap_upstream.rs",
            "orchestration/arkhe-runtime/evm-governance-hub/src/lib.rs",
            "packaging/core/crates/arkhe-provenance-mcp/src/billing_stripe.rs",
            "packaging/core/crates/arkhe-provenance-mcp/src/meter_worker.rs",
            "verification/crates/arkhe-license-issuer/src/main.rs",
        )
        for rel in forbidden_in_allowlist:
            self.assertNotIn(rel, static_audit.LEGACY_UNMIGRATED_HTTP_CLIENT_ALLOWLIST)

    def test_static_audit_flags_meter_worker_without_no_proxy(self) -> None:
        """Falha o gate estático se `meter_worker.rs` construir `reqwest::Client::builder()` sem `.no_proxy()`."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            _create_minimal_repo(
                tmp_root,
                status_content="# Status\n\n| Alegação de AGI | PENDENTE / NÃO DEMONSTRADA |\n",
            )
            meter_worker = (
                tmp_root / "packaging/core/crates/arkhe-provenance-mcp/src/meter_worker.rs"
            )
            meter_worker.parent.mkdir(parents=True, exist_ok=True)
            meter_worker.write_text(
                "pub fn deliver_without_no_proxy() {\n"
                "    let _ = reqwest::Client::builder()\n"
                "        .redirect(reqwest::redirect::Policy::none())\n"
                "        .dns_resolver(std::sync::Arc::new(SafeEgressResolver::new(false)))\n"
                "        .build();\n"
                "}\n",
                encoding="utf-8",
            )

            if str(SCRIPTS_DIR) not in sys.path:
                sys.path.insert(0, str(SCRIPTS_DIR))
            static_audit = importlib.import_module("static_audit")
            self.assertEqual(
                static_audit.audit_unhardened_http_clients(tmp_root),
                ["packaging/core/crates/arkhe-provenance-mcp/src/meter_worker.rs:2"],
            )

    def test_static_audit_fails_closed_on_direct_pg_connections_in_src(self) -> None:
        """Falha fechado quando `src/` fora de `arkhe-sql` usa `PgPool::connect` ou `PgConnectOptions::from_str`."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            _create_minimal_repo(
                tmp_root,
                status_content="# Status\n\n| Alegação de AGI | PENDENTE / NÃO DEMONSTRADA |\n",
            )
            bad_file = tmp_root / "state/demo-state/src/journal.rs"
            bad_file.parent.mkdir(parents=True, exist_ok=True)
            bad_file.write_text(
                "pub async fn bad_connect(url: &str) {\n"
                "    let _ = sqlx::PgPool::connect(url).await;\n"
                "    let _ = sqlx::postgres::PgConnectOptions::from_str(url);\n"
                "    let _ = url.parse::<PgConnectOptions>();\n"
                "    let _ = PgPoolOptions::new().max_connections(2).connect(url).await;\n"
                "}\n",
                encoding="utf-8",
            )

            completed = subprocess.run(
                [sys.executable, str(STATIC_AUDIT_SCRIPT), "--root", str(tmp_root)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                completed.returncode,
                1,
                msg=(
                    "scripts/static_audit.py deveria falhar (exit 1) para conexões PG diretas fora de arkhe-sql.\n"
                    f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}"
                ),
            )
            self.assertIn("FAIL centralized sqlx pg connections", completed.stdout)
            self.assertIn("state/demo-state/src/journal.rs:2 (PgPool::connect)", completed.stdout)
            self.assertIn(
                "state/demo-state/src/journal.rs:3 (PgConnectOptions::from_str)", completed.stdout
            )
            self.assertIn(
                "state/demo-state/src/journal.rs:4 (parse::<PgConnectOptions>)", completed.stdout
            )
            self.assertIn(
                "state/demo-state/src/journal.rs:5 (PgPoolOptions::new().connect)", completed.stdout
            )

            # Ao delegar para `arkhe_sql::pool::PgPoolConfig`, a auditoria deve passar.
            bad_file.write_text(
                "pub async fn good_connect(url: &str) {\n"
                "    let _ = arkhe_sql::pool::PgPoolConfig::from_env(2).connect(url).await;\n"
                "}\n",
                encoding="utf-8",
            )
            passed = subprocess.run(
                [sys.executable, str(STATIC_AUDIT_SCRIPT), "--root", str(tmp_root)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                passed.returncode,
                0,
                msg=f"Esperado sucesso ao delegar para arkhe_sql::pool.\nstdout:\n{passed.stdout}\nstderr:\n{passed.stderr}",
            )
            self.assertIn("PASS centralized sqlx pg connections", passed.stdout)

    def test_static_audit_allows_direct_pg_connections_in_arkhe_sql_tests_and_comments(
        self,
    ) -> None:
        """Permite `PgConnectOptions::from_str` em `arkhe-sql/src/`, em `tests/`, em `#[cfg(test)]` e em comentários."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            _create_minimal_repo(
                tmp_root,
                status_content="# Status\n\n| Alegação de AGI | PENDENTE / NÃO DEMONSTRADA |\n",
            )
            arkhe_sql_file = tmp_root / "storage/sql/crates/arkhe-sql/src/pool.rs"
            arkhe_sql_file.parent.mkdir(parents=True, exist_ok=True)
            arkhe_sql_file.write_text(
                "pub fn central(url: &str) {\n    let _ = PgConnectOptions::from_str(url);\n}\n",
                encoding="utf-8",
            )
            arkhe_sql_pool_file = tmp_root / "storage/sql/crates/arkhe-sql-pool/src/lib.rs"
            arkhe_sql_pool_file.parent.mkdir(parents=True, exist_ok=True)
            arkhe_sql_pool_file.write_text(
                "pub fn central_pool(url: &str) {\n    let _ = PgConnectOptions::from_str(url);\n}\n",
                encoding="utf-8",
            )
            integration_test = tmp_root / "state/demo-state/tests/postgres_resume.rs"
            integration_test.parent.mkdir(parents=True, exist_ok=True)
            integration_test.write_text(
                "async fn it(url: &str) { let _ = PgPool::connect(url).await; }\n",
                encoding="utf-8",
            )
            unit_and_comment = tmp_root / "state/demo-state/src/lib.rs"
            unit_and_comment.parent.mkdir(parents=True, exist_ok=True)
            unit_and_comment.write_text(
                "/// Nunca use PgPool::connect(url) ou PgConnectOptions::from_str(url) diretamente.\n"
                "pub fn prod() {}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    async fn helper(url: &str) { let _ = PgPool::connect(url).await; }\n"
                "}\n",
                encoding="utf-8",
            )
            if str(SCRIPTS_DIR) not in sys.path:
                sys.path.insert(0, str(SCRIPTS_DIR))
            static_audit = importlib.import_module("static_audit")
            self.assertEqual(static_audit.audit_direct_pg_connections(tmp_root, frozenset()), [])

    def test_static_audit_pg_allowlist_forbids_migrated_production_crates(self) -> None:
        """Crates de produção migrados nunca podem entrar na allowlist de conexão PG direta."""
        if str(SCRIPTS_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPTS_DIR))
        static_audit = importlib.import_module("static_audit")
        forbidden_in_allowlist = (
            "state/arkhe-state/src/journal.rs",
            "apps/arkhe-ask/src/events_pool_config.rs",
            "storage/sql/crates/arkhe-sql-migrate/src/main.rs",
            "evidence/arkhe-wormgraph/src/postgres.rs",
            "integrations/arkhe-bugbounty/src/postgres.rs",
            "orchestration/arkhe-broker-daemon/src/queue.rs",
            "orchestration/arkhe-runtime/src/pg_broker.rs",
        )
        for rel in forbidden_in_allowlist:
            self.assertNotIn(rel, static_audit.DIRECT_PG_CONNECTION_ALLOWLIST)

    def test_python_monorepo_ci_covers_ledger_v0617_python_o_without_duplicate_platform_j_job(
        self,
    ) -> None:
        """Exige que `python-monorepo-ci.yml` execute as 3 suítes LedgerV0616/G9/K1–K24 sob `python -O`
        e NÃO duplique o job `ledger-v0617-platform-j-matrix` (fonte única: `aaca-v0617-platform-matrix.yml`).
        """
        if str(SCRIPTS_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPTS_DIR))
        workflow_audit = importlib.import_module("check_workflow_permissions")

        raw_yaml = PYTHON_MONOREPO_CI_PATH.read_text(encoding="utf-8")
        workflow = workflow_audit.load_yaml_document(raw_yaml)
        self.assertIsInstance(workflow, dict)
        jobs = workflow.get("jobs", {})
        self.assertIsInstance(jobs, dict)

        # 1. Job Linux (`uv-workspace-and-native`) deve executar as 3 suítes sob `python -O -m pytest`.
        uv_job = jobs.get("uv-workspace-and-native")
        self.assertIsInstance(
            uv_job,
            dict,
            msg="Job `uv-workspace-and-native` não encontrado em python-monorepo-ci.yml.",
        )
        uv_steps = uv_job.get("steps", [])
        self.assertIsInstance(uv_steps, list)

        required_python_o_suites = (
            "cognition/arkhe-runtime/tests/test_ledger_v0616.py",
            "cognition/arkhe-runtime/tests/test_ledger_v0617_homologation_matrix.py",
            "cognition/arkhe-runtime/tests/test_ledger_v0617_benchmarks_k_and_platform_j.py",
        )
        python_o_runs = [
            str(step.get("run", ""))
            for step in uv_steps
            if isinstance(step, dict) and "python -O -m pytest" in str(step.get("run", ""))
        ]
        self.assertTrue(
            python_o_runs,
            msg="Nenhum passo `python -O -m pytest` encontrado em `uv-workspace-and-native`.",
        )
        for suite_path in required_python_o_suites:
            matched = any(
                re.search(
                    rf"python\s+-O\s+-m\s+pytest\b[\s\S]*?{re.escape(suite_path)}",
                    run_block,
                )
                is not None
                for run_block in python_o_runs
            )
            self.assertTrue(
                matched,
                msg=(
                    f"Suíte `{suite_path}` deve ser executada sob `python -O -m pytest` "
                    "no job `uv-workspace-and-native` de `.github/workflows/python-monorepo-ci.yml`."
                ),
            )

        # 2. Proíbe duplicação do job da Matriz J em `python-monorepo-ci.yml` (fonte única: aaca-v0617-platform-matrix.yml).
        self.assertNotIn(
            "ledger-v0617-platform-j-matrix",
            jobs,
            msg=(
                "Job duplicado `ledger-v0617-platform-j-matrix` não deve existir em "
                "`.github/workflows/python-monorepo-ci.yml`; use `.github/workflows/aaca-v0617-platform-matrix.yml`."
            ),
        )
        duplicate_matrix_j_jobs = [
            job_id
            for job_id, job_cfg in jobs.items()
            if isinstance(job_cfg, dict)
            and any(
                "benchmarks_and_platform_j" in str(step.get("run", ""))
                for step in job_cfg.get("steps", [])
                if isinstance(step, dict)
            )
        ]
        self.assertEqual(
            duplicate_matrix_j_jobs,
            [],
            msg=(
                "`.github/workflows/python-monorepo-ci.yml` não deve conter jobs executando "
                f"`benchmarks_and_platform_j` (encontrados: {duplicate_matrix_j_jobs!r}). "
                "A fonte única da Matriz J é `.github/workflows/aaca-v0617-platform-matrix.yml`."
            ),
        )


class TestAacaV0617PlatformMatrixWorkflowContract(unittest.TestCase):
    """Testes consumidores fail-closed para o workflow AACA v0.6.17 multiplataforma e CI `-O`."""

    WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "aaca-v0617-platform-matrix.yml"
    PYTHON_CI_PATH = REPO_ROOT / ".github" / "workflows" / "python-monorepo-ci.yml"
    SHA40_USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^@\s]+)@([0-9a-f]{40})(?:\s+#.*)?$")
    ANY_USES_RE = re.compile(r"^\s*-?\s*uses:\s*(\S+)")

    def test_aaca_v0617_platform_matrix_workflow_contract(self) -> None:
        """Valida SHA-40, `python -O`, `--commit-sha`, ausência de `--fs-override`, 4 plataformas e `homologation.py`."""
        self.assertTrue(
            self.WORKFLOW_PATH.is_file(),
            msg=f"Workflow obrigatório ausente: {self.WORKFLOW_PATH}",
        )
        content = self.WORKFLOW_PATH.read_text(encoding="utf-8")

        # 1. Gatilhos obrigatórios: workflow_dispatch, schedule diário e push/pull_request em ledger_v0616/**
        for required_trigger in (
            "workflow_dispatch:",
            "schedule:",
            "cron:",
            "push:",
            "pull_request:",
            "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/**",
        ):
            self.assertIn(
                required_trigger,
                content,
                msg=f"Workflow AACA v0.6.17 deve declarar `{required_trigger}`.",
            )

        # 2. Privilégio mínimo: contents: read, sem permissões de escrita
        self.assertRegex(
            content,
            r"(?ms)^permissions:\s*\n\s+contents:\s*read\b",
            msg="Workflow AACA v0.6.17 deve declarar `permissions: contents: read`.",
        )
        self.assertNotRegex(
            content,
            r"(?m)^\s*[a-z-]+:\s*write\b",
            msg="Workflow AACA v0.6.17 não deve solicitar permissões `: write`.",
        )

        # 3. Todas as GitHub Actions externas fixadas em SHA-40
        external_uses: list[str] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            match = self.ANY_USES_RE.match(line)
            if not match:
                continue
            ref = match.group(1)
            if ref.startswith("./"):
                continue
            external_uses.append(ref)
            self.assertRegex(
                line,
                self.SHA40_USES_RE,
                msg=f"Linha {lineno} usa Action externa sem pin SHA-40: {line!r}",
            )
        self.assertGreaterEqual(
            len(external_uses),
            4,
            msg="Workflow AACA v0.6.17 deve fixar checkout, setup-python, upload-artifact e download-artifact em SHA-40.",
        )

        # 4. Execução sob python -O / python3 -O com --commit-sha ${{ github.sha }} e sem --fs-override
        self.assertRegex(
            content,
            r"python3?\s+-O\s+-m\s+arkhe_runtime\.ledger_v0616\.benchmarks_and_platform_j\b",
            msg="Workflow deve executar benchmarks_and_platform_j sob `python -O` / `python3 -O`.",
        )
        self.assertRegex(
            content,
            r"--commit-sha\s+\"?\$\{\{\s*github\.sha\s*\}\}\"?",
            msg="Workflow deve passar `--commit-sha ${{ github.sha }}`.",
        )
        self.assertNotIn(
            "--fs-override",
            content,
            msg="Workflow nunca deve usar `--fs-override` para promoção G9.",
        )

        # 5. Cobertura real das 4 plataformas (linux_ext4, linux_xfs, macos_apfs, windows_ntfs)
        for platform_id in ("linux_ext4", "linux_xfs", "macos_apfs", "windows_ntfs"):
            self.assertIn(
                platform_id,
                content,
                msg=f"Workflow deve cobrir explicitamente a plataforma `{platform_id}`.",
            )
        for required_job_and_runner in (
            r"(?ms)^\s{2}linux-ext4:\s*\n(?:[^\n]*\n)*?\s{4}runs-on:\s*ubuntu-latest\b",
            r"(?ms)^\s{2}linux-xfs:\s*\n(?:[^\n]*\n)*?\s{4}runs-on:\s*ubuntu-latest\b",
            r"(?ms)^\s{2}macos-apfs:\s*\n(?:[^\n]*\n)*?\s{4}runs-on:\s*macos-latest\b",
            r"(?ms)^\s{2}windows-ntfs:\s*\n(?:[^\n]*\n)*?\s{4}runs-on:\s*windows-latest\b",
            r"(?ms)^\s{2}consolidate:\s*\n(?:[^\n]*\n)*?\s{4}needs:\s*\[.*linux-ext4.*linux-xfs.*macos-apfs.*windows-ntfs.*\]",
        ):
            self.assertRegex(
                content,
                required_job_and_runner,
                msg=f"Estrutura de job/runner ausente no workflow: {required_job_and_runner}",
            )

        self.assertIn(
            "--mode all",
            content,
            msg="Job `linux-ext4` deve executar `--mode all` (K1–K24 + J1–J12).",
        )
        self.assertIn(
            "--mode platform-j",
            content,
            msg="Jobs `linux-xfs`, `macos-apfs` e `windows-ntfs` devem executar `--mode platform-j`.",
        )
        self.assertIn(
            "mkfs.xfs",
            content,
            msg="Job `linux-xfs` deve formatar imagem loopback real com `mkfs.xfs`.",
        )
        self.assertRegex(
            content,
            r"mount\s+-o\s+loop\b",
            msg="Job `linux-xfs` deve montar a imagem loopback XFS real com `mount -o loop`.",
        )

        # 6. Assinatura efêmera + exportação de trust store nos 4 jobs e verificação via --trust-store no consolidate
        if str(SCRIPTS_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPTS_DIR))
        workflow_audit = importlib.import_module("check_workflow_permissions")
        parsed_workflow = workflow_audit.load_yaml_document(content)
        self.assertIsInstance(parsed_workflow, dict)
        parsed_jobs = parsed_workflow.get("jobs", {})
        self.assertIsInstance(parsed_jobs, dict)

        for plat_job_id in ("linux-ext4", "linux-xfs", "macos-apfs", "windows-ntfs"):
            job_cfg = parsed_jobs.get(plat_job_id)
            self.assertIsInstance(
                job_cfg,
                dict,
                msg=f"Job `{plat_job_id}` ausente em aaca-v0617-platform-matrix.yml.",
            )
            probe_runs = [
                str(step.get("run", ""))
                for step in job_cfg.get("steps", [])
                if isinstance(step, dict)
                and "benchmarks_and_platform_j" in str(step.get("run", ""))
            ]
            self.assertTrue(
                probe_runs,
                msg=f"Job `{plat_job_id}` deve executar `benchmarks_and_platform_j`.",
            )
            self.assertIn(
                "--sign-ephemeral",
                probe_runs[0],
                msg=f"Job `{plat_job_id}` deve assinar a atestação de plataforma com `--sign-ephemeral`.",
            )
            self.assertIn(
                "--emit-trust-store-entry",
                probe_runs[0],
                msg=(
                    f"Job `{plat_job_id}` deve exportar a chave pública de atestação com "
                    "`--emit-trust-store-entry`."
                ),
            )

        consolidate_job = parsed_jobs.get("consolidate")
        self.assertIsInstance(
            consolidate_job,
            dict,
            msg="Job `consolidate` ausente em aaca-v0617-platform-matrix.yml.",
        )
        homologation_runs = [
            str(step.get("run", ""))
            for step in consolidate_job.get("steps", [])
            if isinstance(step, dict)
            and "arkhe_runtime.ledger_v0616.homologation" in str(step.get("run", ""))
        ]
        self.assertTrue(
            homologation_runs,
            msg="Job `consolidate` deve executar `arkhe_runtime.ledger_v0616.homologation`.",
        )
        for plat_id in ("linux_ext4", "linux_xfs", "macos_apfs", "windows_ntfs"):
            self.assertRegex(
                homologation_runs[0],
                rf"--trust-store\s+[^\n]*{re.escape(plat_id)}/platform_j_trust_store_entry\.json",
                msg=(
                    f"Job `consolidate` deve passar `--trust-store` para `{plat_id}` "
                    "ao invocar `homologation.py`."
                ),
            )

        # 7. Consolidação via homologation.py sob python -O com verificação de MANIFEST.sha256 e rótulo CI-only
        self.assertRegex(
            content,
            r"python3?\s+-O\s+-m\s+arkhe_runtime\.ledger_v0616\.homologation\b",
            msg="Job `consolidate` deve consolidar artefatos via `homologation.py` sob `python -O`.",
        )
        self.assertIn(
            "MANIFEST.sha256",
            content,
            msg="Workflow deve verificar `MANIFEST.sha256` na consolidação.",
        )
        self.assertIn(
            "verify_v0617_sha256_manifest",
            content,
            msg="Job `consolidate` deve executar verificação bijetiva de `MANIFEST.sha256`.",
        )
        for guard_marker in ("G12", "G2", "G10", "NOT_DEMONSTRATED"):
            self.assertIn(
                guard_marker,
                content,
                msg=(
                    "Job `consolidate` deve manter rotulagem explícita de evidência de CI "
                    f"(marcador ausente: `{guard_marker}`)."
                ),
            )

    def test_python_monorepo_ci_runs_ledger_v0616_and_v0617_under_python_optimize(self) -> None:
        """Valida que `python-monorepo-ci.yml` executa os 3 testes LedgerV0616/G9/K1–K24 sob `python -O`."""
        self.assertTrue(
            self.PYTHON_CI_PATH.is_file(),
            msg=f"Workflow ausente: {self.PYTHON_CI_PATH}",
        )
        ci_text = self.PYTHON_CI_PATH.read_text(encoding="utf-8")

        # Captura todos os comandos `python -O -m pytest ...` (incluindo continuações com `\`)
        optimize_pytest_blocks = re.findall(
            r"python3?\s+-O\s+-m\s+pytest(?:[^\n]*\\\n)*[^\n]*",
            ci_text,
        )
        self.assertTrue(
            optimize_pytest_blocks,
            msg="Esperado ao menos um bloco `python -O -m pytest` em python-monorepo-ci.yml.",
        )
        combined_blocks = "\n".join(optimize_pytest_blocks)

        for test_file in (
            "cognition/arkhe-runtime/tests/test_ledger_v0616.py",
            "cognition/arkhe-runtime/tests/test_ledger_v0617_homologation_matrix.py",
            "cognition/arkhe-runtime/tests/test_ledger_v0617_benchmarks_k_and_platform_j.py",
        ):
            self.assertIn(
                test_file,
                combined_blocks,
                msg=(
                    f"`python-monorepo-ci.yml` deve executar `{test_file}` "
                    "sob `python -O -m pytest`."
                ),
            )


if __name__ == "__main__":
    unittest.main()
