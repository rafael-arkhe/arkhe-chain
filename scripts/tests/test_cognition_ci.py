import ast
import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cognition_ci as ci

COGNITION_SCRIPTS_FOR_STRICT_JSON_AST_GUARD: tuple[str, ...] = (
    "scripts/cognition_ci.py",
    "scripts/cognition_conformance.py",
    "scripts/cognitive_pilot.py",
)


def _find_unsafe_json_calls(source: str, filename: str) -> list[str]:
    """Inspeciona AST Python e sinaliza chamadas nuas a `json.load`/`json.loads` e `json.dump`/`json.dumps` sem `allow_nan=False`."""
    tree = ast.parse(source, filename=filename)
    json_module_aliases: set[str] = set()
    json_load_fn_aliases: set[str] = set()
    json_dump_fn_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                if alias.name in ("load", "loads"):
                    json_load_fn_aliases.add(alias.asname or alias.name)
                elif alias.name in ("dump", "dumps"):
                    json_dump_fn_aliases.add(alias.asname or alias.name)

    def _has_allow_nan_false(call: ast.Call) -> bool:
        return any(
            kw.arg == "allow_nan" and isinstance(kw.value, ast.Constant) and kw.value.value is False
            for kw in call.keywords
        )

    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
        ):
            if node.func.attr in ("load", "loads"):
                violations.append(f"{filename}:{node.lineno}:bare-json-{node.func.attr}")
            elif node.func.attr in ("dump", "dumps") and not _has_allow_nan_false(node):
                violations.append(f"{filename}:{node.lineno}:missing-allow-nan-false")
        elif isinstance(node.func, ast.Name):
            if node.func.id in json_load_fn_aliases:
                violations.append(f"{filename}:{node.lineno}:bare-json-load")
            elif node.func.id in json_dump_fn_aliases and not _has_allow_nan_false(node):
                violations.append(f"{filename}:{node.lineno}:missing-allow-nan-false")
    return violations


class CognitionEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.inputs = self.base / "inputs"
        self.inputs.mkdir()
        self.context = {
            "GITHUB_REPOSITORY": "example/arkhe",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_RUN_ID": "123",
            "GITHUB_RUN_ATTEMPT": "1",
        }
        for gate in ci.GATES:
            self.create_gate(gate)

    def create_gate(self, gate):
        folder = self.inputs / gate
        folder.mkdir()
        spec = (ci.ROOT / ci.SPEC).read_bytes()
        (folder / "COGNITION-SDK.md").write_bytes(spec)
        (folder / "RESULTS.md").write_text("test report\n")
        spec_hash = hashlib.sha256(spec).hexdigest()
        ci.write_json(
            folder / "receipt.json",
            {
                "gate": gate,
                "exit_code": 0,
                "context": self.context,
                "execution": "github-actions",
                "specification_before_sha256": spec_hash,
                "specification_after_sha256": spec_hash,
            },
        )
        attempts = []
        for index, (name, command) in enumerate(ci.GATES[gate]):
            log = f"{index}-{name}.log"
            inventory = f"{index}-{name}.inputs.json"
            (folder / log).write_text("PASS\n")
            inputs = {"test.rs": "a" * 64}
            ci.write_json(folder / inventory, inputs)
            encoded = json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode()
            identity = hashlib.sha256(encoded).hexdigest()
            attempts.append(
                {
                    "gate": name,
                    "command": [sys.executable, *command],
                    "exit_code": 0,
                    "status": "PASS",
                    "source_changed_during_execution": False,
                    "source_before_sha256": identity,
                    "source_after_sha256": identity,
                    "log": log,
                    "log_sha256": ci.digest(folder / log),
                    "inputs": inventory,
                }
            )
        ci.write_json(folder / "results.json", {"context": self.context, "attempts": attempts})

    def update(self, filename, mutate):
        path = self.inputs / "conformance" / filename
        value = json.loads(path.read_text())
        mutate(value)
        ci.write_json(path, value)

    def collect(self, jobs=None):
        output = self.base / "bundle"
        with contextlib.redirect_stdout(io.StringIO()):
            code = ci.bundle(self.inputs, output, self.context, jobs)
        report = json.loads((output / "results.json").read_text())
        return code, report, output

    def test_valid_bundle_hashes_every_file(self):
        code, report, output = self.collect({"gates": {"result": "success"}})
        self.assertEqual(code, 0)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["signature"], "not-generated-by-this-script")
        for line in (output / "SHA256SUMS").read_text().splitlines():
            expected, name = line.split("  ", 1)
            self.assertEqual(ci.digest(output / name), expected)
        self.assertIn("results.json", (output / "SHA256SUMS").read_text())
        self.assertIn("COGNITION-SDK.md", (output / "SHA256SUMS").read_text())

    def test_tampered_log_rejected(self):
        (self.inputs / "conformance/0-cognition.log").write_text("forged PASS")
        self.assertEqual(self.collect()[0], 1)

    def test_tampered_inventory_rejected(self):
        (self.inputs / "conformance/0-cognition.inputs.json").write_text("{}")
        self.assertEqual(self.collect()[0], 1)

    def test_missing_receipt_rejected(self):
        (self.inputs / "conformance/receipt.json").unlink()
        self.assertEqual(self.collect()[0], 1)

    def test_failed_attempt_rejected(self):
        self.update("results.json", lambda d: d["attempts"][0].update(exit_code=1, status="FAIL"))
        self.assertEqual(self.collect()[0], 1)

    def test_source_change_rejected(self):
        self.update(
            "results.json", lambda d: d["attempts"][0].update(source_changed_during_execution=True)
        )
        self.assertEqual(self.collect()[0], 1)

    def test_mismatched_run_rejected(self):
        self.update("receipt.json", lambda d: d["context"].update(GITHUB_RUN_ATTEMPT="2"))
        self.assertEqual(self.collect()[0], 1)

    def test_failed_upstream_job_rejected(self):
        self.assertEqual(self.collect({"gates": {"result": "failure"}})[0], 1)

    def test_path_traversal_rejected(self):
        self.update("results.json", lambda d: d["attempts"][0].update(log="../outside.log"))
        self.assertEqual(self.collect()[0], 1)

    def test_changed_specification_rejected(self):
        (self.inputs / "conformance/COGNITION-SDK.md").write_text("changed")
        self.assertEqual(self.collect()[0], 1)

    def test_validate_gate_rejects_duplicate_input_key(self):
        folder = self.inputs / "conformance"
        spec_hash = ci.digest(ci.ROOT / ci.SPEC)
        forged_inputs = f'{{"test.rs": "{"b" * 64}", "test.rs": "{"a" * 64}"}}\n'
        (folder / "0-cognition.inputs.json").write_text(forged_inputs, encoding="utf-8")
        with self.assertRaises(ValueError):
            ci.validate_gate(folder, "conformance", self.context, spec_hash)
        self.assertEqual(self.collect()[0], 1)

    def test_validate_gate_rejects_nan_in_results(self):
        folder = self.inputs / "conformance"
        spec_hash = ci.digest(ci.ROOT / ci.SPEC)
        results_path = folder / "results.json"
        original_text = results_path.read_text(encoding="utf-8")
        for token in ("NaN", "Infinity"):
            forged_results = original_text.replace(
                '"exit_code": 0,',
                f'"exit_code": 0,\n      "score": {token},',
                1,
            )
            results_path.write_text(forged_results, encoding="utf-8")
            with self.assertRaises(ValueError):
                ci.validate_gate(folder, "conformance", self.context, spec_hash)
        self.assertEqual(self.collect()[0], 1)

    def test_dump_json_rejects_nan(self):
        target = self.base / "non_finite.json"
        for bad_value in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                ci.write_json(target, {"score": bad_value})

    def test_main_bundle_rejects_duplicate_or_nan_job_results(self):
        payloads = (
            '{"gates": {"result": "failure"}, "gates": {"result": "success"}}',
            '{"gates": {"result": "success", "score": NaN}}',
        )
        for idx, raw_jobs in enumerate(payloads):
            output = self.base / f"bundle-cli-{idx}"
            env = {**self.context, "ARKHE_JOB_RESULTS": raw_jobs}
            with (
                mock.patch.dict(os.environ, env, clear=False),
                mock.patch.object(
                    sys,
                    "argv",
                    [
                        "cognition_ci.py",
                        "bundle",
                        "--inputs",
                        str(self.inputs),
                        "--output",
                        str(output),
                    ],
                ),
            ):
                with self.assertRaises(ValueError):
                    ci.main()

    def test_ci_workflow_cognition_gates_uses_uv_sync_and_venv_for_conformance(self):
        workflow_text = (ci.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        marker = "\n  cognition-gates:\n"
        start = workflow_text.find(marker)
        self.assertNotEqual(start, -1, "cognition-gates job not found in .github/workflows/ci.yml")
        next_job = workflow_text.find("\n  cognition-evidence:\n", start + len(marker))
        self.assertNotEqual(next_job, -1, "cognition-evidence job not found after cognition-gates")
        job_block = workflow_text[start:next_job]

        self.assertIn("matrix.gate == 'conformance'", job_block)
        self.assertIn("~/.cache/uv", job_block)
        sync_pos = job_block.find("uv sync --frozen")
        self.assertNotEqual(
            sync_pos, -1, "cognition-gates must run `uv sync --frozen` for conformance"
        )
        run_pos = job_block.find("uv run --frozen --no-sync python scripts/cognition_ci.py gate")
        self.assertNotEqual(
            run_pos,
            -1,
            "cognition-gates must invoke `uv run --frozen --no-sync python scripts/cognition_ci.py gate`",
        )
        self.assertLess(
            sync_pos,
            run_pos,
            "`uv sync --frozen` must execute before `uv run --frozen --no-sync python`",
        )

    def test_cognition_conformance_runs_feedback_ablation_suite(self):
        conformance_text = (ci.ROOT / "scripts/cognition_conformance.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("work/arc-agi-3", conformance_text)
        self.assertIn("test_feedback_ablation.py", conformance_text)
        self.assertIn("unittest", conformance_text)
        self.assertIn("discover", conformance_text)

    def test_cognition_conformance_runs_cognitive_pilot_suite(self):
        conformance_text = (ci.ROOT / "scripts/cognition_conformance.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('"-O"', conformance_text)
        self.assertIn('"tests"', conformance_text)
        self.assertIn("test_cognitive_pilot.py", conformance_text)
        self.assertIn("unittest", conformance_text)
        self.assertIn("discover", conformance_text)

    def test_cognition_conformance_isolates_arkhe_perception_single_threaded(self):
        import cognition_conformance as conf

        commands = conf.build_cargo_test_commands("cargo")
        perception_cmds = [cmd for cmd in commands if "arkhe-perception" in cmd]
        self.assertEqual(
            len(perception_cmds),
            1,
            f"arkhe-perception deve aparecer em exatamente um comando Cargo: {perception_cmds}",
        )
        perception_cmd = perception_cmds[0]
        self.assertEqual(
            perception_cmd,
            ["cargo", "test", "-p", "arkhe-perception", "--locked", "--", "--test-threads=1"],
            "arkhe-perception deve executar isolado com --test-threads=1 para preservar o orçamento EKF 1 kHz",
        )
        for cmd in commands:
            if cmd is not perception_cmd:
                self.assertNotIn("arkhe-perception", cmd)

    def test_validate_gate_rejects_duplicate_exit_code_key(self):
        folder = self.inputs / "conformance"
        receipt_path = folder / "receipt.json"
        raw = receipt_path.read_text(encoding="utf-8")
        dup_raw = raw.replace('"exit_code": 0', '"exit_code": 1, "exit_code": 0', 1)
        self.assertNotEqual(raw, dup_raw)
        receipt_path.write_text(dup_raw, encoding="utf-8")

        expected_spec = ci.digest(ci.ROOT / ci.SPEC)
        with self.assertRaises(ValueError):
            ci.validate_gate(folder, "conformance", self.context, expected_spec)
        self.assertEqual(self.collect()[0], 1)

    def test_validate_gate_rejects_duplicate_key_in_inputs_json(self):
        folder = self.inputs / "conformance"
        inputs_path = folder / "0-cognition.inputs.json"
        dup_raw = '{"test.rs": "' + ("b" * 64) + '", "test.rs": "' + ("a" * 64) + '"}\n'
        inputs_path.write_text(dup_raw, encoding="utf-8")

        expected_spec = ci.digest(ci.ROOT / ci.SPEC)
        with self.assertRaises(ValueError):
            ci.validate_gate(folder, "conformance", self.context, expected_spec)
        self.assertEqual(self.collect()[0], 1)

    def test_validate_gate_rejects_nan_in_results_json(self):
        folder = self.inputs / "conformance"
        results_path = folder / "results.json"
        raw = results_path.read_text(encoding="utf-8")
        nan_raw = raw.replace('"status": "PASS"', '"status": "PASS", "score": NaN', 1)
        self.assertNotEqual(raw, nan_raw)
        results_path.write_text(nan_raw, encoding="utf-8")

        expected_spec = ci.digest(ci.ROOT / ci.SPEC)
        with self.assertRaises(ValueError):
            ci.validate_gate(folder, "conformance", self.context, expected_spec)
        self.assertEqual(self.collect()[0], 1)

    def test_main_bundle_rejects_nan_and_duplicate_keys_in_arkhe_job_results(self):
        for idx, bad_env in enumerate(
            (
                '{"gates": {"result": "success", "score": NaN}}',
                '{"gates": {"result": "failure"}, "gates": {"result": "success"}}',
            )
        ):
            output = self.base / f"bundle-bad-env-{idx}"
            env_patch = {
                "ARKHE_JOB_RESULTS": bad_env,
                "GITHUB_ACTIONS": "false",
            }
            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch.object(
                    sys,
                    "argv",
                    [
                        "cognition_ci.py",
                        "bundle",
                        "--inputs",
                        str(self.inputs),
                        "--output",
                        str(output),
                    ],
                ),
            ):
                with self.assertRaises(ValueError):
                    ci.main()

    def test_write_json_rejects_nan(self):
        with self.assertRaises(ValueError):
            ci.write_json(self.base / "nan.json", {"metric": float("nan")})

    def test_cognition_scripts_forbid_bare_json_loads_and_allow_nan(self):
        self.assertEqual(
            _find_unsafe_json_calls("import json\nx = json.loads(raw)\n", "<synthetic>"),
            ["<synthetic>:2:bare-json-loads"],
        )
        self.assertEqual(
            _find_unsafe_json_calls("import json\nx = json.load(fp)\n", "<synthetic>"),
            ["<synthetic>:2:bare-json-load"],
        )
        self.assertEqual(
            _find_unsafe_json_calls("import json as j\nx = j.loads(raw)\n", "<synthetic>"),
            ["<synthetic>:2:bare-json-loads"],
        )
        self.assertEqual(
            _find_unsafe_json_calls("from json import loads as jl\nx = jl(raw)\n", "<synthetic>"),
            ["<synthetic>:2:bare-json-load"],
        )
        self.assertEqual(
            _find_unsafe_json_calls("import json\ns = json.dumps(obj)\n", "<synthetic>"),
            ["<synthetic>:2:missing-allow-nan-false"],
        )
        self.assertEqual(
            _find_unsafe_json_calls(
                "import json\ns = json.dumps(obj, allow_nan=True)\n", "<synthetic>"
            ),
            ["<synthetic>:2:missing-allow-nan-false"],
        )
        self.assertEqual(
            _find_unsafe_json_calls("from json import dumps as jd\ns = jd(obj)\n", "<synthetic>"),
            ["<synthetic>:2:missing-allow-nan-false"],
        )
        self.assertEqual(
            _find_unsafe_json_calls(
                "import json\n"
                "from verify_federation_contract import loads_strict_json_object\n"
                "x = loads_strict_json_object(raw)\n"
                "s = json.dumps(x, allow_nan=False)\n",
                "<synthetic>",
            ),
            [],
        )

        violations: list[str] = []
        for rel_path in COGNITION_SCRIPTS_FOR_STRICT_JSON_AST_GUARD:
            script_path = ci.ROOT / rel_path
            self.assertTrue(script_path.is_file(), f"Script cognitivo ausente: {script_path}")
            violations.extend(
                _find_unsafe_json_calls(script_path.read_text(encoding="utf-8"), rel_path)
            )

        self.assertEqual(
            violations,
            [],
            "Chamadas nuas a `json.load`/`json.loads` ou `json.dump`/`json.dumps` sem "
            "`allow_nan=False` detectadas nos scripts cognitivos "
            f"(use `loads_strict_json_object` de `verify_federation_contract` e `allow_nan=False`): "
            f"{violations}",
        )


class AgiPreflightContractTests(unittest.TestCase):
    """Testes consumidores fail-closed para o preflight unificado cross-repo da AGI."""

    def test_required_gates_contract_registered_in_deterministic_order(self):
        gates = ci.build_agi_preflight_gates(ci.ROOT, python_executable="python3")
        gate_ids = tuple(gate.gate_id for gate in gates)
        self.assertEqual(gate_ids, ci.AGI_PREFLIGHT_REQUIRED_GATE_IDS)

        by_id = {gate.gate_id: gate for gate in gates}
        self.assertIn(
            "scripts/sync_constitutional_invariants.py", by_id["constitutional-parity"].command
        )
        self.assertIn("--check", by_id["constitutional-parity"].command)

        self.assertIn("arkhe-metacognition", by_id["rust-metacognition"].command)
        self.assertIn("--locked", by_id["rust-metacognition"].command)
        self.assertIn(
            "constitutional_enforcement", by_id["rust-constitutional-enforcement"].command
        )
        self.assertIn("dream_rsi_causal_loop", by_id["rust-dream-rsi-phic"].command)

        py_cmd = " ".join(by_id["python-cognition-critical"].command)
        self.assertIn("test_l4_gate.py", py_cmd)
        self.assertIn("test_operational_governance.py", py_cmd)
        self.assertIn("test_softspace2_persistence_continuity.py", py_cmd)
        self.assertIn("test_gate_invariants.py", py_cmd)
        self.assertIn("arkhe_runtime.patchwork_audit", by_id["python-patchwork-audit"].command)

        self.assertEqual(by_id["ruff-check"].command[:2], ("ruff", "check"))
        self.assertEqual(by_id["ruff-format"].command[:3], ("ruff", "format", "--check"))
        self.assertIn("scripts/check_pt_br_locale.py", by_id["guardrail-pt-br-locale"].command)
        self.assertIn("scripts/verify_spec_lock.py", by_id["guardrail-spec-lock"].command)
        self.assertIn(
            "scripts/check_python_undefined_names.py",
            by_id["guardrail-python-undefined-names"].command,
        )

    def test_sibling_repo_detection_and_explicit_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            fake_repo = parent / "arkhe-chain"
            fake_repo.mkdir()

            # Sem repositório irmão presente: retorna None (mantém fail-closed no repo atual).
            self.assertIsNone(ci.resolve_sibling_quadratic_agi_root(fake_repo))

            # Com --sibling-repos explícito mas sem quadratic-agi válido: falha fail-closed.
            with self.assertRaises(ValueError):
                ci.resolve_sibling_quadratic_agi_root(fake_repo, sibling_repos=parent)

            # Criando checkout irmão válido de quadratic-agi: detecção automática segura.
            sibling_q = parent / "quadratic-agi"
            (sibling_q / "docs").mkdir(parents=True)
            (sibling_q / "locales").mkdir(parents=True)
            (sibling_q / "docs" / "ARCHITECTURE.md").write_text("# Arch\n", encoding="utf-8")
            (sibling_q / "locales" / "pt-BR.json").write_text("{}\n", encoding="utf-8")

            detected = ci.resolve_sibling_quadratic_agi_root(fake_repo)
            self.assertEqual(detected, sibling_q.resolve())

            explicit = ci.resolve_sibling_quadratic_agi_root(fake_repo, sibling_repos=parent)
            self.assertEqual(explicit, sibling_q.resolve())

            gates = ci.build_agi_preflight_gates(
                fake_repo,
                python_executable="python3",
                sibling_quadratic_agi_root=explicit,
            )
            parity_cmd = gates[0].command
            self.assertIn("--quadratic-agi-root", parity_cmd)
            self.assertIn(str(sibling_q.resolve()), parity_cmd)

    def test_fail_closed_when_any_gate_fails_and_supports_fail_fast(self):
        executed: list[str] = []

        def fake_runner(gate, _root):
            executed.append(gate.gate_id)
            if gate.gate_id == "rust-metacognition":
                return (1, "falha simulada em arkhe-metacognition")
            return (0, "ok")

        report = ci.run_agi_preflight(ci.ROOT, runner=fake_runner)
        self.assertFalse(report.ok)
        self.assertEqual(report.schema, ci.AGI_PREFLIGHT_SCHEMA_VERSION)
        self.assertEqual(report.failed_gates, ("rust-metacognition",))
        self.assertEqual(tuple(executed), ci.AGI_PREFLIGHT_REQUIRED_GATE_IDS)

        executed_fast: list[str] = []

        def fake_runner_fast(gate, _root):
            executed_fast.append(gate.gate_id)
            if gate.gate_id == "rust-metacognition":
                return (1, "falha simulada")
            return (0, "ok")

        report_fast = ci.run_agi_preflight(ci.ROOT, fail_fast=True, runner=fake_runner_fast)
        self.assertFalse(report_fast.ok)
        self.assertEqual(report_fast.failed_gates, ("rust-metacognition",))
        self.assertEqual(executed_fast, ["constitutional-parity", "rust-metacognition"])

    def test_fail_closed_when_required_gate_is_removed_from_plan(self):
        full_gates = ci.build_agi_preflight_gates(ci.ROOT, python_executable="python3")
        tampered_gates = [g for g in full_gates if g.gate_id != "constitutional-parity"]

        report = ci.run_agi_preflight(
            ci.ROOT,
            gates=tampered_gates,
            runner=lambda _gate, _root: (0, "ok"),
        )
        self.assertFalse(report.ok)
        self.assertIn("constitutional-parity", report.failed_gates)
        missing_results = [r for r in report.results if r.gate_id == "constitutional-parity"]
        self.assertEqual(len(missing_results), 1)
        self.assertEqual(missing_results[0].status, "FAIL")
        self.assertIn("FAIL_CLOSED", missing_results[0].error)

    def test_cli_list_gates_dry_run_and_makefile_target(self):
        stdout = io.StringIO()
        stderr = io.StringIO()
        old_argv = sys.argv
        try:
            sys.argv = ["cognition_ci.py", "agi-preflight", "--list-gates", "--json"]
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = ci.main()
        finally:
            sys.argv = old_argv

        self.assertEqual(rc, 0, msg=stderr.getvalue())
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["schema"], ci.AGI_PREFLIGHT_SCHEMA_VERSION)
        self.assertEqual(
            tuple(item["gate_id"] for item in payload["gates"]),
            ci.AGI_PREFLIGHT_REQUIRED_GATE_IDS,
        )

        makefile_text = (ci.ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("agi-preflight", makefile_text)
        self.assertIn("scripts/cognition_ci.py agi-preflight", makefile_text)


if __name__ == "__main__":
    unittest.main()
