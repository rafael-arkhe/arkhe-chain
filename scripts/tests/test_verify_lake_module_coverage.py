"""Testes unitários para scripts/verify_lake_module_coverage.py."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import verify_lake_module_coverage as vlmc  # noqa: E402


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _write_canonical_fixture(
    pkg_dir: Path,
    *,
    include_extra_unbuilt: bool = False,
    manifest_override: dict | None = None,
) -> None:
    kernel_src = (
        "import Init\n"
        "@[export arkhe_agi_abi_version]\n"
        "def abiVersion (_ : Unit) : UInt64 := 2\n"
        "@[export arkhe_agi_validate_neural_cert]\n"
        "def validateNeuralCert (_ : UInt64) : UInt8 := 0\n"
    )
    header_src = (
        "#pragma once\n"
        "#include <stdint.h>\n"
        "extern uint64_t arkhe_agi_abi_version(uint8_t unit);\n"
        "extern uint8_t arkhe_agi_validate_neural_cert(uint64_t x);\n"
    )
    (pkg_dir / "AGIKernel.lean").write_text(kernel_src, encoding="utf-8")
    (pkg_dir / "agi_validators.h").write_text(header_src, encoding="utf-8")
    (pkg_dir / "Main.lean").write_text(
        "import AGIKernel\ndef main : IO Unit := pure ()\n", encoding="utf-8"
    )
    if include_extra_unbuilt:
        (pkg_dir / "Orphan.lean").write_text("def orphan : Nat := 1\n", encoding="utf-8")

    (pkg_dir / "lakefile.toml").write_text(
        'name = "test_pkg"\n'
        'defaultTargets = ["AGIKernel", "run_main"]\n\n'
        "[[lean_lib]]\n"
        'name = "AGIKernel"\n\n'
        "[[lean_exe]]\n"
        'name = "run_main"\n'
        'root = "Main"\n',
        encoding="utf-8",
    )

    manifest = {
        "schema_version": "arkhe-canonical-agi-kernel-pin-v2",
        "canonical_repo": "rafael-arkhe/arkhe",
        "canonical_rev": "0473c2658a5c101b179b1953e9e64d0494598b8c",
        "canonical_subdir": "lean-llm-agi",
        "abi_version": 2,
        "fixed_point_scale": 1000000,
        "sources": {
            "AGIKernel.lean": {"sha256": _sha256(kernel_src)},
            "agi_validators.h": {"sha256": _sha256(header_src)},
        },
        "required_abi_symbols": [
            "arkhe_agi_abi_version",
            "arkhe_agi_validate_neural_cert",
        ],
    }
    if manifest_override:
        manifest.update(manifest_override)
    (pkg_dir / "canonical-agi-kernel.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )


class VerifyLakeModuleCoverageTests(unittest.TestCase):
    def test_toml_plan_and_canonical_manifest_pass_when_100_percent_covered(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg_dir = Path(tmpdir)
            _write_canonical_fixture(pkg_dir)

            planned = vlmc.resolve_toml_module_plan(pkg_dir)
            errors, covered, total = vlmc.verify_package_module_coverage(
                pkg_dir, pkg_dir, planned_modules=planned
            )
            self.assertEqual(errors, [])
            self.assertEqual(covered, 2)
            self.assertEqual(total, 2)

            manifest_errors = vlmc.verify_canonical_agi_kernel(
                pkg_dir, pkg_dir, require_manifest=True
            )
            self.assertEqual(manifest_errors, [])

    def test_fails_closed_when_lean_file_is_omitted_from_default_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg_dir = Path(tmpdir)
            _write_canonical_fixture(pkg_dir, include_extra_unbuilt=True)

            planned = vlmc.resolve_toml_module_plan(pkg_dir)
            errors, covered, total = vlmc.verify_package_module_coverage(
                pkg_dir, pkg_dir, planned_modules=planned
            )
            self.assertEqual(covered, 2)
            self.assertEqual(total, 3)
            self.assertTrue(any("Orphan.lean" in err for err in errors), errors)

    def test_fails_closed_on_canonical_source_hash_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg_dir = Path(tmpdir)
            _write_canonical_fixture(pkg_dir)

            (pkg_dir / "AGIKernel.lean").write_text(
                (pkg_dir / "AGIKernel.lean").read_text(encoding="utf-8") + "-- tampered\n",
                encoding="utf-8",
            )
            errors = vlmc.verify_canonical_agi_kernel(pkg_dir, pkg_dir, require_manifest=True)
            self.assertTrue(any("SHA-256 divergente" in err for err in errors), errors)

    def test_fails_closed_on_missing_synced_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg_dir = Path(tmpdir)
            _write_canonical_fixture(pkg_dir)
            (pkg_dir / "agi_validators.h").unlink()

            errors = vlmc.verify_canonical_agi_kernel(pkg_dir, pkg_dir, require_manifest=True)
            self.assertTrue(any("arquivo sincronizado ausente" in err for err in errors), errors)

    def test_fails_closed_on_abi_symbol_drift_between_manifest_and_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg_dir = Path(tmpdir)
            _write_canonical_fixture(
                pkg_dir,
                manifest_override={"required_abi_symbols": ["arkhe_agi_abi_version"]},
            )
            errors = vlmc.verify_canonical_agi_kernel(pkg_dir, pkg_dir, require_manifest=True)
            self.assertTrue(any("arkhe_agi_validate_neural_cert" in err for err in errors), errors)

    def test_repository_formal_package_has_100_percent_coverage_and_valid_canonical_kernel(
        self,
    ) -> None:
        pkg_dir = ROOT / "formal" / "lean-llm-agi"
        planned = vlmc.resolve_toml_module_plan(pkg_dir)
        cov_errors, covered, total = vlmc.verify_package_module_coverage(
            pkg_dir, ROOT, planned_modules=planned
        )
        self.assertEqual(cov_errors, [], msg="\n".join(cov_errors))
        self.assertEqual(covered, total)
        self.assertGreaterEqual(total, 9)

        manifest_errors = vlmc.verify_canonical_agi_kernel(pkg_dir, ROOT, require_manifest=True)
        self.assertEqual(manifest_errors, [], msg="\n".join(manifest_errors))

    def test_transitive_local_import_is_covered(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg_dir = Path(tmpdir)
            (pkg_dir / "lakefile.toml").write_text(
                'name = "demo"\n'
                'defaultTargets = ["Top"]\n\n'
                "[[lean_lib]]\n"
                'name = "Top"\n\n'
                "[[lean_lib]]\n"
                'name = "Helper"\n',
                encoding="utf-8",
            )
            (pkg_dir / "Helper.lean").write_text("def helper : Nat := 1\n", encoding="utf-8")
            (pkg_dir / "Top.lean").write_text(
                "import Helper\ndef top : Nat := helper\n", encoding="utf-8"
            )

            planned = vlmc.resolve_toml_module_plan(pkg_dir)
            errors, covered, total = vlmc.verify_package_module_coverage(
                pkg_dir, pkg_dir, planned_modules=planned
            )
            self.assertEqual(errors, [])
            self.assertEqual((covered, total), (2, 2))

    def test_nested_lake_package_and_dot_lake_are_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg_dir = Path(tmpdir)
            (pkg_dir / ".lake" / "packages" / "dep").mkdir(parents=True)
            (pkg_dir / "nested").mkdir(parents=True)
            (pkg_dir / "lakefile.toml").write_text(
                'name = "demo"\ndefaultTargets = ["MainMod"]\n\n[[lean_lib]]\nname = "MainMod"\n',
                encoding="utf-8",
            )
            (pkg_dir / "MainMod.lean").write_text("def mainMod : Nat := 1\n", encoding="utf-8")
            (pkg_dir / ".lake" / "packages" / "dep" / "Dep.lean").write_text(
                "def dep : Nat := 0\n", encoding="utf-8"
            )
            (pkg_dir / "nested" / "lakefile.toml").write_text('name = "nested"\n', encoding="utf-8")
            (pkg_dir / "nested" / "Sub.lean").write_text("def sub : Nat := 0\n", encoding="utf-8")

            discovered = vlmc.discover_package_lean_files(pkg_dir)
            self.assertEqual(discovered, [(pkg_dir / "MainMod.lean").resolve()])

    def test_workflows_wire_coverage_gate_and_expanded_axiom_checks(self) -> None:
        formal_yml = (ROOT / ".github" / "workflows" / "formal.yml").read_text(encoding="utf-8")
        monorepo_yml = (ROOT / ".github" / "workflows" / "monorepo-ci.yml").read_text(
            encoding="utf-8"
        )

        gate_cmd = (
            "scripts/verify_lake_module_coverage.py --package . "
            "--require-lean --require-canonical-manifest"
        )
        axiom_checker_re = re.compile(
            r'AXIOMS_OUT="\$axioms_out"\s+python3\s+-\s+<<\'PY\'\n(.*?)\n\s*PY\b',
            re.DOTALL,
        )
        valid_axioms_output = (
            "'Boundary.BoundarySystem.cycle_reduces_stress' depends on axioms: "
            "[propext, Classical.choice, Quot.sound]\n"
            "'Boundary.agi_kernel_safety_margin_and_utility_drop_bounds' depends on axioms:\n"
            "  [propext,\n"
            "   Classical.choice,\n"
            "   Quot.sound]\n"
            "'LLM.cosine_self' does not depend on any axioms\n"
        )
        rejected_samples = {
            "sorryAx": "'AGI.demo' depends on axioms: [propext, sorryAx]\n",
            "Lean.ofReduceBool": (
                "'AGI.demo' depends on axioms: [propext, Lean.ofReduceBool]\n"
            ),
            "Lean.trustCompiler": (
                "'AGI.demo' depends on axioms: [propext, Lean.trustCompiler]\n"
            ),
            "non-standard": (
                "'AGI.demo' depends on axioms: [propext, Custom.uncheckedAxiom]\n"
            ),
            "empty": "",
            "unexpected-line": "warning: declaration uses 'sorry'\n",
        }

        for workflow_name, workflow_text in (
            ("formal.yml", formal_yml),
            ("monorepo-ci.yml", monorepo_yml),
        ):
            self.assertIn(gate_cmd, workflow_text)
            self.assertLess(workflow_text.index(gate_cmd), workflow_text.index("lake build"))
            for module_import in (
                "import Boundary",
                "import LLM",
                "import Percolation",
                "import AGI",
                "import AGIKernel",
                "import AacaA3LogisticConvexity",
            ):
                self.assertIn(module_import, workflow_text)
            self.assertIn(
                "#print axioms Boundary.BoundarySystem.cycle_reduces_stress", workflow_text
            )
            self.assertIn("#print axioms LLM.contract_embedding_idempotent", workflow_text)
            self.assertIn("#print axioms Percolation.zeno_measure_step_refinement", workflow_text)
            self.assertIn(
                "#print axioms AacaA3LogisticConvexity.logisticLoss_strictConvexOn", workflow_text
            )
            self.assertIn(
                "#print axioms AacaA3LogisticConvexity.hessianQuadraticForm_pos_of_l2_pos",
                workflow_text,
            )
            for token in (
                "propext",
                "Classical.choice",
                "Quot.sound",
                "sorryAx",
                "Lean.ofReduceBool",
                "Lean.trustCompiler",
            ):
                self.assertIn(
                    token,
                    workflow_text,
                    msg=f"{workflow_name} deve referenciar {token} no filtro de #print axioms",
                )

            match = axiom_checker_re.search(workflow_text)
            self.assertIsNotNone(
                match,
                msg=f"{workflow_name} deve validar AXIOMS_OUT com validador Python fail-closed",
            )
            assert match is not None
            checker_script = textwrap.dedent(match.group(1))

            ok_res = subprocess.run(
                [sys.executable, "-c", checker_script],
                env={**os.environ, "AXIOMS_OUT": valid_axioms_output},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                ok_res.returncode,
                0,
                msg=f"{workflow_name} rejeitou axiomas padrão válidos: {ok_res.stderr}",
            )

            for case_name, sample in rejected_samples.items():
                bad_res = subprocess.run(
                    [sys.executable, "-c", checker_script],
                    env={**os.environ, "AXIOMS_OUT": sample},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(
                    bad_res.returncode,
                    0,
                    msg=f"{workflow_name} não rejeitou caso inválido '{case_name}'",
                )

        check_re = re.compile(r"^\s*#check\b", re.MULTILINE)
        lean_dir = ROOT / "formal" / "lean-llm-agi"
        offending_checks: list[str] = []
        for lean_file in sorted(lean_dir.glob("*.lean")):
            content = lean_file.read_text(encoding="utf-8")
            if check_re.search(content):
                offending_checks.append(lean_file.name)
        self.assertEqual(
            offending_checks,
            [],
            msg=f"Diretivas #check proibidas encontradas em formal/lean-llm-agi: {offending_checks}",
        )


if __name__ == "__main__":
    unittest.main()
