"""Testes unitários para scripts/verify_lake_module_coverage.py e manifesto canônico AGI Lean."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "verify_lake_module_coverage.py"
FORMAL_PKG = ROOT / "formal" / "lean-llm-agi"
CANONICAL_MANIFEST = FORMAL_PKG / "canonical-agi-kernel.json"

EXPECTED_CANONICAL_REV = "0473c2658a5c101b179b1953e9e64d0494598b8c"
EXPECTED_AGI_KERNEL_SHA256 = "5984bc71cb89ef8d77f0dfc425d543615c2abae0d2df65d07967abfbccc3a8b1"
EXPECTED_AGI_VALIDATORS_SHA256 = "dbba3849ec48fc43ceaa3223467ba0e8fb65d5df295d93290a10d91eeb3c8e0a"
REQUIRED_ABI_SYMBOL_COUNT = 15

sys.path.insert(0, str(ROOT / "scripts"))
try:
    import verify_lake_module_coverage as coverage
finally:
    sys.path.pop(0)


def validate_canonical_agi_manifest(data: dict[str, object]) -> list[str]:
    """Valida o pin canônico do AGIKernel e os 15 símbolos ABI obrigatórios."""
    errors: list[str] = []
    if data.get("canonical_rev") != EXPECTED_CANONICAL_REV:
        errors.append(
            f"canonical_rev divergente: esperado {EXPECTED_CANONICAL_REV}, obtido {data.get('canonical_rev')!r}"
        )

    sources = data.get("sources")
    if not isinstance(sources, dict):
        errors.append("Campo 'sources' ausente ou inválido em canonical-agi-kernel.json")
    else:
        kernel_src = sources.get("AGIKernel.lean")
        header_src = sources.get("agi_validators.h")
        if (
            not isinstance(kernel_src, dict)
            or kernel_src.get("sha256") != EXPECTED_AGI_KERNEL_SHA256
        ):
            errors.append("Digest SHA-256 de AGIKernel.lean divergente do pin canônico")
        if (
            not isinstance(header_src, dict)
            or header_src.get("sha256") != EXPECTED_AGI_VALIDATORS_SHA256
        ):
            errors.append("Digest SHA-256 de agi_validators.h divergente do pin canônico")

    symbols = data.get("required_abi_symbols")
    if not isinstance(symbols, list) or len(symbols) < REQUIRED_ABI_SYMBOL_COUNT:
        count = len(symbols) if isinstance(symbols, list) else 0
        errors.append(
            f"required_abi_symbols incompleto: esperado pelo menos {REQUIRED_ABI_SYMBOL_COUNT}, obtido {count}"
        )
    elif "arkhe_agi_validate_neural_cert" not in symbols:
        errors.append(
            "Símbolo obrigatório 'arkhe_agi_validate_neural_cert' ausente em required_abi_symbols"
        )

    return errors


class VerifyLakeModuleCoverageTests(unittest.TestCase):
    def test_repository_formal_package_has_full_coverage(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--package", "formal/lean-llm-agi"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("5/5", proc.stdout)

    def test_omitted_lean_file_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg = Path(tmpdir) / "pkg"
            pkg.mkdir(parents=True)
            (pkg / "lean-toolchain").write_text(
                (FORMAL_PKG / "lean-toolchain").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (pkg / "lakefile.toml").write_text(
                'name = "demo"\n'
                'defaultTargets = ["Alpha"]\n'
                "\n"
                "[[lean_lib]]\n"
                'name = "Alpha"\n'
                "\n"
                "[[lean_lib]]\n"
                'name = "Orphan"\n',
                encoding="utf-8",
            )
            (pkg / "Alpha.lean").write_text("def alpha : Nat := 1\n", encoding="utf-8")
            (pkg / "Orphan.lean").write_text("def orphan : Nat := 2\n", encoding="utf-8")

            errors, covered, total = coverage.verify_package_module_coverage(pkg, root=Path(tmpdir))
            self.assertEqual((covered, total), (1, 2))
            self.assertTrue(errors)
            self.assertTrue(any("Orphan.lean" in err for err in errors))

            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--root", tmpdir, "--package", str(pkg)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("Orphan.lean", proc.stderr)

    def test_transitive_local_import_is_covered(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg = Path(tmpdir) / "pkg"
            pkg.mkdir(parents=True)
            (pkg / "lean-toolchain").write_text(
                (FORMAL_PKG / "lean-toolchain").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (pkg / "lakefile.toml").write_text(
                'name = "demo"\n'
                'defaultTargets = ["Top"]\n'
                "\n"
                "[[lean_lib]]\n"
                'name = "Top"\n'
                "\n"
                "[[lean_lib]]\n"
                'name = "Helper"\n',
                encoding="utf-8",
            )
            (pkg / "Helper.lean").write_text("def helper : Nat := 1\n", encoding="utf-8")
            (pkg / "Top.lean").write_text(
                "import Helper\ndef top : Nat := helper\n", encoding="utf-8"
            )

            errors, covered, total = coverage.verify_package_module_coverage(pkg, root=Path(tmpdir))
            self.assertEqual(errors, [])
            self.assertEqual((covered, total), (2, 2))

    def test_nested_lake_package_and_dot_lake_are_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg = Path(tmpdir) / "pkg"
            (pkg / ".lake" / "packages" / "dep").mkdir(parents=True)
            (pkg / "nested").mkdir(parents=True)
            (pkg / "lakefile.toml").write_text(
                'name = "demo"\ndefaultTargets = ["MainMod"]\n\n[[lean_lib]]\nname = "MainMod"\n',
                encoding="utf-8",
            )
            (pkg / "MainMod.lean").write_text("def mainMod : Nat := 1\n", encoding="utf-8")
            (pkg / ".lake" / "packages" / "dep" / "Dep.lean").write_text(
                "def dep : Nat := 0\n", encoding="utf-8"
            )
            (pkg / "nested" / "lakefile.toml").write_text('name = "nested"\n', encoding="utf-8")
            (pkg / "nested" / "Sub.lean").write_text("def sub : Nat := 0\n", encoding="utf-8")

            discovered = coverage.discover_package_lean_files(pkg)
            self.assertEqual(discovered, [(pkg / "MainMod.lean").resolve()])

    def test_canonical_agi_kernel_manifest_has_15_abi_symbols_and_pinned_digests(self) -> None:
        manifest = json.loads(CANONICAL_MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(validate_canonical_agi_manifest(manifest), [])
        self.assertEqual(len(manifest["required_abi_symbols"]), REQUIRED_ABI_SYMBOL_COUNT)

        # Falha fechada quando um símbolo ABI é removido (< 15 símbolos)
        truncated = dict(manifest)
        truncated["required_abi_symbols"] = list(manifest["required_abi_symbols"])[:-1]
        errors = validate_canonical_agi_manifest(truncated)
        self.assertTrue(errors)
        self.assertTrue(any("required_abi_symbols incompleto" in err for err in errors))

    def test_workflows_wire_coverage_gate_and_expanded_axiom_checks(self) -> None:
        formal_yml = (ROOT / ".github" / "workflows" / "formal.yml").read_text(encoding="utf-8")
        monorepo_yml = (ROOT / ".github" / "workflows" / "monorepo-ci.yml").read_text(
            encoding="utf-8"
        )

        gate_cmd = "scripts/verify_lake_module_coverage.py --package formal/lean-llm-agi"
        self.assertIn(gate_cmd, formal_yml)
        self.assertIn(gate_cmd, monorepo_yml)
        self.assertLess(formal_yml.index(gate_cmd), formal_yml.index("lake build"))
        self.assertLess(monorepo_yml.index(gate_cmd), monorepo_yml.index("lake build"))

        for module_import in ("import Boundary", "import LLM", "import Percolation"):
            self.assertIn(module_import, formal_yml)
        self.assertIn("sorryAx", formal_yml)


if __name__ == "__main__":
    unittest.main()
