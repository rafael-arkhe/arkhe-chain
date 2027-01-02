"""Unit tests for tools/scripts/check_repo_hygiene.py."""

from __future__ import annotations

import contextlib
import hashlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
ROOT = SCRIPTS_DIR.parent
for _path in (ROOT / "tools" / "scripts", SCRIPTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import check_repo_hygiene as crh  # noqa: E402


def _init_temp_git_repo(root: Path, files: dict[str, str]) -> None:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "-f", "--", *files.keys()], check=True)


class RepoHygieneGuardTests(unittest.TestCase):
    def test_real_repository_passes_hygiene_guard(self) -> None:
        self.assertEqual(crh.main(["--root", str(ROOT)]), 0)

    def test_allows_active_work_crates_and_intentional_validation_logs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    "work/arkhe-twin/Cargo.toml": '[package]\nname = "arkhe-twin"\n',
                    "work/arkhe-work/Cargo.toml": '[package]\nname = "arkhe-work"\n',
                    "work/arkhe-work-channels/Cargo.toml": '[package]\nname = "arkhe-work-channels"\n',
                    "docs/evidence/2026-10-17-execution/14-cargo-format.log": "ok\n",
                    "kernel/arkhe-chain/docs/validation.log": "ok\n",
                    "nixpkgs-arkhe/docs/validation/rust-1.96.0/sdd-parser-smoke.log": "ok\n",
                },
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

    def test_rejects_every_forbidden_ephemeral_artifact_pattern(self) -> None:
        forbidden_samples = [
            ".next/trace",
            "TestResults/desktop-conformance/desktop-conformance.trx",
            "aegis-rust-tests-20261026.log",
            "work/sample.log",
            "work/sample.stderr",
            "work/sample.index",
            "work/nixpkgs-arkhe-before-test/flake.nix",
            "releases/sample.bundle",
        ]
        for rel in forbidden_samples:
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                _init_temp_git_repo(repo, {rel: "artifact-content\n"})
                self.assertEqual(crh.main(["--root", str(repo)]), 1)

    def test_respects_forbidden_artifact_allowlist_exemption(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    "work/exempt.log": "allowed-content\n",
                    ".github/repo-hygiene-allowlist.txt": "forbidden-artifact:work/exempt.log\n",
                },
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

    def test_rejects_orphaned_root_rust_files(self) -> None:
        virtual_manifest = '[workspace]\nresolver = "2"\nmembers = ["kernel/arkhe-chain"]\n'
        orphaned_samples = [
            "src/lib.rs",
            "src/nested/helper.rs",
            "tests/foo.rs",
            "tests/common/mod.rs",
        ]
        for rel in orphaned_samples:
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                _init_temp_git_repo(
                    repo,
                    {
                        "Cargo.toml": virtual_manifest,
                        rel: "pub fn orphaned() {}\n",
                    },
                )
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    rc = crh.main(["--root", str(repo)])
                self.assertEqual(rc, 1)
                self.assertIn("kernel/arkhe-chain/", stdout.getvalue())

    def test_allows_non_rust_root_tests_in_virtual_workspace(self) -> None:
        virtual_manifest = '[workspace]\nresolver = "2"\nmembers = ["kernel/arkhe-chain"]\n'
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    "Cargo.toml": virtual_manifest,
                    "tests/test_delegated_audit.py": "assert True\n",
                    "tests/golden_vectors.json": '{"ok": true}\n',
                    "tests/negative_cases.md": "# Negative cases\n",
                    "kernel/arkhe-chain/src/main.rs": "fn main() {}\n",
                    "kernel/arkhe-chain/tests/smoke.rs": "#[test] fn ok() {}\n",
                },
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

    def test_allows_root_rust_files_when_cargo_toml_has_package(self) -> None:
        package_manifest = (
            '[workspace]\nresolver = "2"\nmembers = []\n\n'
            '[package]\nname = "root-crate"\nversion = "0.1.0"\nedition = "2021"\n'
        )
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    "Cargo.toml": package_manifest,
                    "src/lib.rs": "pub fn active() {}\n",
                    "tests/integration.rs": "#[test] fn ok() {}\n",
                },
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

    def test_check_telemetry_deps_passes_for_13_services_and_fails_on_missing_dep(self) -> None:
        import check_telemetry_deps as ctd

        self.assertEqual(len(ctd.RUNTIME_SERVICES), 13)
        self.assertEqual(ctd.check_runtime_service_deps(), [])

        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            for rel_dir, is_http in ctd.RUNTIME_SERVICES:
                manifest = tmp_root / rel_dir / "Cargo.toml"
                manifest.parent.mkdir(parents=True, exist_ok=True)
                tel_line = (
                    'arkhe-telemetry = { workspace = true, features = ["http"] }\n'
                    if is_http
                    else "arkhe-telemetry = { workspace = true }\n"
                )
                obs_line = (
                    "arkhe-observability = { workspace = true }\n"
                    if is_http
                    else "arkhe-observability = { workspace = true, default-features = false }\n"
                )
                manifest.write_text(
                    f'[package]\nname = "svc"\nversion = "0.1.0"\nedition = "2021"\n\n'
                    f"[dependencies]\n{tel_line}{obs_line}",
                    encoding="utf-8",
                )

            self.assertEqual(ctd.check_runtime_service_deps(tmp_root), [])

            # Remover arkhe-observability de apps/arkhe-custody deve falhar o gate.
            custody_manifest = tmp_root / "apps/arkhe-custody/Cargo.toml"
            custody_manifest.write_text(
                '[package]\nname = "arkhe-custody"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\narkhe-telemetry = { workspace = true, features = ["http"] }\n',
                encoding="utf-8",
            )
            obs_errors = ctd.check_runtime_service_deps(tmp_root)
            self.assertTrue(
                any("apps/arkhe-custody" in e and "arkhe-observability" in e for e in obs_errors),
                f"esperava erro de arkhe-observability ausente, obtido: {obs_errors}",
            )

            # Remover arkhe-telemetry de orchestration/arkhe-attestation-daemon deve falhar o gate.
            att_manifest = tmp_root / "orchestration/arkhe-attestation-daemon/Cargo.toml"
            att_manifest.write_text(
                '[package]\nname = "arkhe-attestation-daemon"\nversion = "0.1.0"\nedition = "2021"\n\n'
                "[dependencies]\narkhe-observability = { workspace = true, default-features = false }\n",
                encoding="utf-8",
            )
            tel_errors = ctd.check_runtime_service_deps(tmp_root)
            self.assertTrue(
                any(
                    "orchestration/arkhe-attestation-daemon" in e and "arkhe-telemetry" in e
                    for e in tel_errors
                ),
                f"esperava erro de arkhe-telemetry ausente, obtido: {tel_errors}",
            )

    def test_ast_guard_blocks_unsafe_pickle_calls(self) -> None:
        unsafe_cases = [
            ("pickle_load", "import pickle\npickle.load(open('x.pkl', 'rb'))\n", "pickle.load"),
            ("pickle_loads", "import pickle\npickle.loads(b'data')\n", "pickle.loads"),
            (
                "pickle_alias",
                "import pickle as pkl\npkl.load(open('x.pkl', 'rb'))\n",
                "pickle.load",
            ),
            (
                "from_pickle_import",
                "from pickle import loads as ploads\nploads(b'data')\n",
                "pickle.loads",
            ),
            ("joblib_load", "import joblib\njoblib.load('model.joblib')\n", "joblib.load"),
            (
                "allow_pickle_true",
                "import numpy as np\nnp.load('weights.npy', allow_pickle=True)\n",
                "allow_pickle=True",
            ),
            ("torch_load", "import torch\ntorch.load('model.pt')\n", "torch.load"),
            (
                "torch_load_weights_only",
                "import torch\ntorch.load('model.pt', map_location='cpu', weights_only=True)\n",
                "torch.load",
            ),
        ]
        for case_name, source, expected_rule in unsafe_cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                rel = f"src/{case_name}.py"
                _init_temp_git_repo(repo, {rel: source})

                violations = crh.find_unsafe_pickle_calls(repo, [rel])
                self.assertTrue(
                    any(v[0] == rel and v[2] == expected_rule for v in violations),
                    f"esperava violação {expected_rule} para {case_name}, obtido {violations}",
                )
                self.assertEqual(crh.main(["--root", str(repo)]), 1)

                allowlist = repo / ".github" / "repo-hygiene-allowlist.txt"
                allowlist.parent.mkdir(parents=True, exist_ok=True)
                allowlist.write_text(f"unsafe-pickle:{rel}\n", encoding="utf-8")
                self.assertEqual(crh.main(["--root", str(repo)]), 0)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            safe_rel = "src/safe_loader.py"
            _init_temp_git_repo(
                repo,
                {
                    safe_rel: (
                        "import json\n"
                        "import numpy as np\n"
                        "DOC = 'pickle.load and torch.load are forbidden outside allowlist'\n"
                        "def load_safe(path: str):\n"
                        "    _ = json.loads('{}')\n"
                        "    return np.load(path, allow_pickle=False)\n"
                    )
                },
            )
            self.assertEqual(crh.find_unsafe_pickle_calls(repo, [safe_rel]), [])
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

    def test_go_mod_requires_sibling_go_sum(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {"evidence/svc/go.mod": "module example.invalid/svc\n\ngo 1.24\n"},
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 1)

            (repo / "evidence/svc/go.sum").write_text("", encoding="utf-8")
            subprocess.run(
                ["git", "-C", str(repo), "add", "-f", "--", "evidence/svc/go.sum"], check=True
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

    def test_go_mod_with_external_require_rejects_empty_go_sum(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    "evidence/svc/go.mod": (
                        "module example.invalid/svc\n\ngo 1.24\n\n"
                        "require (\n\tgolang.org/x/sys v0.30.0\n)\n"
                    ),
                    "evidence/svc/go.sum": "",
                },
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 1)

            (repo / "evidence/svc/go.sum").write_text(
                "golang.org/x/sys v0.30.0 h1:abc=\n",
                encoding="utf-8",
            )
            subprocess.run(
                ["git", "-C", str(repo), "add", "-f", "--", "evidence/svc/go.sum"], check=True
            )
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

    def test_polyglot_lang_001_015_inventory_blocks_uninventoried_kt_and_stale_allowlist(
        self,
    ) -> None:
        expected_ssot: dict[str, str] = {
            "LANG-001": "Go",
            "LANG-002": "Rust",
            "LANG-003": "Python",
            "LANG-004": "Lean 4",
            "LANG-005": "C",
            "LANG-006": "C++",
            "LANG-007": "TypeScript",
            "LANG-008": "SQL",
            "LANG-009": "SystemVerilog",
            "LANG-010": "Solidity",
            "LANG-011": "Assembly",
            "LANG-012": "Nix",
            "LANG-013": "HCL",
            "LANG-014": "Bash",
            "LANG-015": "CUDA C++",
        }
        actual_ssot = {
            lang_id: lang_name
            for lang_id, (lang_name, _) in crh.CANONICAL_LANGUAGE_INVENTORY.items()
        }
        self.assertEqual(len(crh.CANONICAL_LANGUAGE_INVENTORY), 15)
        self.assertEqual(actual_ssot, expected_ssot)
        self.assertNotIn(".kts", crh.CANONICAL_LANGUAGE_EXTENSIONS)
        self.assertNotIn(".kts", crh.AUXILIARY_NON_BASELINE_EXTENSIONS)
        self.assertTrue(
            crh.CANONICAL_LANGUAGE_EXTENSIONS.isdisjoint(crh.AUXILIARY_NON_BASELINE_EXTENSIONS)
        )
        self.assertTrue(
            crh.CANONICAL_LANGUAGE_EXTENSIONS.isdisjoint(crh.MONITORED_OUT_OF_INVENTORY_EXTENSIONS)
        )
        self.assertTrue(
            crh.AUXILIARY_NON_BASELINE_EXTENSIONS.isdisjoint(
                crh.MONITORED_OUT_OF_INVENTORY_EXTENSIONS
            )
        )

        excluded_extensions = (
            ".jl",
            ".r",
            ".R",
            ".rmd",
            ".java",
            ".kt",
            ".kts",
            ".hs",
            ".lhs",
            ".erl",
            ".hrl",
            ".ex",
            ".exs",
            ".ml",
            ".mli",
            ".scala",
            ".sc",
        )
        for ext in excluded_extensions:
            with self.subTest(extension=ext):
                self.assertIn(ext, crh.MONITORED_OUT_OF_INVENTORY_EXTENSIONS)
                case_tag = "upper" if ext.isupper() else "lower"
                rel = f"drift/sample_{ext.lstrip('.').lower()}_{case_tag}{ext}"
                violations = crh.find_polyglot_inventory_drift([rel])
                self.assertEqual(len(violations), 1, f"expected fail-closed violation for {ext}")
                self.assertEqual(violations[0][0], rel)
                self.assertIn("FAIL_CLOSED", violations[0][1])

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            excluded_fixtures = {
                f"drift/excluded_{idx}{ext}": "// excluded language fixture\n"
                for idx, ext in enumerate(excluded_extensions)
            }
            _init_temp_git_repo(repo, excluded_fixtures)
            self.assertEqual(crh.main(["--root", str(repo)]), 1)

        for rel, content in (
            ("mobile/App.kt", "package mobile\n"),
            ("build.gradle.kts", "plugins {}\n"),
            ("analysis.R", "summary(cars)\n"),
        ):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                _init_temp_git_repo(repo, {rel: content})
                self.assertEqual(crh.main(["--root", str(repo)]), 1)

                allowlist = repo / ".github" / "repo-hygiene-allowlist.txt"
                allowlist.parent.mkdir(parents=True, exist_ok=True)
                allowlist.write_text(f"lang-inventory:{rel}\n", encoding="utf-8")
                self.assertEqual(crh.main(["--root", str(repo)]), 0)

                allowlist.write_text(
                    f"lang-inventory:{rel}\nlang-inventory:mobile/Deleted.kt\n",
                    encoding="utf-8",
                )
                self.assertEqual(crh.main(["--root", str(repo)]), 1)

    def test_regex_dollar_match_ast_guard_rejects_vulnerable_snippet(self) -> None:
        vulnerable = (
            "import re\n"
            'SAFE_ID_RE = re.compile(r"^[a-z]+$")\n'
            "def check(val: str) -> bool:\n"
            "    return bool(SAFE_ID_RE.match(val))\n"
        )
        safe = (
            "import re\n"
            'SAFE_ID_RE = re.compile(r"\\A[a-z]+\\Z", re.ASCII)\n'
            'ML_RE = re.compile(r"^[a-z]+$", re.MULTILINE)\n'
            "def check(val: str) -> bool:\n"
            "    return SAFE_ID_RE.fullmatch(val) is not None and bool(ML_RE.match(val))\n"
        )
        self.assertTrue(
            crh.is_regex_dollar_guard_target(
                "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/crypto_and_locks_v0616.py"
            )
        )
        self.assertTrue(crh.is_regex_dollar_guard_target("scripts/verify_example.py"))
        self.assertTrue(crh.is_regex_dollar_guard_target("scripts/orch_m1_m4_recovery_v0617.py"))
        self.assertFalse(crh.is_regex_dollar_guard_target("scripts/other_helper.py"))

        hits = crh.find_unsafe_regex_dollar_match_in_source(
            vulnerable, filename="scripts/verify_example.py"
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], 4)
        self.assertIn(crh.RULE_REGEX_DOLLAR_MATCH, hits[0][1])
        self.assertEqual(
            crh.find_unsafe_regex_dollar_match_in_source(
                safe, filename="scripts/verify_example.py"
            ),
            [],
        )

    def test_softspace2_manifest_integrity_guard_blocks_drift_and_guides_reseal(self) -> None:
        manifest_rel = "docs/contracts/SOFTSPACE2-MANIFEST.sha256"
        tracked_rel = "scripts/verify_softspace2_contract.py"
        original_body = '"""stub verifier."""\nVALUE = 1\n'
        expected_digest = hashlib.sha256(original_body.encode("utf-8")).hexdigest()

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _init_temp_git_repo(
                repo,
                {
                    tracked_rel: original_body,
                    manifest_rel: f"{expected_digest}  {tracked_rel}\n",
                },
            )
            self.assertEqual(crh.check_softspace2_manifest_integrity(repo), [])
            self.assertEqual(crh.main(["--root", str(repo)]), 0)

            # Simula drift sem resselar docs/contracts/SOFTSPACE2-MANIFEST.sha256.
            (repo / tracked_rel).write_text('"""stub verifier."""\nVALUE = 2\n', encoding="utf-8")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = crh.main(["--root", str(repo)])
            output = stdout.getvalue()
            self.assertEqual(rc, 1)
            self.assertIn(tracked_rel, output)
            self.assertIn(
                "python3 scripts/source_manifest.py --scope softspace2 --write",
                output,
            )

            # Arquivo selado ausente em disco também falha fechado.
            (repo / tracked_rel).unlink()
            missing_violations = crh.check_softspace2_manifest_integrity(repo)
            self.assertEqual(len(missing_violations), 1)
            self.assertEqual(missing_violations[0][0], tracked_rel)

            # Linha malformada no manifesto falha fechado.
            (repo / manifest_rel).write_text("malformed-entry\n", encoding="utf-8")
            malformed_violations = crh.check_softspace2_manifest_integrity(repo)
            self.assertEqual(len(malformed_violations), 1)
            self.assertEqual(malformed_violations[0][0], manifest_rel)


if __name__ == "__main__":
    unittest.main()
