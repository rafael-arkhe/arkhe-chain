"""Testes unitários fail-closed para ``scripts/sync_aaca_qnb_matrix_pin.py``."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SCRIPTS_DIR = _REPO_ROOT / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import sync_aaca_qnb_matrix_pin as sync_mod  # noqa: E402


class TestSyncAacaQnbMatrixPin(unittest.TestCase):
    """Valida detecção de drift, atualização determinística e falhas fechadas."""

    def _clone_minimal_repo(self, tmp_dir: Path) -> Path:
        repo = tmp_dir / "arkhe-chain"
        (repo / ".github" / "workflows").mkdir(parents=True)
        (repo / "python" / "reality_compiler" / "fixtures").mkdir(parents=True)
        (repo / "python" / "reality_compiler" / "tests").mkdir(parents=True)

        shutil.copy2(
            _REPO_ROOT / sync_mod.WORKFLOW_REL_PATH,
            repo / sync_mod.WORKFLOW_REL_PATH,
        )
        shutil.copy2(
            _REPO_ROOT / sync_mod.FIXTURE_REL_PATH,
            repo / sync_mod.FIXTURE_REL_PATH,
        )
        shutil.copy2(
            _REPO_ROOT / sync_mod.PARITY_TEST_REL_PATH,
            repo / sync_mod.PARITY_TEST_REL_PATH,
        )
        for module_name in ("__init__.py", "canonical_ids.py", "ir_contracts.py"):
            shutil.copy2(
                _REPO_ROOT / "python" / "reality_compiler" / module_name,
                repo / "python" / "reality_compiler" / module_name,
            )
        return repo

    def test_script_has_zero_assert_statements_for_python_o_safety(self) -> None:
        script_path = _REPO_ROOT / "scripts" / "sync_aaca_qnb_matrix_pin.py"
        tree = ast.parse(script_path.read_text(encoding="utf-8"))
        assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        self.assertEqual(assert_nodes, [])

    def test_in_sync_returns_zero_without_modifying_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = self._clone_minimal_repo(tmp_path)
            ssot_file = tmp_path / "AACA-QNB-EXPERIMENT-MATRIX-v0.1.json"
            shutil.copy2(repo / sync_mod.FIXTURE_REL_PATH, ssot_file)
            pinned_sha, pinned_sha256 = sync_mod.read_pinned_ci_values(
                repo / sync_mod.WORKFLOW_REL_PATH
            )
            gh_out = tmp_path / "github_output.txt"

            rc = sync_mod.main(
                [
                    "--repo-root",
                    str(repo),
                    "--ssot-file",
                    str(ssot_file),
                    "--ssot-sha",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "--check",
                    "--github-output",
                    str(gh_out),
                ]
            )
            self.assertEqual(rc, 0)
            out_text = gh_out.read_text(encoding="utf-8")
            self.assertIn("drift_detected=false", out_text)
            self.assertIn(f"pinned_sha={pinned_sha}", out_text)
            self.assertIn(f"pinned_sha256={pinned_sha256}", out_text)

    def test_drift_detected_check_fails_and_apply_updates_all_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = self._clone_minimal_repo(tmp_path)
            ssot_file = tmp_path / "AACA-QNB-EXPERIMENT-MATRIX-v0.1.json"

            matrix = json.loads((repo / sync_mod.FIXTURE_REL_PATH).read_text(encoding="utf-8"))
            matrix["description"] = f"{matrix['description']} [atualização-teste]"
            updated_bytes = (json.dumps(matrix, indent=2, ensure_ascii=False) + "\n").encode(
                "utf-8"
            )
            ssot_file.write_bytes(updated_bytes)
            expected_raw_sha256 = hashlib.sha256(updated_bytes).hexdigest()
            new_sha40 = "1234567890abcdef1234567890abcdef12345678"

            # 1. --check detecta divergência e retorna 1 sem modificar arquivos
            rc_check = sync_mod.main(
                [
                    "--repo-root",
                    str(repo),
                    "--ssot-file",
                    str(ssot_file),
                    "--ssot-sha",
                    new_sha40,
                    "--check",
                ]
            )
            self.assertEqual(rc_check, 1)

            # 2. --apply atualiza workflow, fixture e digest JCS
            gh_out = tmp_path / "github_output.txt"
            rc_apply = sync_mod.main(
                [
                    "--repo-root",
                    str(repo),
                    "--ssot-file",
                    str(ssot_file),
                    "--ssot-sha",
                    new_sha40,
                    "--apply",
                    "--github-output",
                    str(gh_out),
                ]
            )
            self.assertEqual(rc_apply, 0)
            out_text = gh_out.read_text(encoding="utf-8")
            self.assertIn("drift_detected=true", out_text)
            self.assertIn("applied=true", out_text)

            new_pinned_sha, new_pinned_sha256 = sync_mod.read_pinned_ci_values(
                repo / sync_mod.WORKFLOW_REL_PATH
            )
            self.assertEqual(new_pinned_sha, new_sha40)
            self.assertEqual(new_pinned_sha256, expected_raw_sha256)
            self.assertEqual((repo / sync_mod.FIXTURE_REL_PATH).read_bytes(), updated_bytes)

            # 3. Reexecução em --check agora retorna 0 (sincronizado)
            rc_after = sync_mod.main(
                [
                    "--repo-root",
                    str(repo),
                    "--ssot-file",
                    str(ssot_file),
                    "--ssot-sha",
                    new_sha40,
                    "--check",
                ]
            )
            self.assertEqual(rc_after, 0)

    def test_invalid_sha40_and_malformed_json_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = self._clone_minimal_repo(tmp_path)
            ssot_file = tmp_path / "AACA-QNB-EXPERIMENT-MATRIX-v0.1.json"
            shutil.copy2(repo / sync_mod.FIXTURE_REL_PATH, ssot_file)

            rc_bad_sha = sync_mod.main(
                [
                    "--repo-root",
                    str(repo),
                    "--ssot-file",
                    str(ssot_file),
                    "--ssot-sha",
                    "not-a-sha40",
                    "--check",
                ]
            )
            self.assertEqual(rc_bad_sha, 2)

            bad_json = tmp_path / "bad.json"
            bad_json.write_text('{"a": 1, "a": 2}\n', encoding="utf-8")
            rc_dup_key = sync_mod.main(
                [
                    "--repo-root",
                    str(repo),
                    "--ssot-file",
                    str(bad_json),
                    "--ssot-sha",
                    "1234567890abcdef1234567890abcdef12345678",
                    "--check",
                ]
            )
            self.assertEqual(rc_dup_key, 2)


if __name__ == "__main__":
    unittest.main()
