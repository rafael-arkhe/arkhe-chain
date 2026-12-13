import tempfile
import unittest
from pathlib import Path

from scripts.check_evm_artifacts import CANONICAL_EVM_FILES, find_evm_artifact_violations


def _populate_canonical(root: Path) -> None:
    for rel in CANONICAL_EVM_FILES:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if rel.endswith("foundry.toml"):
            path.write_text('solc_version = "0.8.30"\n', encoding="utf-8")
        else:
            path.write_text("// SPDX-License-Identifier: Apache-2.0\n", encoding="utf-8")


class CheckEvmArtifactsTest(unittest.TestCase):
    def test_clean_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _populate_canonical(root)
            self.assertEqual(find_evm_artifact_violations(root), [])

    def test_orphaned_out_and_cache_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _populate_canonical(root)

            orphan_out = root / "integrations/foo-evm/out/Foo.sol"
            orphan_out.mkdir(parents=True)
            (orphan_out / "Foo.json").write_text("{}", encoding="utf-8")

            orphan_cache = root / "integrations/foo-evm/cache"
            orphan_cache.mkdir(parents=True)
            (orphan_cache / "solidity-files-cache.json").write_text("{}", encoding="utf-8")

            violations = find_evm_artifact_violations(root)
            self.assertEqual(len(violations), 2)
            self.assertTrue(any("sem código-fonte .sol" in v for v in violations))
            self.assertTrue(any("cache EVM órfão" in v for v in violations))

    def test_missing_canonical_contract_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            violations = find_evm_artifact_violations(root)
            self.assertEqual(len(violations), len(CANONICAL_EVM_FILES))


if __name__ == "__main__":
    unittest.main()
