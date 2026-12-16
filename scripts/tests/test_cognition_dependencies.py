import copy
import io
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_boundaries
from cognition_dependencies import audit_cognition_graph


class CognitionDependenciesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).resolve().parents[2]
        self.metadata = {
            "packages": [
                {
                    "id": "worker",
                    "name": "worker",
                    "version": "1",
                    "source": None,
                    "manifest_path": str(self.root / "cognition/worker/Cargo.toml"),
                },
                {
                    "id": "helper",
                    "name": "helper",
                    "version": "1",
                    "source": "registry+approved",
                    "manifest_path": "/cache/helper/Cargo.toml",
                },
            ],
            "resolve": {
                "nodes": [
                    {"id": "worker", "dependencies": ["helper"]},
                    {"id": "helper", "dependencies": []},
                ]
            },
        }
        self.approved = {
            "worker": {"version": "1", "source": None, "manifest": "cognition/worker/Cargo.toml"},
            "helper": {"version": "1", "source": "registry+approved"},
        }

    def audit(self):
        return audit_cognition_graph(self.metadata, self.approved, self.root)

    def test_approved_closure(self):
        self.assertEqual(self.audit(), [])

    def test_hidden_transitive_signer(self):
        self.metadata["packages"].append(
            {
                "id": "renamed-id",
                "name": "signer",
                "version": "1",
                "source": "registry+approved",
                "manifest_path": "/cache/signer/Cargo.toml",
            }
        )
        self.metadata["resolve"]["nodes"][1]["dependencies"] = ["renamed-id"]
        self.metadata["resolve"]["nodes"].append({"id": "renamed-id", "dependencies": []})
        self.assertIn("unapproved cognition dependency: signer", self.audit())

    def test_version_or_source_change(self):
        for field, value in [("version", "2"), ("source", "git+other")]:
            original = copy.deepcopy(self.metadata)
            self.metadata["packages"][1][field] = value
            self.assertTrue(self.audit())
            self.metadata = original

    def test_local_path_substitution(self):
        self.metadata["packages"][0]["manifest_path"] = str(
            self.root / "cognition/impostor/Cargo.toml"
        )
        self.assertTrue(self.audit())

    def test_multi_version_allowlist_entry(self):
        self.approved["helper"] = [
            {"version": "1", "source": "registry+approved"},
            {"version": "2", "source": "registry+approved"},
        ]
        self.assertEqual(self.audit(), [])
        self.metadata["packages"][1]["version"] = "2"
        self.assertEqual(self.audit(), [])
        self.metadata["packages"][1]["version"] = "3"
        self.assertIn("unapproved cognition dependency: helper", self.audit())

    def test_check_boundaries_reports_static_signing_and_lockfile_failures_together(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            (tmp_root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["cognition/mock-rag"]\n',
                encoding="utf-8",
            )
            (tmp_root / "cognition/mock-rag/src").mkdir(parents=True)
            (tmp_root / "cognition/mock-rag/Cargo.toml").write_text(
                '[package]\nname = "mock-rag"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (tmp_root / "cognition/mock-rag/src/lib.rs").write_text(
                "pub fn bad(_: SigningKey) {}\n",
                encoding="utf-8",
            )
            (tmp_root / "work/arkhe-work").mkdir(parents=True)
            (tmp_root / "work/arkhe-work/Cargo.toml").write_text(
                '[package]\nname = "arkhe-work"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            err = subprocess.CalledProcessError(
                101,
                ["cargo", "metadata", "--format-version", "1", "--locked"],
                stderr="error: the lock file Cargo.lock needs to be updated but --locked was passed\n",
            )
            buf = io.StringIO()
            with (
                mock.patch.object(check_boundaries.subprocess, "check_output", side_effect=err),
                redirect_stdout(buf),
            ):
                rc = check_boundaries.main(tmp_root)

            output = buf.getvalue()
            self.assertEqual(rc, 1)
            self.assertIn("FAIL mock-rag: signing capability token SigningKey", output)
            self.assertIn(
                "FAIL lockfile-integrity: cargo metadata --locked failed (exit 101)", output
            )
