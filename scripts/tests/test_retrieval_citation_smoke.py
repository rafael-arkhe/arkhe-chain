import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parents[1]))
import run_retrieval_citation_smoke as smoke


class RetrievalSmokeTests(unittest.TestCase):
    def test_crlf_source_text_is_preserved_as_evidence_not_id(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.md"
            source.write_bytes(
                b"# Source\r\n\r\nThe local provider uses Ollama.\r\nIt runs locally.\r\n\r\nOther paragraph.\r\n"
            )
            executable = root / "bridge"
            executable.write_bytes(b"fixture")
            response = subprocess.CompletedProcess([], 0, b'{"claims":[]}', b"")
            with patch.object(smoke.subprocess, "run", return_value=response) as run:
                report = smoke.run(source, executable, root / "out")
            payload = json.loads(run.call_args_list[0].kwargs["input"])
            self.assertEqual(
                payload["chunks"][0]["text"], "The local provider uses Ollama. It runs locally."
            )
            self.assertNotEqual(payload["chunks"][0]["id"], payload["chunks"][0]["text"])
            self.assertEqual(report["new_model_calls"], 0)
            self.assertEqual(report["B_live_retrieval_adapter"], "NOT_INTEGRATED")
            self.assertEqual(run.call_count, 2)

    def test_bridge_stdout_rejects_strict_json_f01_violations(self):
        for bad_stdout in (
            b'{"claims": [], "claims": []}',
            b'{"caf\\u00e9": 1, "cafe\\u0301": 2}',
            b'{"score": NaN}',
            b'{"score": Infinity}',
            b'{"score": 1e309}',
            b'{"claims": ["\\ud800"]}',
            b'{"\\ud800": 1}',
            b'{"claims": "\xff"}',
        ):
            with self.subTest(stdout=bad_stdout):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    source = root / "source.md"
                    source.write_bytes(b"# Source\n\nThe local provider uses Ollama.\n\nOther.\n")
                    executable = root / "bridge"
                    executable.write_bytes(b"fixture")
                    response = subprocess.CompletedProcess([], 0, bad_stdout, b"")
                    with patch.object(smoke.subprocess, "run", return_value=response):
                        with self.assertRaises(ValueError):
                            smoke.run(source, executable, root / "out")

    def test_run_rejects_non_strict_bridge_json_stdout(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.md"
            source.write_bytes(
                b"# Source\n\nThe local provider uses Ollama.\nIt runs locally.\n\nOther paragraph.\n"
            )
            executable = root / "bridge"
            executable.write_bytes(b"fixture")
            for idx, (label, stdout_bytes) in enumerate(
                (
                    ("nan", b'{"claims": [], "score": NaN}'),
                    ("ieee754_overflow", b'{"claims": [], "score": 1e309}'),
                    ("duplicate_keys", b'{"claims": [], "a": 1, "a": 2}'),
                )
            ):
                with self.subTest(case=label):
                    response = subprocess.CompletedProcess([], 0, stdout_bytes, b"")
                    with patch.object(smoke.subprocess, "run", return_value=response):
                        with self.assertRaises(ValueError):
                            smoke.run(source, executable, root / f"out-{idx}")


if __name__ == "__main__":
    unittest.main()
