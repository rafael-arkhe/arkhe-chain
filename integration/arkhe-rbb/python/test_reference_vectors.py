"""Testes unitários e negativos para o oráculo Python de vetores de referência RBB."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import reference_vectors

SCRIPT_PATH = Path(__file__).resolve().parent / "reference_vectors.py"
FIXTURE_PATH = reference_vectors.ROOT / "fixtures" / "protocol-v3.json"


class ReferenceVectorsStrictValidationTest(unittest.TestCase):
    """Valida a verificação fail-closed do oráculo `reference_vectors.py` sob `python -O` e JSON estrito."""

    def test_cli_under_python_O_rejects_corrupted_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            corrupted_path = Path(tmpdir) / "corrupted-protocol-v3.json"
            corrupted_path.write_text('{"corrupted": true}\n', encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-O", str(SCRIPT_PATH), "--fixture", str(corrupted_path)],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertNotEqual(
            result.returncode,
            0,
            msg=(
                f"Esperado código de saída diferente de zero sob python -O; "
                f"stdout={result.stdout!r} stderr={result.stderr!r}"
            ),
        )
        self.assertIn("FAIL:", result.stderr)

    def test_cli_under_python_O_accepts_valid_fixture(self) -> None:
        result = subprocess.run(
            [sys.executable, "-O", str(SCRIPT_PATH), "--fixture", str(FIXTURE_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            result.returncode,
            0,
            msg=(
                f"Esperado código de saída zero para fixture válida sob python -O; "
                f"stdout={result.stdout!r} stderr={result.stderr!r}"
            ),
        )
        self.assertIn("PASS:", result.stdout)

    def test_strict_json_rejects_duplicate_keys_and_non_finite_constants(self) -> None:
        canonical_text = FIXTURE_PATH.read_text(encoding="utf-8")
        self.assertIn('"format": "arkhe-evidence/3-candidate-rev2"', canonical_text)

        smuggled_duplicate = canonical_text.replace(
            '"format": "arkhe-evidence/3-candidate-rev2"',
            '"format": "EVIL",\n  "format": "arkhe-evidence/3-candidate-rev2"',
            1,
        )
        with self.assertRaises(ValueError):
            reference_vectors.loads_strict_json(smuggled_duplicate)

        nan_fixture = canonical_text.replace('"protocol_version": 3', '"protocol_version": NaN', 1)
        with self.assertRaises(ValueError):
            reference_vectors.loads_strict_json(nan_fixture)

        for non_finite_raw in (
            '{"value": NaN}',
            '{"value": Infinity}',
            '{"value": -Infinity}',
        ):
            with self.subTest(raw=non_finite_raw), self.assertRaises(ValueError):
                reference_vectors.loads_strict_json(non_finite_raw)

        for non_finite_val in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=non_finite_val), self.assertRaises(ValueError):
                reference_vectors.dumps_strict_json({"value": non_finite_val})

        with tempfile.TemporaryDirectory() as tmpdir:
            dup_path = Path(tmpdir) / "duplicate-key.json"
            dup_path.write_text(smuggled_duplicate, encoding="utf-8")
            with self.assertRaises(ValueError):
                reference_vectors.verify_fixture_file(dup_path)

            dup_cli = subprocess.run(
                [sys.executable, "-O", str(SCRIPT_PATH), "--fixture", str(dup_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(dup_cli.returncode, 0)
            self.assertIn("FAIL:", dup_cli.stderr)

            nan_path = Path(tmpdir) / "nan-fixture.json"
            nan_path.write_text(nan_fixture, encoding="utf-8")
            with self.assertRaises(ValueError):
                reference_vectors.verify_fixture_file(nan_path)

            nan_cli = subprocess.run(
                [sys.executable, "-O", str(SCRIPT_PATH), "--fixture", str(nan_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(nan_cli.returncode, 0)
            self.assertIn("FAIL:", nan_cli.stderr)

    def test_verify_fixture_file_accepts_canonical_fixture_and_rejects_mismatch(self) -> None:
        verified = reference_vectors.verify_fixture_file(FIXTURE_PATH)
        self.assertEqual(verified, reference_vectors.vectors())

        mutated = reference_vectors.vectors()
        mutated["format"] = "arkhe-evidence/tampered"
        with tempfile.TemporaryDirectory() as tmpdir:
            mutated_path = Path(tmpdir) / "mutated.json"
            mutated_path.write_text(reference_vectors.dumps_strict_json(mutated), encoding="utf-8")
            with self.assertRaises(ValueError):
                reference_vectors.verify_fixture_file(mutated_path)

    def test_loads_strict_json_rejects_non_object_root(self) -> None:
        with self.assertRaises(TypeError):
            reference_vectors.loads_strict_json("[1, 2, 3]")


if __name__ == "__main__":
    unittest.main()
