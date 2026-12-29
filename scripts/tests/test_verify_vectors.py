"""Testes consumidores fail-closed para `verification/scripts/verify-vectors.py` (contrato AKG-MMR-v2 e C2PA)."""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFICATION_DIR = REPO_ROOT / "verification"
VERIFY_SCRIPT = VERIFICATION_DIR / "scripts" / "verify-vectors.py"
GOLDEN_VECTORS_PATH = VERIFICATION_DIR / "tests" / "golden_vectors.json"
C2PA_MINIMAL_PATH = VERIFICATION_DIR / "vectors" / "c2pa" / "valid-minimal.json"
SPECS_MMR_DIR = REPO_ROOT / "specs" / "mmr"
SPECS_MMR_MANIFEST_PATH = SPECS_MMR_DIR / "MANIFEST.sha256"
SPECS_MMR_GENERATOR_SCRIPT = SPECS_MMR_DIR / "scripts" / "generate_vectors.py"
SPECS_MMR_VERIFY_SCRIPT = SPECS_MMR_DIR / "tests" / "verify_mmr_vectors.py"
SPECS_MMR_GOLDEN_VECTORS_PATH = SPECS_MMR_DIR / "tests" / "golden_vectors.json"
RBB_REFERENCE_VECTORS_PATH = (
    REPO_ROOT / "integration" / "arkhe-rbb" / "python" / "reference_vectors.py"
)


def _run_verify_vectors(script_path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script_path)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _prepare_fixture_workspace(tmp_dir: Path, golden_data: dict) -> Path:
    """Cria uma árvore temporária espelhando `verification/` com `golden_vectors.json` customizado."""
    script_dst = tmp_dir / "scripts" / "verify-vectors.py"
    golden_dst = tmp_dir / "tests" / "golden_vectors.json"
    c2pa_dst = tmp_dir / "vectors" / "c2pa" / "valid-minimal.json"

    script_dst.parent.mkdir(parents=True, exist_ok=True)
    golden_dst.parent.mkdir(parents=True, exist_ok=True)
    c2pa_dst.parent.mkdir(parents=True, exist_ok=True)

    shutil.copy2(VERIFY_SCRIPT, script_dst)
    shutil.copy2(C2PA_MINIMAL_PATH, c2pa_dst)
    golden_dst.write_text(json.dumps(golden_data, indent=2), encoding="utf-8")
    return script_dst


class VerifyVectorsContractTests(unittest.TestCase):
    """Valida que `verify-vectors.py` aceita o contrato AKG-MMR-v2 e falha fechado sob adulteração."""

    def test_verify_vectors_passes_repo_golden_vectors_and_rejects_tampered_c2pa_and_mmr(
        self,
    ) -> None:
        # 1. Execução real nos vetores dourados do repositório deve passar integralmente.
        repo_proc = _run_verify_vectors(VERIFY_SCRIPT)
        self.assertEqual(
            repo_proc.returncode,
            0,
            f"verify-vectors.py deveria passar nos vetores do repositório.\n"
            f"stdout:\n{repo_proc.stdout}\nstderr:\n{repo_proc.stderr}",
        )
        self.assertIn("PASS: static golden-vector contract", repo_proc.stdout)

        base_golden = json.loads(GOLDEN_VECTORS_PATH.read_text(encoding="utf-8"))

        # 2. Adulteração em C2PA-001 (expected_authority=True) deve falhar fechado.
        for polarity in ("positive", "negative"):
            with self.subTest(case=f"c2pa_authority_true_{polarity}"):
                tampered = copy.deepcopy(base_golden)
                c2pa_vec = next(v for v in tampered["vectors"] if v["id"] == "C2PA-001")
                c2pa_vec["standard_cose_sign1"][polarity]["expected_authority"] = True
                with tempfile.TemporaryDirectory() as tmp:
                    script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                    proc = _run_verify_vectors(script_path)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"C2PA-001 com expected_authority=true ({polarity}) deveria falhar fechado",
                )

        # 3. Direção desconhecida em inclusion_proof_directions deve falhar fechado.
        for bad_direction in ("bag", "up", "bag_peak_", "bag_peak_abc"):
            with self.subTest(case=f"mmr_invalid_direction_{bad_direction}"):
                tampered = copy.deepcopy(base_golden)
                mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-3LEAF-001")
                mmr_vec["expected_output"]["proofs"][0]["inclusion_proof_directions"][-1] = (
                    bad_direction
                )
                with tempfile.TemporaryDirectory() as tmp:
                    script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                    proc = _run_verify_vectors(script_path)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"Direção inválida {bad_direction!r} deveria falhar fechado",
                )

        # 4. Divergência de tamanho entre inclusion_proof_hashes e inclusion_proof_directions deve falhar fechado.
        with self.subTest(case="mmr_hashes_directions_length_mismatch"):
            tampered = copy.deepcopy(base_golden)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-001")
            mmr_vec["expected_output"]["proofs"][0]["inclusion_proof_directions"].pop()
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                proc = _run_verify_vectors(script_path)
            self.assertNotEqual(
                proc.returncode,
                0,
                "Divergência de tamanho entre hashes e directions deveria falhar fechado",
            )

        # 5. Campo legado inclusion_proof_kinds em prova AKG-MMR-v2 deve falhar fechado.
        with self.subTest(case="mmr_legacy_inclusion_proof_kinds_rejected"):
            tampered = copy.deepcopy(base_golden)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-001")
            proof = mmr_vec["expected_output"]["proofs"][0]
            proof["inclusion_proof_kinds"] = ["node"] * len(proof["inclusion_proof_hashes"])
            with tempfile.TemporaryDirectory() as tmp:
                script_path = _prepare_fixture_workspace(Path(tmp), tampered)
                proc = _run_verify_vectors(script_path)
            self.assertNotEqual(
                proc.returncode,
                0,
                "Campo legado inclusion_proof_kinds deveria ser rejeitado em modo fail-closed",
            )

    def test_verify_vectors_rejects_duplicate_keys_and_non_finite_json(self) -> None:
        """Rejeita fail-closed chaves duplicadas, colisão pós-NFC e NaN/Infinity/-Infinity em golden_vectors.json e C2PA."""
        raw_golden = GOLDEN_VECTORS_PATH.read_text(encoding="utf-8").strip()
        self.assertTrue(raw_golden.endswith("}"))
        raw_c2pa = C2PA_MINIMAL_PATH.read_text(encoding="utf-8").strip()
        self.assertTrue(raw_c2pa.endswith("}"))

        malicious_suffixes = (
            ("duplicate_key", ', "schema_version": "dup-1", "schema_version": "dup-2"}'),
            ("nfc_collision", ', "caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("nan_constant", ', "bad_metric": NaN}'),
            ("infinity_constant", ', "bad_metric": Infinity}'),
            ("neg_infinity_constant", ', "bad_metric": -Infinity}'),
        )

        for label, suffix in malicious_suffixes:
            with self.subTest(target="golden_vectors.json", case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    script_dst = tmp_path / "scripts" / "verify-vectors.py"
                    golden_dst = tmp_path / "tests" / "golden_vectors.json"
                    c2pa_dst = tmp_path / "vectors" / "c2pa" / "valid-minimal.json"
                    script_dst.parent.mkdir(parents=True, exist_ok=True)
                    golden_dst.parent.mkdir(parents=True, exist_ok=True)
                    c2pa_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(VERIFY_SCRIPT, script_dst)
                    shutil.copy2(C2PA_MINIMAL_PATH, c2pa_dst)
                    golden_dst.write_text(raw_golden[:-1] + suffix + "\n", encoding="utf-8")
                    proc = _run_verify_vectors(script_dst)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"golden_vectors.json com {label} deveria falhar fechado",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

        for label, suffix in malicious_suffixes:
            with self.subTest(target="valid-minimal.json", case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    script_dst = tmp_path / "scripts" / "verify-vectors.py"
                    golden_dst = tmp_path / "tests" / "golden_vectors.json"
                    c2pa_dst = tmp_path / "vectors" / "c2pa" / "valid-minimal.json"
                    script_dst.parent.mkdir(parents=True, exist_ok=True)
                    golden_dst.parent.mkdir(parents=True, exist_ok=True)
                    c2pa_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(VERIFY_SCRIPT, script_dst)
                    shutil.copy2(GOLDEN_VECTORS_PATH, golden_dst)
                    c2pa_dst.write_text(raw_c2pa[:-1] + suffix + "\n", encoding="utf-8")
                    proc = _run_verify_vectors(script_dst)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"valid-minimal.json com {label} deveria falhar fechado",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

    def test_specs_mmr_manifest_and_verifier_pass_under_python_O(self) -> None:
        """Valida manifesto selado specs/mmr e o verificador fail-closed sob `python3 -O`."""
        # (a) Todos os digests em specs/mmr/MANIFEST.sha256 devem existir e conferir em disco.
        self.assertTrue(
            SPECS_MMR_MANIFEST_PATH.is_file(),
            f"Manifesto ausente: {SPECS_MMR_MANIFEST_PATH}",
        )
        manifest_lines = [
            line.strip()
            for line in SPECS_MMR_MANIFEST_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(manifest_lines), 9)
        recorded_paths: set[str] = set()
        for line in manifest_lines:
            expected_digest, rel_path = line.split(maxsplit=1)
            recorded_paths.add(rel_path)
            target = SPECS_MMR_DIR / rel_path
            self.assertTrue(
                target.is_file(),
                f"Entrada do MANIFEST.sha256 inexistente em disco: {rel_path}",
            )
            actual_digest = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(
                actual_digest,
                expected_digest,
                f"Digest SHA-256 divergente para specs/mmr/{rel_path}",
            )
        self.assertIn("scripts/generate_vectors.py", recorded_paths)
        self.assertIn("tests/verify_mmr_vectors.py", recorded_paths)

        # (b) Guarda AST: nem generate_vectors.py nem verify_mmr_vectors.py podem usar assert ou json.loads nu.
        for script_path in (SPECS_MMR_GENERATOR_SCRIPT, SPECS_MMR_VERIFY_SCRIPT):
            source = script_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(script_path))
            assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(
                assert_lines,
                [],
                f"Uso de `assert` proibido (removido sob python3 -O) em {script_path}: linhas {assert_lines}",
            )
            bare_json_lines: list[int] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    is_json_loads = (
                        isinstance(func, ast.Attribute)
                        and isinstance(func.value, ast.Name)
                        and func.value.id == "json"
                        and func.attr in ("loads", "load")
                    ) or (isinstance(func, ast.Name) and func.id in ("loads", "load"))
                    if is_json_loads:
                        kw_names = {kw.arg for kw in node.keywords if kw.arg is not None}
                        if not {"object_pairs_hook", "parse_constant"}.issubset(kw_names):
                            bare_json_lines.append(node.lineno)
            self.assertEqual(
                bare_json_lines,
                [],
                f"Chamada a json.loads/load nu proibida em {script_path}: linhas {bare_json_lines}",
            )

        # (c) `python3 -O specs/mmr/tests/verify_mmr_vectors.py` retorna 0 no fixture canônico.
        canonical_proc = subprocess.run(
            [sys.executable, "-O", str(SPECS_MMR_VERIFY_SCRIPT)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            canonical_proc.returncode,
            0,
            f"verify_mmr_vectors.py sob -O deveria passar no fixture canônico.\n"
            f"stdout:\n{canonical_proc.stdout}\nstderr:\n{canonical_proc.stderr}",
        )
        self.assertIn(
            "PASS: committed MMR vectors are structurally complete for sizes",
            canonical_proc.stdout,
        )

        # (d) Contrato programático `verify_mmr_vectors(golden_path: Path)` exportado pelo módulo.
        spec = importlib.util.spec_from_file_location(
            "specs_mmr_verify_mmr_vectors", SPECS_MMR_VERIFY_SCRIPT
        )
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertTrue(
            hasattr(module, "verify_mmr_vectors"),
            "verify_mmr_vectors.py deve expor a função verify_mmr_vectors(golden_path: Path)",
        )
        verified_sizes = module.verify_mmr_vectors(SPECS_MMR_GOLDEN_VECTORS_PATH)
        self.assertEqual(verified_sizes, [4, 1, 3, 5, 7])

        # (e) `python3 -O ... --vectors <tmp>` rejeita fail-closed corrupção estrutural, JSON F0.1 e provas truncadas.
        raw_mmr = SPECS_MMR_GOLDEN_VECTORS_PATH.read_text(encoding="utf-8").strip()
        self.assertTrue(raw_mmr.endswith("}"))
        base_mmr = json.loads(raw_mmr)

        def _run_specs_mmr_verifier_with_text(golden_text: str) -> subprocess.CompletedProcess[str]:
            with tempfile.TemporaryDirectory() as tmp:
                bad_json = Path(tmp) / "golden_vectors.json"
                bad_json.write_text(golden_text, encoding="utf-8")
                return subprocess.run(
                    [
                        sys.executable,
                        "-O",
                        str(SPECS_MMR_VERIFY_SCRIPT),
                        "--vectors",
                        str(bad_json),
                    ],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    check=False,
                )

        def _mut_status(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["status"] = "PENDING"

        def _mut_proof_count(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["expected_output"]["proofs"].pop()

        def _mut_bad_direction(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["expected_output"]["proofs"][0]["inclusion_proof_directions"][0] = "up"

        def _mut_bad_kind(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["expected_output"]["proofs"][0]["inclusion_proof_kinds"][0] = "leaf"

        def _mut_bad_hash(payload: dict) -> None:
            vec = next(v for v in payload["vectors"] if v["component"] == "WormGraph MMR")
            vec["expected_output"]["proofs"][0]["inclusion_proof_hashes"][0] = "deadbeef"

        for label, mutator in (
            ("status_not_ready", _mut_status),
            ("proof_count_mismatch", _mut_proof_count),
            ("invalid_direction", _mut_bad_direction),
            ("invalid_kind", _mut_bad_kind),
            ("malformed_hash", _mut_bad_hash),
        ):
            with self.subTest(target="specs/mmr", case=label):
                tampered = copy.deepcopy(base_mmr)
                mutator(tampered)
                proc = _run_specs_mmr_verifier_with_text(json.dumps(tampered, indent=2))
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"verify_mmr_vectors.py sob python3 -O deveria rejeitar {label}",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

        for label, suffix in (
            ("duplicate_key", ', "version": "dup-1", "version": "dup-2"}'),
            ("nfc_collision", ', "caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("nan_constant", ', "bad_metric": NaN}'),
            ("infinity_constant", ', "bad_metric": Infinity}'),
            ("neg_infinity_constant", ', "bad_metric": -Infinity}'),
        ):
            with self.subTest(target="specs/mmr_strict_json", case=label):
                proc = _run_specs_mmr_verifier_with_text(raw_mmr[:-1] + suffix + "\n")
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"Fixture specs/mmr com {label} deveria falhar fechado sob python3 -O",
                )
                self.assertIn("FAIL_CLOSED", proc.stderr)

        with self.subTest(case="specs_mmr_truncated_proof_length_mismatch"):
            tampered = copy.deepcopy(base_mmr)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-001")
            mmr_vec["expected_output"]["proofs"][0]["inclusion_proof_hashes"].pop()
            proc = _run_specs_mmr_verifier_with_text(json.dumps(tampered, indent=2))
            self.assertNotEqual(
                proc.returncode,
                0,
                "Prova truncada (divergência de tamanho) deveria falhar fechado sob python3 -O",
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

        with self.subTest(case="specs_mmr_truncated_proof_synchronized_step"):
            tampered = copy.deepcopy(base_mmr)
            mmr_vec = next(v for v in tampered["vectors"] if v["id"] == "MMR-3LEAF-001")
            proof0 = mmr_vec["expected_output"]["proofs"][0]
            proof0["inclusion_proof_hashes"].pop()
            proof0["inclusion_proof_directions"].pop()
            proof0["inclusion_proof_kinds"].pop()
            proc = _run_specs_mmr_verifier_with_text(json.dumps(tampered, indent=2))
            self.assertNotEqual(
                proc.returncode,
                0,
                "Prova truncada sincronizadamente deveria falhar fechado sob python3 -O",
            )
            self.assertIn("FAIL_CLOSED", proc.stderr)

    def test_rbb_reference_vectors_forbids_assert_and_bare_json_loads(self) -> None:
        """Bloqueia via AST qualquer `assert`, `json.loads` nu ou `json.dumps` sem `allow_nan=False` no oráculo RBB."""
        source = RBB_REFERENCE_VECTORS_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(RBB_REFERENCE_VECTORS_PATH))

        json_module_aliases: set[str] = {"json"}
        loads_aliases: set[str] = set()
        dumps_aliases: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json":
                        json_module_aliases.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module == "json":
                for alias in node.names:
                    if alias.name in {"loads", "load"}:
                        loads_aliases.add(alias.asname or alias.name)
                    elif alias.name in {"dumps", "dump"}:
                        dumps_aliases.add(alias.asname or alias.name)

        violations: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                violations.append(
                    f"linha {node.lineno}: ast.Assert proibido em {RBB_REFERENCE_VECTORS_PATH.name} (ignorado sob python -O)"
                )
            elif isinstance(node, ast.Call):
                is_json_loads = (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"loads", "load"}
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in json_module_aliases
                ) or (isinstance(node.func, ast.Name) and node.func.id in loads_aliases)

                if is_json_loads:
                    kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
                    for required_kw in ("object_pairs_hook", "parse_constant"):
                        val = kw_map.get(required_kw)
                        if val is None or (isinstance(val, ast.Constant) and val.value is None):
                            violations.append(
                                f"linha {node.lineno}: chamada nua a json.loads/load sem {required_kw} estrito"
                            )

                is_json_dumps = (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"dumps", "dump"}
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in json_module_aliases
                ) or (isinstance(node.func, ast.Name) and node.func.id in dumps_aliases)

                if is_json_dumps:
                    kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}
                    allow_nan = kw_map.get("allow_nan")
                    if not (isinstance(allow_nan, ast.Constant) and allow_nan.value is False):
                        violations.append(
                            f"linha {node.lineno}: chamada a json.dumps/dump sem allow_nan=False"
                        )

        self.assertEqual(
            violations,
            [],
            "Violações fail-closed detectadas via AST em integration/arkhe-rbb/python/reference_vectors.py:\n"
            + "\n".join(violations),
        )


if __name__ == "__main__":
    unittest.main()
