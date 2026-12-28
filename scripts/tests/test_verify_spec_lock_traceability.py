"""Testes consumidores fail-closed do grafo de rastreabilidade em `verify_spec_lock.py`."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "verify_spec_lock.py"
MANIFEST_PATH = REPO_ROOT / "docs" / "humanoid" / "humanoid-invariants-v1.json"
SPEC_PATH = REPO_ROOT / "docs" / "humanoid" / "architecture-spec-v1.md"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import verify_spec_lock  # noqa: E402


def _load_canonical_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def _materialize_temp_repo(tmp_dir: Path, manifest: dict[str, Any]) -> tuple[Path, Path, Path]:
    """Cria cópia isolada do manifesto, spec e arquivos de teste citados para mutação segura."""
    manifest_dst = tmp_dir / "docs" / "humanoid" / "humanoid-invariants-v1.json"
    spec_dst = tmp_dir / "docs" / "humanoid" / "architecture-spec-v1.md"
    manifest_dst.parent.mkdir(parents=True, exist_ok=True)
    manifest_dst.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    shutil.copy2(SPEC_PATH, spec_dst)

    copied_files: set[str] = set()
    graph = manifest.get("traceability_graph", {})
    if isinstance(graph, dict):
        for entry in graph.values():
            if not isinstance(entry, dict):
                continue
            rel = entry.get("test_file")
            if isinstance(rel, str) and rel not in copied_files:
                src = REPO_ROOT / rel
                if src.is_file():
                    dst = tmp_dir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                    copied_files.add(rel)

    return tmp_dir, manifest_dst, spec_dst


def _run_verify_cli(
    manifest_path: Path,
    spec_path: Path,
    repo_root: Path,
    extra_args: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable,
        str(SCRIPT_PATH),
        "--manifest",
        str(manifest_path),
        "--spec",
        str(spec_path),
        "--repo-root",
        str(repo_root),
    ]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(cmd, cwd=REPO_ROOT, capture_output=True, text=True, check=False)


def test_fails_closed_when_humanoid_invariant_lacks_consumer_test() -> None:
    """Falha fechado (saída não-zero) se invariante perder mapeamento, arquivo ou símbolo `fn`."""
    base_manifest = _load_canonical_manifest()

    # 1. Remoção de uma invariante do grafo de rastreabilidade deve falhar fechado.
    with tempfile.TemporaryDirectory() as tmp:
        mutated = copy.deepcopy(base_manifest)
        mutated["traceability_graph"].pop("MG-6")
        tmp_root, manifest_path, spec_path = _materialize_temp_repo(Path(tmp), mutated)

        proc = _run_verify_cli(manifest_path, spec_path, tmp_root)
        assert proc.returncode != 0, (
            f"Esperado código não-zero ao omitir MG-6: stdout={proc.stdout!r}"
        )
        assert "FAIL_CLOSED" in proc.stderr
        assert "MG-6" in proc.stderr

    # 2. Remoção do arquivo de teste citado deve falhar fechado.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root, manifest_path, spec_path = _materialize_temp_repo(Path(tmp), base_manifest)
        cg3_file = tmp_root / base_manifest["traceability_graph"]["CG-3"]["test_file"]
        cg3_file.unlink()

        proc = _run_verify_cli(manifest_path, spec_path, tmp_root)
        assert proc.returncode != 0, (
            f"Esperado código não-zero ao remover arquivo de CG-3: stdout={proc.stdout!r}"
        )
        assert "FAIL_CLOSED" in proc.stderr
        assert "CG-3" in proc.stderr

    # 3. Renomeação da função `fn <test_fn>` no arquivo citado deve falhar fechado.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root, manifest_path, spec_path = _materialize_temp_repo(Path(tmp), base_manifest)
        aae1_entry = base_manifest["traceability_graph"]["AAE-1"]
        aae1_file = tmp_root / aae1_entry["test_file"]
        original_source = aae1_file.read_text(encoding="utf-8")
        renamed_source = original_source.replace(
            f"fn {aae1_entry['test_fn']}",
            f"fn {aae1_entry['test_fn']}_renamed",
            1,
        )
        assert renamed_source != original_source
        aae1_file.write_text(renamed_source, encoding="utf-8")

        proc = _run_verify_cli(manifest_path, spec_path, tmp_root)
        assert proc.returncode != 0, (
            f"Esperado código não-zero ao renomear função de AAE-1: stdout={proc.stdout!r}"
        )
        assert "FAIL_CLOSED" in proc.stderr
        assert aae1_entry["test_fn"] in proc.stderr

    # 4. Comentar a função `// fn <test_fn>` também não pode satisfazer a verificação.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root, manifest_path, spec_path = _materialize_temp_repo(Path(tmp), base_manifest)
        pc3_entry = base_manifest["traceability_graph"]["PC-3"]
        pc3_file = tmp_root / pc3_entry["test_file"]
        original_source = pc3_file.read_text(encoding="utf-8")
        commented_source = original_source.replace(
            f"fn {pc3_entry['test_fn']}",
            f"// fn {pc3_entry['test_fn']}",
            1,
        )
        assert commented_source != original_source
        pc3_file.write_text(commented_source, encoding="utf-8")

        proc = _run_verify_cli(manifest_path, spec_path, tmp_root)
        assert proc.returncode != 0, (
            f"Esperado código não-zero ao comentar função de PC-3: stdout={proc.stdout!r}"
        )
        assert "FAIL_CLOSED" in proc.stderr
        assert "PC-3" in proc.stderr


class VerifySpecLockTraceabilityTests(unittest.TestCase):
    """Testes unitários e CLI do grafo de rastreabilidade em `verify_spec_lock.py`."""

    def test_canonical_manifest_passes_verify_spec_lock_cli(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"verify_spec_lock.py falhou contra HEAD: stderr={proc.stderr!r}, stdout={proc.stdout!r}",
        )
        self.assertIn("OK:", proc.stdout)
        self.assertIn("traceability=27/27", proc.stdout)

    def test_consumer_guardrail_fails_closed_when_invariant_lacks_test(self) -> None:
        test_fails_closed_when_humanoid_invariant_lacks_consumer_test()

    def test_fails_closed_when_adr001_is_missing_or_renamed(self) -> None:
        base_manifest = _load_canonical_manifest()

        missing_adr = copy.deepcopy(base_manifest)
        missing_adr["traceability_graph"].pop("ADR-001")
        with self.assertRaises(RuntimeError) as ctx:
            verify_spec_lock.validate_traceability_graph(missing_adr, repo_root=REPO_ROOT)
        self.assertIn("FAIL_CLOSED", str(ctx.exception))
        self.assertIn("ADR-001", str(ctx.exception))

        renamed_adr = copy.deepcopy(base_manifest)
        renamed_adr["traceability_graph"]["ADR-001"]["test_fn"] = "funcao_inexistente_adr001"
        with self.assertRaises(RuntimeError) as ctx:
            verify_spec_lock.validate_traceability_graph(renamed_adr, repo_root=REPO_ROOT)
        self.assertIn("FAIL_CLOSED", str(ctx.exception))
        self.assertIn("ADR-001", str(ctx.exception))

    def test_fails_closed_on_invalid_status_or_path_traversal(self) -> None:
        base_manifest = _load_canonical_manifest()

        invalid_status = copy.deepcopy(base_manifest)
        invalid_status["traceability_graph"]["CG-7"]["status"] = "pending"
        with self.assertRaises(RuntimeError) as ctx:
            verify_spec_lock.validate_traceability_graph(invalid_status, repo_root=REPO_ROOT)
        self.assertIn("FAIL_CLOSED", str(ctx.exception))
        self.assertIn("CG-7", str(ctx.exception))

        traversal = copy.deepcopy(base_manifest)
        traversal["traceability_graph"]["CG-7"]["test_file"] = "../fora_do_repo.rs"
        with self.assertRaises(RuntimeError) as ctx:
            verify_spec_lock.validate_traceability_graph(traversal, repo_root=REPO_ROOT)
        self.assertIn("FAIL_CLOSED", str(ctx.exception))
        self.assertIn("CG-7", str(ctx.exception))

    def test_satellite_spec_lock_mode_works_in_sparse_checkout(self) -> None:
        base_manifest = _load_canonical_manifest()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest_path = tmp_dir / "humanoid-invariants-v1.json"
            spec_path = tmp_dir / "architecture-spec-v1.md"
            lock_path = tmp_dir / "spec.lock.json"

            manifest_path.write_text(json.dumps(base_manifest, indent=2) + "\n", encoding="utf-8")
            shutil.copy2(SPEC_PATH, spec_path)
            lock_data = {
                "schema_version": "humanoid-spec-lock/v1",
                "canonical_repository": base_manifest["canonical_repository"],
                "canonical_document_path": base_manifest["document_path"],
                "document_sha256": base_manifest["document_sha256"],
                "aae_section_sha256": base_manifest["sections"]["AAE-1..AAE-6"]["sha256"],
            }
            lock_path.write_text(json.dumps(lock_data, indent=2) + "\n", encoding="utf-8")

            proc = _run_verify_cli(
                manifest_path,
                spec_path,
                tmp_dir,
                extra_args=["--spec-lock", str(lock_path)],
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Modo satélite --spec-lock falhou em sparse-checkout: stderr={proc.stderr!r}",
            )
            self.assertIn("OK:", proc.stdout)

    def test_rejects_unknown_keys_in_manifest_and_spec_lock(self) -> None:
        base_manifest = _load_canonical_manifest()

        # 1. Chave desconhecida no topo de humanoid-invariants-v1.json deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            mutated_manifest = copy.deepcopy(base_manifest)
            mutated_manifest["unexpected_root_field"] = "forbidden"
            tmp_root, manifest_path, spec_path = _materialize_temp_repo(Path(tmp), mutated_manifest)
            proc = _run_verify_cli(manifest_path, spec_path, tmp_root)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAIL_CLOSED", proc.stderr)
            self.assertIn("unexpected_root_field", proc.stderr)

        # 2. Chave desconhecida em item de traceability_graph deve falhar fechado.
        mutated_entry = copy.deepcopy(base_manifest)
        mutated_entry["traceability_graph"]["MG-6"]["extra_metadata"] = "forbidden"
        with self.assertRaises(RuntimeError) as ctx:
            verify_spec_lock.validate_traceability_graph(
                mutated_entry, repo_root=REPO_ROOT, verify_files=False
            )
        self.assertIn("FAIL_CLOSED", str(ctx.exception))
        self.assertIn("extra_metadata", str(ctx.exception))

        # 3. Chave desconhecida em spec.lock.json deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest_path = tmp_dir / "humanoid-invariants-v1.json"
            spec_path = tmp_dir / "architecture-spec-v1.md"
            lock_path = tmp_dir / "spec.lock.json"
            manifest_path.write_text(json.dumps(base_manifest, indent=2) + "\n", encoding="utf-8")
            shutil.copy2(SPEC_PATH, spec_path)
            lock_data = {
                "schema_version": "humanoid-spec-lock/v1",
                "canonical_repository": base_manifest["canonical_repository"],
                "canonical_document_path": base_manifest["document_path"],
                "document_sha256": base_manifest["document_sha256"],
                "aae_section_sha256": base_manifest["sections"]["AAE-1..AAE-6"]["sha256"],
                "rogue_field": True,
            }
            lock_path.write_text(json.dumps(lock_data, indent=2) + "\n", encoding="utf-8")

            proc = _run_verify_cli(
                manifest_path,
                spec_path,
                tmp_dir,
                extra_args=["--spec-lock", str(lock_path)],
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAIL_CLOSED", proc.stderr)
            self.assertIn("rogue_field", proc.stderr)

    def test_rejects_duplicate_json_keys_fail_closed(self) -> None:
        with self.assertRaises(ValueError) as ctx:
            verify_spec_lock.load_strict_json('{"a": 1, "a": 2}')
        self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # Colisão pós-NFC também deve falhar fechado.
        with self.assertRaises(ValueError) as nfc_ctx:
            verify_spec_lock.load_strict_json('{"caf\\u00e9": 1, "cafe\\u0301": 2}')
        self.assertIn("FAIL_CLOSED", str(nfc_ctx.exception))

        base_manifest = _load_canonical_manifest()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest_path = tmp_dir / "humanoid-invariants-v1.json"
            spec_path = tmp_dir / "architecture-spec-v1.md"
            lock_path = tmp_dir / "spec.lock.json"
            manifest_path.write_text(json.dumps(base_manifest, indent=2) + "\n", encoding="utf-8")
            shutil.copy2(SPEC_PATH, spec_path)

            dup_lock_raw = (
                "{\n"
                '  "schema_version": "humanoid-spec-lock/v1",\n'
                '  "schema_version": "humanoid-spec-lock/v1",\n'
                f'  "canonical_repository": "{base_manifest["canonical_repository"]}",\n'
                f'  "canonical_document_path": "{base_manifest["document_path"]}",\n'
                f'  "document_sha256": "{base_manifest["document_sha256"]}",\n'
                f'  "aae_section_sha256": "{base_manifest["sections"]["AAE-1..AAE-6"]["sha256"]}"\n'
                "}\n"
            )
            lock_path.write_text(dup_lock_raw, encoding="utf-8")
            proc = _run_verify_cli(
                manifest_path,
                spec_path,
                tmp_dir,
                extra_args=["--spec-lock", str(lock_path)],
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAIL_CLOSED", proc.stderr)

    def test_rejects_nan_and_infinity_constants(self) -> None:
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ValueError) as ctx:
                verify_spec_lock.load_strict_json(f'{{"value": {token}}}')
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest_path = tmp_dir / "humanoid-invariants-v1.json"
            spec_path = tmp_dir / "architecture-spec-v1.md"
            shutil.copy2(SPEC_PATH, spec_path)
            manifest_path.write_text(
                '{"schema_version": "humanoid-invariants-manifest/v1", "sections": {"AAE-1..AAE-6": {"start_line": NaN}}}',
                encoding="utf-8",
            )
            proc = _run_verify_cli(manifest_path, spec_path, tmp_dir)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAIL_CLOSED", proc.stderr)

    def test_canonical_spec_lock_and_33dof_urdf_pass_verify_spec_lock_cli(self) -> None:
        lock_path = REPO_ROOT / "docs" / "humanoid" / "spec.lock.json"
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--spec-lock", str(lock_path)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"verify_spec_lock.py --spec-lock falhou contra HEAD: stderr={proc.stderr!r}, stdout={proc.stdout!r}",
        )
        self.assertIn("OK:", proc.stdout)

    def test_fails_closed_when_33dof_urdf_parity_is_tampered_or_removed(self) -> None:
        legacy_urdf = REPO_ROOT / "docs" / "humanoid" / "humanoid-33dof.urdf"
        self.assertFalse(
            legacy_urdf.exists(),
            f"arquivo legado redundante não deve existir: {legacy_urdf}",
        )
        canonical_urdf = (
            REPO_ROOT / "docs" / "humanoid" / "models" / "humanoid_33dof.urdf"
        ).read_text(encoding="utf-8")
        canonical_lock = json.loads(
            (REPO_ROOT / "docs" / "humanoid" / "spec.lock.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            canonical_lock["kinematic_model_path"],
            "docs/humanoid/models/humanoid_33dof.urdf",
        )
        base_manifest = _load_canonical_manifest()

        # 1. Remoção do arquivo URDF deve falhar fechado via --spec-lock.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            manifest_path = tmp_dir / "docs" / "humanoid" / "humanoid-invariants-v1.json"
            spec_path = tmp_dir / "docs" / "humanoid" / "architecture-spec-v1.md"
            lock_path = tmp_dir / "docs" / "humanoid" / "spec.lock.json"
            manifest_path.parent.mkdir(parents=True, exist_ok=True)
            manifest_path.write_text(json.dumps(base_manifest, indent=2) + "\n", encoding="utf-8")
            shutil.copy2(SPEC_PATH, spec_path)
            lock_path.write_text(json.dumps(canonical_lock, indent=2) + "\n", encoding="utf-8")

            proc = _run_verify_cli(
                manifest_path,
                spec_path,
                tmp_dir,
                extra_args=["--spec-lock", str(lock_path)],
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAIL_CLOSED", proc.stderr)

        # 2. Divergência de SHA-256 no URDF deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            urdf_path = Path(tmp) / "humanoid_33dof.urdf"
            urdf_path.write_text(canonical_urdf + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                verify_spec_lock.verify_kinematic_urdf_33dof(
                    urdf_path,
                    expected_sha256=canonical_lock["kinematic_model_sha256"],
                    repo_root=REPO_ROOT,
                )
            self.assertIn("FAIL_CLOSED", str(ctx.exception))
            self.assertIn("SHA-256", str(ctx.exception))

        # 3. Adulterações estruturais/físicas sem checagem de SHA devem falhar fechado.
        mutations = [
            (
                "dof_count_32",
                canonical_urdf.replace(
                    '  <joint name="right_ankle_roll"',
                    '  <ignored_joint name="right_ankle_roll"',
                    1,
                ).replace("</joint>\n</robot>", "</ignored_joint>\n</robot>", 1),
            ),
            (
                "joint_name_divergent",
                canonical_urdf.replace('name="neck_pitch"', 'name="neck_pitch_tampered"', 1),
            ),
            (
                "mass_zero",
                canonical_urdf.replace('mass value="4.000000"', 'mass value="0.000000"', 1),
            ),
            (
                "mass_nan",
                canonical_urdf.replace('mass value="4.000000"', 'mass value="NaN"', 1),
            ),
            (
                "inertia_negative",
                canonical_urdf.replace('izz="0.03533333"', 'izz="-0.01000000"', 1),
            ),
            (
                "torque_non_positive",
                canonical_urdf.replace('effort="120.000000"', 'effort="0.000000"', 1),
            ),
            (
                "collision_missing",
                canonical_urdf.replace("<collision>", "<visual>", 1).replace(
                    "</collision>", "</visual>", 1
                ),
            ),
        ]
        for label, mutated_xml in mutations:
            self.assertNotEqual(mutated_xml, canonical_urdf, f"mutação {label} não alterou o URDF")
            with tempfile.TemporaryDirectory() as tmp:
                urdf_path = Path(tmp) / f"{label}.urdf"
                urdf_path.write_text(mutated_xml, encoding="utf-8")
                with self.assertRaises(
                    RuntimeError, msg=f"mutação {label} deveria falhar fechado"
                ) as ctx:
                    verify_spec_lock.verify_kinematic_urdf_33dof(urdf_path, repo_root=REPO_ROOT)
                self.assertIn("FAIL_CLOSED", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
