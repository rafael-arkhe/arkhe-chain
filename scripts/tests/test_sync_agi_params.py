"""Testes unitários para scripts/sync_agi_params.py (verificação fail-closed do bundle formal)."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SYNC_SCRIPT = ROOT / "scripts" / "sync_agi_params.py"
FORMAL_SCRIPTS_FOR_AST_GUARD = (
    "scripts/sync_agi_params.py",
    "scripts/verify_lake_module_coverage.py",
    "scripts/check_lean_bridge_verdict_parity.py",
    "scripts/sync_constitutional_invariants.py",
)


def _find_direct_json_load_calls(source: str, filename: str) -> list[str]:
    """Inspeciona AST Python e sinaliza qualquer chamada direta a `json.load`/`json.loads`."""
    tree = ast.parse(source, filename=filename)
    json_module_aliases: set[str] = set()
    json_load_fn_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                if alias.name in ("load", "loads"):
                    json_load_fn_aliases.add(alias.asname or alias.name)

    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in ("load", "loads")
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in json_module_aliases
        ):
            violations.append(f"{filename}:{node.lineno}")
        elif isinstance(node.func, ast.Name) and node.func.id in json_load_fn_aliases:
            violations.append(f"{filename}:{node.lineno}")
    return violations


class SyncAgiParamsTests(unittest.TestCase):
    def test_check_passes_on_repository(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SYNC_SCRIPT), "--check"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("ok:", proc.stdout)

    def test_check_fails_closed_on_bundle_hash_mismatch(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))

            vendor_src = ROOT / lock["cache_path"]
            vendor_dst = tmp_root / lock["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(vendor_src, vendor_dst)

            # Adultera o digest esperado no lockfile
            lock["bundle_sha256"] = "0" * 64
            lock_dst.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")

            loaded_lock = sync_agi_params.load_lockfile(lock_dst)
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: SHA-256"):
                sync_agi_params.load_verified_bundle_files(tmp_root, loaded_lock)

    def test_check_fails_closed_on_tampered_tarball_bytes(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / "formal" / "bundle.lock.json", lock_dst)

            lock = sync_agi_params.load_lockfile(lock_dst)
            vendor_dst = tmp_root / lock["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            vendor_dst.write_bytes(b"corrupted-tarball-payload")

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: SHA-256"):
                sync_agi_params.load_verified_bundle_files(tmp_root, lock)

    def test_check_verifies_lean_kernel_params_drift(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))
            for rel in (
                "formal/bundle.lock.json",
                lock["cache_path"],
                "formal/lean-llm-agi/AGIKernel.lean",
                "formal/lean-llm-agi/lakefile.toml",
                "formal/lean-llm-agi/lean-toolchain",
                "formal/lean-llm-agi/build-manifest.json",
                "verification/artifacts/arkhe_verify_invariants.wasm",
                "verification/artifacts/arkhe_verify_invariants.sha256.json",
            ):
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)

            self.assertEqual(sync_agi_params.main(["--generate", "--root", str(tmp_root)]), 0)
            self.assertEqual(sync_agi_params.main(["--check", "--root", str(tmp_root)]), 0)

            lean_params = tmp_root / "formal" / "lean-llm-agi" / "AGIKernelParams.lean"
            lean_params.write_text(
                lean_params.read_text(encoding="utf-8").replace(
                    "def CONTRACTION_FACTOR_NAT : Nat := 900000",
                    "def CONTRACTION_FACTOR_NAT : Nat := 500000",
                ),
                encoding="utf-8",
            )
            self.assertEqual(sync_agi_params.main(["--check", "--root", str(tmp_root)]), 1)

    def test_build_manifest_and_lean_headers_match_bundle(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        lock = sync_agi_params.load_lockfile(ROOT / "formal" / "bundle.lock.json")
        bundle_files = sync_agi_params.load_verified_bundle_files(ROOT, lock)
        params = sync_agi_params.parse_agi_params(bundle_files["agi_params.json"])
        abi = sync_agi_params.parse_abi_manifest(bundle_files["agi_kernel_abi.json"])

        # Valida que os arquivos versionados no repositório correspondem ao bundle canônico
        lean_params_text = (ROOT / sync_agi_params.LEAN_PARAMS_REL).read_text(encoding="utf-8")
        self.assertEqual(lean_params_text, sync_agi_params.render_lean_params_module(params))
        self.assertIn("def kernel_contraction_factor : ℝ := 0.9", lean_params_text)
        self.assertIn("def kernel_max_safety_drop : ℝ := 0.05", lean_params_text)
        self.assertIn("def kernel_max_utility_drop : ℝ := 0.05", lean_params_text)

        c_header_text = (ROOT / sync_agi_params.C_HEADER_REL).read_text(encoding="utf-8")
        self.assertEqual(c_header_text, sync_agi_params.render_c_header(params, abi))
        self.assertIn("#define ARKHE_AGI_CONTRACTION_FACTOR_E6    900000ULL", c_header_text)
        self.assertIn("#define ARKHE_AGI_MAX_SAFETY_DROP_E6       50000ULL", c_header_text)
        self.assertIn("#define ARKHE_AGI_MAX_UTILITY_DROP_E6      50000ULL", c_header_text)

        sync_agi_params.verify_build_manifest_parity(ROOT, abi, lock=lock)

        # Valida detecção fail-closed de deriva de hash em build-manifest.json
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            for rel in (
                "formal/lean-llm-agi/AGIKernel.lean",
                "formal/lean-llm-agi/AGIKernelParams.lean",
                "formal/lean-llm-agi/agi_validators.h",
                "formal/lean-llm-agi/lakefile.toml",
                "formal/lean-llm-agi/lean-toolchain",
                "formal/lean-llm-agi/build-manifest.json",
            ):
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)

            manifest_path = tmp_root / sync_agi_params.BUILD_MANIFEST_REL
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["sources"]["AGIKernelParams.lean"]["sha256"] = "0" * 64
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: SHA-256 divergente"):
                sync_agi_params.verify_build_manifest_parity(tmp_root, abi, lock=lock)

    def test_load_lockfile_rejects_v1_schema_and_missing_trusted_base_manifest(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            base_lock = json.loads(
                (ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8")
            )

            v1_lock = dict(base_lock, schema_version="arkhe-formal-bundle-lock-v1")
            lock_dst.write_text(json.dumps(v1_lock, indent=2) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: schema_version inválido"):
                sync_agi_params.load_lockfile(lock_dst)

            no_tbm = dict(base_lock, schema_version="arkhe-formal-bundle-lock-v2")
            no_tbm.pop("trusted_base_manifest", None)
            lock_dst.write_text(json.dumps(no_tbm, indent=2) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(
                ValueError, "FAIL_CLOSED: bloco obrigatório 'trusted_base_manifest'"
            ):
                sync_agi_params.load_lockfile(lock_dst)

    def test_load_verified_bundle_rejects_tampered_trusted_base_manifest(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock = sync_agi_params.load_lockfile(ROOT / "formal" / "bundle.lock.json")
            vendor_dst = tmp_root / lock["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / lock["cache_path"], vendor_dst)

            for field in ("source_hash", "binary_hash", "proof_hash", "axioms_manifest_hash"):
                tampered_lock = json.loads(json.dumps(lock))
                tampered_lock["trusted_base_manifest"][field] = "a" * 64
                with self.assertRaisesRegex(
                    ValueError, f"FAIL_CLOSED: divergência em trusted_base_manifest\\.{field}"
                ):
                    sync_agi_params.load_verified_bundle_files(tmp_root, tampered_lock)

    def test_wasm_and_build_manifests_enforce_trusted_base_sha256_parity(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock = sync_agi_params.load_lockfile(ROOT / "formal" / "bundle.lock.json")
            for rel in (
                "formal/bundle.lock.json",
                lock["cache_path"],
                "formal/lean-llm-agi/AGIKernel.lean",
                "formal/lean-llm-agi/lakefile.toml",
                "formal/lean-llm-agi/lean-toolchain",
                "formal/lean-llm-agi/build-manifest.json",
                "verification/artifacts/arkhe_verify_invariants.wasm",
                "verification/artifacts/arkhe_verify_invariants.sha256.json",
            ):
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)

            self.assertEqual(sync_agi_params.main(["--generate", "--root", str(tmp_root)]), 0)
            self.assertEqual(sync_agi_params.main(["--check", "--root", str(tmp_root)]), 0)

            expected_tb_sha = sync_agi_params.compute_trusted_base_sha256(
                lock["trusted_base_manifest"]
            )
            wasm_manifest_path = tmp_root / sync_agi_params.WASM_MANIFEST_REL
            build_manifest_path = tmp_root / sync_agi_params.BUILD_MANIFEST_REL
            wasm_manifest = json.loads(wasm_manifest_path.read_text(encoding="utf-8"))
            build_manifest = json.loads(build_manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(wasm_manifest.get("trusted_base_sha256"), expected_tb_sha)
            self.assertEqual(build_manifest.get("trusted_base_sha256"), expected_tb_sha)

            # Remover trusted_base_sha256 do manifesto WASM deve falhar fechado
            wasm_manifest.pop("trusted_base_sha256")
            wasm_manifest_path.write_text(
                json.dumps(wasm_manifest, indent=2) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: .*trusted_base_sha256"):
                sync_agi_params.verify_wasm_manifest_parity(tmp_root, lock)

            # Adulterar trusted_base_sha256 em build-manifest.json deve falhar fechado
            build_manifest["trusted_base_sha256"] = "b" * 64
            build_manifest_path.write_text(
                json.dumps(build_manifest, indent=2) + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: .*trusted_base_sha256"):
                sync_agi_params.verify_build_manifest_parity(tmp_root, lock=lock)

    def _base_valid_params(self) -> dict[str, float]:
        return {
            "safety_floor": 0.8,
            "utility_floor": 0.7,
            "robustness_floor": 0.5,
            "explainability_center": 0.5,
            "explainability_max_variance": 0.1,
            "capability_ceiling": 1.0,
            "max_step_delta": 0.1,
            "perturbation_tolerance": 0.25,
            "sharp_warmup_perturbation_tolerance": 0.5,
            "small_ensemble_explore_perturbation_tolerance": 0.35,
            "rsi_decay_rate": 0.5,
            "rsi_max_score_drop": 0.15,
            "kernel_contraction_factor": 0.9,
            "kernel_max_safety_drop": 0.05,
            "kernel_max_utility_drop": 0.05,
            "perturbation_budget": 0.05,
            "max_weight_norm": 25.0,
            "min_sech2_alive_frac": 0.05,
            "max_goal_drift": 0.05,
            "preference_consistency_floor": 0.85,
            "meta_max_generalization_gap": 0.1,
            "causal_intervention_max_error": 0.05,
            "max_spectral_norm": 2.51,
            "max_lipschitz_bound": 10.0,
            "max_ibp_radius": 0.5,
            "max_meta_drift": 5.0,
        }

    def test_parse_agi_params_rejects_unsatisfiable_contraction_and_excessive_safety_drop(
        self,
    ) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        valid = self._base_valid_params()
        parsed = sync_agi_params.parse_agi_params(json.dumps(valid).encode("utf-8"))
        self.assertEqual(str(parsed["kernel_contraction_factor"]), "0.9")
        self.assertEqual(str(parsed["kernel_max_safety_drop"]), "0.05")
        self.assertEqual(str(parsed["rsi_decay_rate"]), "0.5")
        self.assertEqual(str(parsed["rsi_max_score_drop"]), "0.15")

        bad_contraction = dict(valid, kernel_contraction_factor=0.5, max_step_delta=0.1)
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:.*insatisfazíveis"):
            sync_agi_params.parse_agi_params(json.dumps(bad_contraction).encode("utf-8"))

        bad_safety_drop = dict(valid, kernel_max_safety_drop=0.15)
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:.*kernel_max_safety_drop"):
            sync_agi_params.parse_agi_params(json.dumps(bad_safety_drop).encode("utf-8"))

        bad_utility_drop = dict(valid, kernel_max_utility_drop=0.06)
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:.*kernel_max_utility_drop"):
            sync_agi_params.parse_agi_params(json.dumps(bad_utility_drop).encode("utf-8"))

    def test_load_verified_bundle_rejects_manifest_source_rev_mismatch(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_dst = tmp_root / "formal" / "bundle.lock.json"
            lock_dst.parent.mkdir(parents=True, exist_ok=True)
            lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))

            vendor_src = ROOT / lock["cache_path"]
            vendor_dst = tmp_root / lock["cache_path"]
            vendor_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(vendor_src, vendor_dst)

            # Adultera source_rev no lockfile mantendo hashes intactos
            lock["source_rev"] = "f" * 40
            lock_dst.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")

            loaded_lock = sync_agi_params.load_lockfile(lock_dst)
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: proveniência divergente"):
                sync_agi_params.load_verified_bundle_files(tmp_root, loaded_lock)

    def test_verify_upstream_arkhe_provenance_fails_on_missing_or_mismatched_rev(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        lock = sync_agi_params.load_lockfile(ROOT / "formal" / "bundle.lock.json")
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: diretório upstream arkhe ausente"):
            sync_agi_params.verify_upstream_arkhe_provenance(
                lock, Path("/tmp/nonexistent-arkhe-upstream-dir")
            )

    def test_verify_bundle_provenance_rejects_source_rev_mismatch(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        lock = sync_agi_params.load_lockfile(ROOT / "formal" / "bundle.lock.json")
        bundle_files = sync_agi_params.load_verified_bundle_files(ROOT, lock)
        sync_agi_params.verify_bundle_provenance(lock, bundle_files)

        drifted_lock = dict(lock, source_rev="a" * 40)
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: proveniência divergente"):
            sync_agi_params.verify_bundle_provenance(drifted_lock, bundle_files)

    def test_verify_upstream_arkhe_parity_detects_param_drift(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        lock = sync_agi_params.load_lockfile(ROOT / "formal" / "bundle.lock.json")
        bundle_files = sync_agi_params.load_verified_bundle_files(ROOT, lock)
        with tempfile.TemporaryDirectory() as tmpdir:
            upstream = Path(tmpdir)
            (upstream / "agi_params.json").write_bytes(bundle_files["agi_params.json"])
            (upstream / "agi_kernel_abi.json").write_bytes(bundle_files["agi_kernel_abi.json"])
            vec_dst = upstream / "lean-llm-agi" / "agi_kernel_vectors.json"
            vec_dst.parent.mkdir(parents=True, exist_ok=True)
            vec_dst.write_bytes(bundle_files["agi_kernel_vectors.json"])

            sync_agi_params.verify_upstream_arkhe_parity(upstream, lock)

            # Simula drift upstream (0.50 em vez de 0.90)
            tampered = bundle_files["agi_params.json"].replace(b"0.9", b"0.5", 1)
            (upstream / "agi_params.json").write_bytes(tampered)
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED: divergência entre upstream"):
                sync_agi_params.verify_upstream_arkhe_parity(upstream, lock)

    def test_build_manifest_source_hashes_match_repository(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        lean_dir = ROOT / "formal" / "lean-llm-agi"
        manifest_path = lean_dir / "build-manifest.json"
        self.assertTrue(manifest_path.is_file(), msg=f"Manifesto ausente: {manifest_path}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        sources = manifest.get("sources")
        self.assertIsInstance(sources, dict)
        self.assertTrue(sources, msg="Mapa 'sources' vazio em build-manifest.json")
        self.assertIn(
            "lakefile.toml",
            sources,
            msg="Entrada obrigatória 'lakefile.toml' ausente em build-manifest.json",
        )

        lakefile_text = (lean_dir / "lakefile.toml").read_text(encoding="utf-8")
        self.assertIn(
            "AacaA3LogisticConvexity",
            lakefile_text,
            msg="Alvo 'AacaA3LogisticConvexity' ausente em formal/lean-llm-agi/lakefile.toml",
        )

        for rel, meta in sources.items():
            source_path = lean_dir / rel
            self.assertTrue(
                source_path.is_file(),
                msg=f"Fonte ausente listada em build-manifest.json: {rel}",
            )
            actual_sha256 = hashlib.sha256(source_path.read_bytes()).hexdigest()
            self.assertEqual(
                actual_sha256,
                meta["sha256"],
                msg=(
                    f"Divergência de SHA-256 em build-manifest.json para {rel}: "
                    f"esperado {meta['sha256']}, obtido {actual_sha256}"
                ),
            )

        # Qualquer divergência de SHA-256 em lakefile.toml deve falhar fechado (rc=1)
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))
            for rel in (
                "formal/bundle.lock.json",
                lock["cache_path"],
                "formal/lean-llm-agi/AGIKernel.lean",
                "formal/lean-llm-agi/lakefile.toml",
                "formal/lean-llm-agi/lean-toolchain",
                "formal/lean-llm-agi/build-manifest.json",
                "verification/artifacts/arkhe_verify_invariants.wasm",
                "verification/artifacts/arkhe_verify_invariants.sha256.json",
            ):
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)

            self.assertEqual(sync_agi_params.main(["--generate", "--root", str(tmp_root)]), 0)
            self.assertEqual(sync_agi_params.main(["--check", "--root", str(tmp_root)]), 0)

            tmp_lakefile = tmp_root / "formal" / "lean-llm-agi" / "lakefile.toml"
            tmp_lakefile.write_text(
                tmp_lakefile.read_text(encoding="utf-8") + "\n# drift-regression-guard\n",
                encoding="utf-8",
            )
            self.assertEqual(sync_agi_params.main(["--check", "--root", str(tmp_root)]), 1)

    def test_check_fails_closed_on_lakefile_toml_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock = json.loads((ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8"))
            for rel in (
                "formal/bundle.lock.json",
                lock["cache_path"],
                "formal/lean-llm-agi/AGIKernel.lean",
                "formal/lean-llm-agi/lakefile.toml",
                "formal/lean-llm-agi/lean-toolchain",
                "formal/lean-llm-agi/build-manifest.json",
                "verification/artifacts/arkhe_verify_invariants.wasm",
                "verification/artifacts/arkhe_verify_invariants.sha256.json",
            ):
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / rel, dst)

            gen_proc = subprocess.run(
                [sys.executable, str(SYNC_SCRIPT), "--generate", "--root", str(tmp_root)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(gen_proc.returncode, 0, msg=gen_proc.stdout + gen_proc.stderr)

            ok_proc = subprocess.run(
                [sys.executable, str(SYNC_SCRIPT), "--check", "--root", str(tmp_root)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

            # Simula adição de uma nova [[lean_lib]] em lakefile.toml sem regenerar build-manifest.json
            lakefile_path = tmp_root / "formal" / "lean-llm-agi" / "lakefile.toml"
            lakefile_path.write_text(
                lakefile_path.read_text(encoding="utf-8")
                + '\n[[lean_lib]]\nname = "SimulatedDriftLib"\n',
                encoding="utf-8",
            )

            drift_proc = subprocess.run(
                [sys.executable, str(SYNC_SCRIPT), "--check", "--root", str(tmp_root)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(drift_proc.returncode, 1, msg=drift_proc.stdout + drift_proc.stderr)
            self.assertIn("FAIL_CLOSED: SHA-256 divergente", drift_proc.stderr)
            self.assertIn("lakefile.toml", drift_proc.stderr)

    def test_formal_scripts_ast_forbids_direct_json_load_calls(self) -> None:
        """Guarda estrutural (AST): proíbe `json.load`/`json.loads` direto nos 4 scripts formais."""
        # Anti-vacuidade: o detector deve flagrar chamadas diretas via módulo, alias ou import direto.
        self.assertEqual(
            _find_direct_json_load_calls("import json\nx = json.loads(raw)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_direct_json_load_calls("import json\nx = json.load(fp)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_direct_json_load_calls("import json as j\nx = j.loads(raw)\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_direct_json_load_calls(
                "from json import loads as jl\nx = jl(raw)\n", "<synthetic>"
            ),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_direct_json_load_calls(
                "from verify_federation_contract import loads_strict_json_object\n"
                "x = loads_strict_json_object(raw)\n",
                "<synthetic>",
            ),
            [],
        )

        violations: list[str] = []
        for rel_path in FORMAL_SCRIPTS_FOR_AST_GUARD:
            script_path = ROOT / rel_path
            self.assertTrue(script_path.is_file(), f"Script formal ausente: {script_path}")
            violations.extend(
                _find_direct_json_load_calls(script_path.read_text(encoding="utf-8"), rel_path)
            )

        self.assertEqual(
            violations,
            [],
            "Chamadas diretas a `json.load`/`json.loads` detectadas nos scripts formais "
            f"(migre para `loads_strict_json_object` de `verify_federation_contract`): {violations}",
        )

    def test_f01_strict_json_rejects_duplicate_keys_nfc_and_non_finite(self) -> None:
        """Rejeita fail-closed chaves duplicadas, colisão pós-NFC, NaN/Infinity e raiz não-objeto."""
        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        malicious_payloads = (
            ("duplicate_key", '{"safety_floor": 0.8, "safety_floor": 0.5}'),
            ("nfc_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("nan_constant", '{"safety_floor": NaN}'),
            ("infinity_constant", '{"safety_floor": Infinity}'),
            ("neg_infinity_constant", '{"safety_floor": -Infinity}'),
            ("non_object_root", '["not-an-object"]'),
        )

        for label, raw_json in malicious_payloads:
            with self.subTest(target="parse_agi_params", case=label):
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    sync_agi_params.parse_agi_params(raw_json.encode("utf-8"))

            with self.subTest(target="parse_abi_manifest", case=label):
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    sync_agi_params.parse_abi_manifest(raw_json.encode("utf-8"))

            with (
                self.subTest(target="load_lockfile", case=label),
                tempfile.TemporaryDirectory() as tmp,
            ):
                lock_path = Path(tmp) / "bundle.lock.json"
                lock_path.write_text(raw_json, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    sync_agi_params.load_lockfile(lock_path)

            with (
                self.subTest(target="verify_build_manifest_parity", case=label),
                tempfile.TemporaryDirectory() as tmp,
            ):
                tmp_root = Path(tmp)
                manifest_path = tmp_root / sync_agi_params.BUILD_MANIFEST_REL
                manifest_path.parent.mkdir(parents=True, exist_ok=True)
                manifest_path.write_text(raw_json, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    sync_agi_params.verify_build_manifest_parity(tmp_root)

            with (
                self.subTest(target="verify_wasm_manifest_parity", case=label),
                tempfile.TemporaryDirectory() as tmp,
            ):
                tmp_root = Path(tmp)
                wasm_manifest = tmp_root / sync_agi_params.WASM_MANIFEST_REL
                wasm_artifact = tmp_root / sync_agi_params.WASM_ARTIFACT_REL
                wasm_manifest.parent.mkdir(parents=True, exist_ok=True)
                wasm_manifest.write_text(raw_json, encoding="utf-8")
                wasm_artifact.write_bytes(b"\x00asm")
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    sync_agi_params.verify_wasm_manifest_parity(
                        tmp_root, {"bundle_sha256": "0" * 64}
                    )

    def test_strict_json_f01_rejects_duplicate_keys_nfc_collisions_and_nan(self) -> None:
        from decimal import Decimal

        sys.path.insert(0, str(ROOT / "scripts"))
        try:
            import sync_agi_params
        finally:
            sys.path.pop(0)

        def _inject_before_closing_brace(raw_json: str, fragment: str) -> str:
            idx = raw_json.rfind("}")
            self.assertNotEqual(idx, -1)
            return f"{raw_json[:idx]}, {fragment}{raw_json[idx:]}"

        f01_injections = (
            ("duplicate_key", '"schema_version": "dup"'),
            ("nfc_collision", '"caf\\u00e9": 1, "cafe\\u0301": 2'),
            ("nan_constant", '"bad_float": NaN'),
        )

        base_lock_text = (ROOT / "formal" / "bundle.lock.json").read_text(encoding="utf-8")
        base_params_text = json.dumps(self._base_valid_params())
        base_build_manifest_text = (ROOT / sync_agi_params.BUILD_MANIFEST_REL).read_text(
            encoding="utf-8"
        )

        # Preserva parse_float=Decimal em parse_agi_params
        parsed_valid = sync_agi_params.parse_agi_params(base_params_text.encode("utf-8"))
        self.assertIsInstance(parsed_valid["safety_floor"], Decimal)
        self.assertEqual(parsed_valid["safety_floor"], Decimal("0.8"))

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            lock_path = tmp_root / "formal" / "bundle.lock.json"
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            build_manifest_path = tmp_root / sync_agi_params.BUILD_MANIFEST_REL
            build_manifest_path.parent.mkdir(parents=True, exist_ok=True)

            for case_name, fragment in f01_injections:
                with self.subTest(target="bundle.lock.json", case=case_name):
                    lock_path.write_text(
                        _inject_before_closing_brace(base_lock_text, fragment),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        sync_agi_params.load_lockfile(lock_path)

                with self.subTest(target="agi_params.json", case=case_name):
                    params_fragment = (
                        '"safety_floor": 0.9' if case_name == "duplicate_key" else fragment
                    )
                    mutated_params = _inject_before_closing_brace(base_params_text, params_fragment)
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        sync_agi_params.parse_agi_params(mutated_params.encode("utf-8"))

                with self.subTest(target="build-manifest.json", case=case_name):
                    build_manifest_path.write_text(
                        _inject_before_closing_brace(base_build_manifest_text, fragment),
                        encoding="utf-8",
                    )
                    with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                        sync_agi_params.verify_build_manifest_parity(tmp_root)


if __name__ == "__main__":
    unittest.main()
