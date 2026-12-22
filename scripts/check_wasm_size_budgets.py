#!/usr/bin/env python3
"""Gate local de orçamento de tamanho de bundles WASM (`wasm-release`).

Compila os crates WASM declarados em `verification/wasm-size-budgets.json` sob
o perfil `wasm-release` (`wasm32-unknown-unknown`) e falha fechado caso algum
artefato `.wasm` esteja ausente ou exceda o limite em bytes configurado.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "verification" / "wasm-size-budgets.json"
WASM_OPT_FLAGS = [
    "-Oz",
    "--strip-debug",
    "--enable-bulk-memory",
    "--enable-nontrapping-float-to-int",
    "--enable-sign-ext",
    "--enable-mutable-globals",
    "--enable-multivalue",
    "--enable-reference-types",
]


@dataclass(frozen=True)
class CrateBudget:
    """Orçamento de tamanho para um crate WASM."""

    crate_id: str
    package: str
    manifest_path: str
    artifact: str
    baseline_raw_bytes: int
    max_raw_bytes: int
    max_opt_bytes: int | None = None


@dataclass(frozen=True)
class BudgetManifest:
    """Manifesto canônico de orçamentos WASM."""

    schema_version: int
    profile: str
    target: str
    crates: tuple[CrateBudget, ...]


@dataclass(frozen=True)
class CrateMeasurement:
    """Resultado da medição de um artefato WASM."""

    crate_id: str
    package: str
    artifact_path: Path
    raw_bytes: int
    max_raw_bytes: int
    opt_bytes: int | None
    max_opt_bytes: int | None
    ok: bool
    error: str | None = None


def load_manifest(path: Path, repo_root: Path = ROOT) -> BudgetManifest:
    """Carrega e valida o manifesto de orçamentos WASM em modo fail-closed."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"falha ao ler manifesto WASM {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("manifesto WASM deve ser um objeto JSON")
    if data.get("schema_version") != 1:
        raise ValueError(f"schema_version não suportado: {data.get('schema_version')!r}")

    profile = data.get("profile")
    target = data.get("target")
    if profile != "wasm-release":
        raise ValueError(f"perfil inválido no manifesto WASM: {profile!r}")
    if target != "wasm32-unknown-unknown":
        raise ValueError(f"target inválido no manifesto WASM: {target!r}")

    raw_crates = data.get("crates")
    if not isinstance(raw_crates, list) or not raw_crates:
        raise ValueError("campo 'crates' deve ser uma lista não vazia")

    seen_ids: set[str] = set()
    seen_pkgs: set[str] = set()
    crates: list[CrateBudget] = []
    for entry in raw_crates:
        if not isinstance(entry, dict):
            raise ValueError("cada entrada em 'crates' deve ser um objeto JSON")
        crate_id = entry.get("id")
        package = entry.get("package")
        manifest_path = entry.get("manifest_path")
        artifact = entry.get("artifact")
        baseline_raw = entry.get("baseline_raw_bytes")
        max_raw = entry.get("max_raw_bytes")
        max_opt = entry.get("max_opt_bytes")

        for field_name, value in [
            ("id", crate_id),
            ("package", package),
            ("manifest_path", manifest_path),
            ("artifact", artifact),
        ]:
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"campo obrigatório '{field_name}' inválido: {value!r}")

        if not isinstance(baseline_raw, int) or baseline_raw <= 0:
            raise ValueError(f"baseline_raw_bytes inválido para {crate_id}: {baseline_raw!r}")
        if not isinstance(max_raw, int) or max_raw <= 0:
            raise ValueError(f"max_raw_bytes inválido para {crate_id}: {max_raw!r}")
        if max_opt is not None and (not isinstance(max_opt, int) or max_opt <= 0):
            raise ValueError(f"max_opt_bytes inválido para {crate_id}: {max_opt!r}")

        if crate_id in seen_ids or package in seen_pkgs:
            raise ValueError(f"crate duplicado no manifesto: {crate_id} / {package}")
        seen_ids.add(crate_id)
        seen_pkgs.add(package)

        if not (repo_root / manifest_path).is_file():
            raise ValueError(f"Cargo.toml inexistente para {crate_id}: {manifest_path}")

        crates.append(
            CrateBudget(
                crate_id=crate_id,
                package=package,
                manifest_path=manifest_path,
                artifact=artifact,
                baseline_raw_bytes=baseline_raw,
                max_raw_bytes=max_raw,
                max_opt_bytes=max_opt,
            )
        )

    return BudgetManifest(
        schema_version=1,
        profile=profile,
        target=target,
        crates=tuple(crates),
    )


def resolve_target_dir(repo_root: Path) -> Path:
    """Resolve o diretório `target` respeitando `CARGO_TARGET_DIR`."""
    env_dir = os.environ.get("CARGO_TARGET_DIR")
    if env_dir:
        return Path(env_dir)
    return repo_root / "target"


def build_wasm_crate(crate: CrateBudget, manifest: BudgetManifest, repo_root: Path) -> None:
    """Compila um crate WASM com `--locked --profile wasm-release`."""
    cmd = [
        "cargo",
        "build",
        "--locked",
        "--profile",
        manifest.profile,
        "--target",
        manifest.target,
        "-p",
        crate.package,
        "--lib",
    ]
    subprocess.run(cmd, cwd=repo_root, check=True)


def measure_opt_bytes(raw_wasm: Path) -> int | None:
    """Mede tamanho pós-`wasm-opt -Oz` quando `wasm-opt` está disponível."""
    wasm_opt = shutil.which("wasm-opt")
    if not wasm_opt:
        return None
    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = Path(tmpdir) / raw_wasm.name
        subprocess.run(
            [wasm_opt, *WASM_OPT_FLAGS, str(raw_wasm), "-o", str(out_path)],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        return out_path.stat().st_size


def evaluate_crate(
    crate: CrateBudget,
    manifest: BudgetManifest,
    target_dir: Path,
    *,
    run_wasm_opt: bool = False,
) -> CrateMeasurement:
    """Avalia o artefato `.wasm` contra os limites de orçamento do manifesto."""
    artifact_path = target_dir / manifest.target / manifest.profile / crate.artifact
    if not artifact_path.is_file():
        return CrateMeasurement(
            crate_id=crate.crate_id,
            package=crate.package,
            artifact_path=artifact_path,
            raw_bytes=0,
            max_raw_bytes=crate.max_raw_bytes,
            opt_bytes=None,
            max_opt_bytes=crate.max_opt_bytes,
            ok=False,
            error=f"artefato WASM ausente: {artifact_path}",
        )

    raw_bytes = artifact_path.stat().st_size
    opt_bytes = measure_opt_bytes(artifact_path) if run_wasm_opt else None

    if raw_bytes > crate.max_raw_bytes:
        return CrateMeasurement(
            crate_id=crate.crate_id,
            package=crate.package,
            artifact_path=artifact_path,
            raw_bytes=raw_bytes,
            max_raw_bytes=crate.max_raw_bytes,
            opt_bytes=opt_bytes,
            max_opt_bytes=crate.max_opt_bytes,
            ok=False,
            error=(
                f"{crate.crate_id} ({raw_bytes} bytes) excede o orçamento bruto "
                f"({crate.max_raw_bytes} bytes)"
            ),
        )

    if (
        opt_bytes is not None
        and crate.max_opt_bytes is not None
        and opt_bytes > crate.max_opt_bytes
    ):
        return CrateMeasurement(
            crate_id=crate.crate_id,
            package=crate.package,
            artifact_path=artifact_path,
            raw_bytes=raw_bytes,
            max_raw_bytes=crate.max_raw_bytes,
            opt_bytes=opt_bytes,
            max_opt_bytes=crate.max_opt_bytes,
            ok=False,
            error=(
                f"{crate.crate_id} pós-wasm-opt ({opt_bytes} bytes) excede o orçamento "
                f"({crate.max_opt_bytes} bytes)"
            ),
        )

    return CrateMeasurement(
        crate_id=crate.crate_id,
        package=crate.package,
        artifact_path=artifact_path,
        raw_bytes=raw_bytes,
        max_raw_bytes=crate.max_raw_bytes,
        opt_bytes=opt_bytes,
        max_opt_bytes=crate.max_opt_bytes,
        ok=True,
    )


def select_crates(manifest: BudgetManifest, selected: list[str] | None) -> tuple[CrateBudget, ...]:
    """Filtra os crates do manifesto por `id` ou `package`."""
    if not selected:
        return manifest.crates
    wanted = set(selected)
    matched = tuple(c for c in manifest.crates if c.crate_id in wanted or c.package in wanted)
    found_keys = {c.crate_id for c in matched} | {c.package for c in matched}
    missing = sorted(wanted - found_keys)
    if missing:
        raise ValueError(f"crate(s) não encontrado(s) no manifesto WASM: {', '.join(missing)}")
    return matched


class WasmSizeBudgetSelfTest(unittest.TestCase):
    """Testes consumidores/negativos do gate local de orçamento WASM."""

    def test_canonical_manifest_covers_all_required_wasm_crates(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST, repo_root=ROOT)
        ids = {c.crate_id for c in manifest.crates}
        self.assertEqual(
            ids,
            {
                "arkhe-policy-verify-wasm",
                "arkhe-verify-wasm",
                "arkhe-pix-wasm",
                "arkhe-kya",
            },
        )

    def test_evaluate_crate_fails_closed_when_artifact_exceeds_budget(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST, repo_root=ROOT)
        crate = select_crates(manifest, ["arkhe-pix-wasm"])[0]
        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir)
            wasm_path = target_dir / manifest.target / manifest.profile / crate.artifact
            wasm_path.parent.mkdir(parents=True, exist_ok=True)
            wasm_path.write_bytes(b"\x00" * (crate.max_raw_bytes + 1))

            result = evaluate_crate(crate, manifest, target_dir)
            self.assertFalse(result.ok)
            self.assertEqual(result.raw_bytes, crate.max_raw_bytes + 1)
            self.assertIsNotNone(result.error)

    def test_evaluate_crate_passes_at_exact_budget_and_fails_when_missing(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST, repo_root=ROOT)
        crate = select_crates(manifest, ["arkhe-kya"])[0]
        with tempfile.TemporaryDirectory() as tmpdir:
            target_dir = Path(tmpdir)
            missing_result = evaluate_crate(crate, manifest, target_dir)
            self.assertFalse(missing_result.ok)

            wasm_path = target_dir / manifest.target / manifest.profile / crate.artifact
            wasm_path.parent.mkdir(parents=True, exist_ok=True)
            wasm_path.write_bytes(b"\x00" * crate.max_raw_bytes)
            ok_result = evaluate_crate(crate, manifest, target_dir)
            self.assertTrue(ok_result.ok)
            self.assertEqual(ok_result.raw_bytes, crate.max_raw_bytes)

    def test_load_manifest_rejects_invalid_budget_and_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_manifest = Path(tmpdir) / "bad.json"
            bad_manifest.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "profile": "release",
                        "target": "wasm32-unknown-unknown",
                        "crates": [],
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_manifest(bad_manifest, repo_root=ROOT)


def run_self_tests() -> int:
    """Executa os testes unitários internos do verificador."""
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(WasmSizeBudgetSelfTest)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Compila crates WASM em `wasm-release` e valida o orçamento de tamanho em bytes."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Caminho para o manifesto JSON de orçamentos WASM.",
    )
    parser.add_argument(
        "--crate",
        action="append",
        dest="crates",
        help="Filtra por `id` ou `package` (pode ser repetido).",
    )
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="Não invoca `cargo build`; valida apenas artefatos já compilados.",
    )
    parser.add_argument(
        "--run-wasm-opt",
        action="store_true",
        help="Executa `wasm-opt -Oz` quando instalado no PATH e valida `max_opt_bytes`.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite o relatório final em JSON.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa os testes unitários consumidores/negativos do gate.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return run_self_tests()

    try:
        manifest = load_manifest(args.manifest, repo_root=ROOT)
        crates = select_crates(manifest, args.crates)
    except ValueError as exc:
        print(f"ERRO: {exc}", file=sys.stderr)
        return 1

    target_dir = resolve_target_dir(ROOT)
    measurements: list[CrateMeasurement] = []
    for crate in crates:
        if not args.no_build:
            try:
                build_wasm_crate(crate, manifest, ROOT)
            except subprocess.CalledProcessError as exc:
                print(
                    f"ERRO: falha ao compilar {crate.package} ({manifest.profile}): {exc}",
                    file=sys.stderr,
                )
                return 1
        measurements.append(
            evaluate_crate(
                crate,
                manifest,
                target_dir,
                run_wasm_opt=args.run_wasm_opt,
            )
        )

    all_ok = all(m.ok for m in measurements)
    if args.json:
        payload: dict[str, Any] = {
            "ok": all_ok,
            "profile": manifest.profile,
            "target": manifest.target,
            "results": [
                {
                    "id": m.crate_id,
                    "package": m.package,
                    "artifact": str(m.artifact_path),
                    "raw_bytes": m.raw_bytes,
                    "max_raw_bytes": m.max_raw_bytes,
                    "opt_bytes": m.opt_bytes,
                    "max_opt_bytes": m.max_opt_bytes,
                    "ok": m.ok,
                    "error": m.error,
                }
                for m in measurements
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        for m in measurements:
            status = "OK" if m.ok else "FALHA"
            opt_info = f" | opt={m.opt_bytes}B" if m.opt_bytes is not None else ""
            print(
                f"[{status}] {m.crate_id} ({m.package}): "
                f"raw={m.raw_bytes}B / limite={m.max_raw_bytes}B{opt_info}"
            )
            if m.error:
                print(f"  -> {m.error}", file=sys.stderr)

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
