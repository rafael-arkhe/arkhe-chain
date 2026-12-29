"""Testes consumidores da guarda estática de isolamento de chaves de cache em .github/workflows/ci.yml."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_permissions as cwp  # noqa: E402
from check_workflow_permissions import (  # noqa: E402
    CI_CACHE_KEY_ISOLATION_RULES,
    CacheKeyIsolationRule,
    audit_ci_cache_isolation,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def _audit_yaml_text(raw_yaml: str, filename: str = "ci.yml") -> list[cwp.Violation]:
    with tempfile.TemporaryDirectory() as tmpdir:
        wf_path = Path(tmpdir) / filename
        wf_path.write_text(raw_yaml, encoding="utf-8")
        return audit_ci_cache_isolation(wf_path, display_path=filename)


def test_ci_cache_keys_require_lockfile_hash_isolation() -> None:
    """Valida que .github/workflows/ci.yml isola chaves de cache (Cargo, uv, npm/pnpm).

    Falha imediatamente se qualquer passo de cache em ``ci.yml``:
    1. Omitir ``${{ runner.os }}``;
    2. Omitir versão explícita da toolchain (ex.: ``rust-1.100.1``, ``py3.12``, ``node-24``);
    3. Omitir ``hashFiles(...)`` do lockfile correspondente ou usar curingas que cruzem lockfiles;
    4. Declarar ``restore-keys`` amplas sem ``hashFiles(...)`` do mesmo lockfile;
    5. Omitir cobertura de cache isolado para ``cargo``, ``uv`` ou ``pnpm``.
    """
    assert CI_WORKFLOW_PATH.is_file(), f"Workflow obrigatório ausente: {CI_WORKFLOW_PATH}"
    violations = audit_ci_cache_isolation(
        CI_WORKFLOW_PATH,
        display_path=".github/workflows/ci.yml",
    )
    assert violations == [], (
        "Violações de isolamento de chaves de cache em .github/workflows/ci.yml:\n"
        + "\n".join(v.format() for v in violations)
    )


class CiCacheKeyIsolationTests(unittest.TestCase):
    def test_ci_workflow_enforces_lockfile_hash_isolation(self) -> None:
        test_ci_cache_keys_require_lockfile_hash_isolation()

    def test_rule_rejects_missing_runner_os_toolchain_or_lockfile_hash(self) -> None:
        cargo_rule = CI_CACHE_KEY_ISOLATION_RULES["cargo"]
        self.assertIsInstance(cargo_rule, CacheKeyIsolationRule)

        # Chave válida passa sem erros
        valid = "cargo-${{ runner.os }}-rust-1.100.1-${{ hashFiles('Cargo.lock', 'rust-toolchain.toml') }}"
        self.assertEqual(cargo_rule.validate_cache_key(valid), [])

        # Sem runner.os
        no_os = cargo_rule.validate_cache_key("cargo-rust-1.100.1-${{ hashFiles('Cargo.lock') }}")
        self.assertTrue(any("runner.os" in err for err in no_os))

        # Sem versão explícita da toolchain
        no_tc = cargo_rule.validate_cache_key(
            "cargo-${{ runner.os }}-${{ hashFiles('Cargo.lock') }}"
        )
        self.assertTrue(any("toolchain" in err for err in no_tc))

        # Sem hashFiles(...) do lockfile
        no_lock = cargo_rule.validate_cache_key("cargo-${{ runner.os }}-rust-1.100.1-static")
        self.assertTrue(any("hashFiles" in err for err in no_lock))

        # Glob amplo cruzando múltiplos lockfiles
        glob_lock = cargo_rule.validate_cache_key(
            "cargo-${{ runner.os }}-rust-1.100.1-${{ hashFiles('**/Cargo.lock') }}"
        )
        self.assertTrue(any("glob amplo" in err for err in glob_lock))

    def test_rule_rejects_broad_restore_keys_crossing_lockfiles(self) -> None:
        uv_rule = CI_CACHE_KEY_ISOLATION_RULES["uv"]
        broad_restore = "${{ runner.os }}-uv-cognition-\n${{ runner.os }}-uv-\n"
        errors = uv_rule.validate_restore_keys(broad_restore)
        self.assertEqual(len(errors), 2)
        self.assertTrue(all("restauração cruzada" in err for err in errors))

    def test_audit_rejects_broad_restore_keys_and_unisolated_caches_in_workflow(self) -> None:
        broken_workflow = """
name: broken-cache-ci
on: [pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0
      - name: Cache uv packages
        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cache/uv
          key: ${{ runner.os }}-uv-cognition-${{ hashFiles('uv.lock') }}
          restore-keys: |
            ${{ runner.os }}-uv-cognition-
            ${{ runner.os }}-uv-
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce
        with:
          node-version: "24"
          cache: npm
"""
        violations = _audit_yaml_text(broken_workflow)
        messages = [v.message for v in violations]
        self.assertTrue(
            any("Swatinem/rust-cache" in m and "cache key vazia" in m for m in messages),
            msg=f"Esperava rejeição de rust-cache sem chave explícita, obtido: {messages}",
        )
        self.assertTrue(
            any("toolchain" in m and "uv" in m for m in messages),
            msg=f"Esperava rejeição de chave uv sem toolchain, obtido: {messages}",
        )
        self.assertTrue(
            any("restauração cruzada" in m for m in messages),
            msg=f"Esperava rejeição de restore-keys amplas, obtido: {messages}",
        )
        self.assertTrue(
            any("cache-dependency-path" in m for m in messages),
            msg=f"Esperava rejeição de setup-node sem cache-dependency-path, obtido: {messages}",
        )
        self.assertTrue(
            any("ausentes: pnpm" in m for m in messages),
            msg=f"Esperava rejeição por ausência de cache pnpm isolado, obtido: {messages}",
        )

    def test_audit_accepts_properly_isolated_cargo_uv_npm_and_pnpm_caches(self) -> None:
        valid_workflow = """
name: valid-cache-ci
on: [pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - name: Setup Rust CI
        uses: rafael-arkhe/arkhe/.github/actions/setup-rust-ci@6557b598a55d364db3ca9598356ed0f0039bf3db
        with:
          toolchain: "1.100.1"
          cache-key: cargo-${{ runner.os }}-rust-1.100.1-${{ hashFiles('Cargo.lock', 'rust-toolchain.toml') }}
      - name: Cache uv packages
        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.cache/uv
          key: uv-${{ runner.os }}-py3.12-${{ hashFiles('uv.lock') }}
      - name: Cache site npm packages
        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9
        with:
          path: ~/.npm
          key: npm-${{ runner.os }}-node-24-${{ hashFiles('site/package-lock.json') }}
      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce
        with:
          node-version: "24"
          cache: pnpm
          cache-dependency-path: pnpm-lock.yaml
"""
        violations = _audit_yaml_text(valid_workflow)
        self.assertEqual(
            violations,
            [],
            msg="Workflow válido não deveria gerar violações:\n"
            + "\n".join(v.format() for v in violations),
        )


if __name__ == "__main__":
    unittest.main()
