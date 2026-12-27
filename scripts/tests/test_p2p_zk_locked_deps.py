"""Testes de integração/consumidor da guarda de dependências travadas em p2p-zk-contracts.yml."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_permissions as cwp  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
P2P_ZK_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "p2p-zk-contracts.yml"
VERIFY_ZKVM_GUEST_SCRIPT = REPO_ROOT / "p2p" / "scripts" / "verify_zkvm_guest_elf.sh"


def _audit_mutated_yaml(
    raw_yaml: str,
    filename: str = "p2p-zk-contracts.yml",
    repo_root: Path = REPO_ROOT,
) -> list[cwp.Violation]:
    with tempfile.TemporaryDirectory() as tmpdir:
        wf_path = Path(tmpdir) / filename
        wf_path.write_text(raw_yaml, encoding="utf-8")
        return cwp.audit_locked_install_workflow(
            wf_path,
            display_path=filename,
            rule=cwp.DEFAULT_LOCKED_INSTALL_WORKFLOW_RULE,
            repo_root=repo_root,
        )


def test_p2p_zk_workflow_enforces_locked_dependency_installs() -> None:
    """Valida o contrato LockedInstallWorkflowRule contra .github/workflows/p2p-zk-contracts.yml.

    Falha imediatamente se o workflow real:
    1. Executar qualquer comando Cargo de build/check/clippy/test/prove build sem `--locked`/`--frozen`;
    2. Executar `uv sync`/`uv run`, `pnpm install`, `npm install`, `yarn` ou `pip install` fora do lockfile;
    3. Baixar artefato externo via `curl`/`wget` sem verificação `sha256sum -c`;
    4. Referenciar script auxiliar shell sem `--locked`;
    5. Omitir o passo de guarda estática `scripts/check_workflow_permissions.py` sem `continue-on-error`.
    """
    assert P2P_ZK_WORKFLOW.is_file(), f"Workflow obrigatório ausente: {P2P_ZK_WORKFLOW}"

    violations = cwp.audit_locked_install_workflow(
        P2P_ZK_WORKFLOW,
        display_path=P2P_ZK_WORKFLOW.relative_to(REPO_ROOT).as_posix(),
        rule=cwp.DEFAULT_LOCKED_INSTALL_WORKFLOW_RULE,
        repo_root=REPO_ROOT,
    )
    assert violations == [], (
        "Violações de LockedInstallWorkflowRule em p2p-zk-contracts.yml:\n"
        + "\n".join(v.format() for v in violations)
    )

    assert VERIFY_ZKVM_GUEST_SCRIPT.is_file(), (
        f"Script obrigatório ausente: {VERIFY_ZKVM_GUEST_SCRIPT}"
    )
    guest_script_text = VERIFY_ZKVM_GUEST_SCRIPT.read_text(encoding="utf-8")
    assert 'if [[ ! -f "${GUEST_DIR}/Cargo.lock" ]]; then' in guest_script_text, (
        "verify_zkvm_guest_elf.sh deve exigir ${GUEST_DIR}/Cargo.lock em modo fail-closed no preflight"
    )
    assert 'cp "${GUEST_DIR}/Cargo.lock" "${src_copy}/"' in guest_script_text, (
        "verify_zkvm_guest_elf.sh deve copiar ${GUEST_DIR}/Cargo.lock incondicionalmente em build_once()"
    )
    assert (
        "lock_flag=(" not in guest_script_text and '"${lock_flag[@]}"' not in guest_script_text
    ), "verify_zkvm_guest_elf.sh não pode conter ramo condicional/fallback destravado lock_flag=()"

    real_text = P2P_ZK_WORKFLOW.read_text(encoding="utf-8")

    # Mutação negativa 0: reintroduzir fallback condicional `"${lock_flag[@]}"` no script do guest.
    mutated_guest_script = guest_script_text.replace(
        "      --release \\\n      --locked >&2",
        '      --release \\\n      "${lock_flag[@]}" >&2',
        1,
    )
    assert mutated_guest_script != guest_script_text, (
        "verify_zkvm_guest_elf.sh deve passar --locked explicitamente em cargo build"
    )
    with tempfile.TemporaryDirectory() as tmp_repo:
        mutated_script_path = Path(tmp_repo) / "p2p" / "scripts" / "verify_zkvm_guest_elf.sh"
        mutated_script_path.parent.mkdir(parents=True, exist_ok=True)
        mutated_script_path.write_text(mutated_guest_script, encoding="utf-8")
        guest_script_violations = _audit_mutated_yaml(real_text, repo_root=Path(tmp_repo))
    assert any(
        "verify_zkvm_guest_elf.sh" in v.message
        and "cargo build" in v.message
        and "--locked" in v.message
        for v in guest_script_violations
    ), (
        "Esperava rejeição de verify_zkvm_guest_elf.sh com fallback destravado, "
        f"obtido: {guest_script_violations}"
    )

    # Mutação negativa 1: remover `--locked` de um comando `cargo test`.
    unlocked_cargo = real_text.replace(
        "cargo test --locked -p arkhe-rsi-verifier",
        "cargo test -p arkhe-rsi-verifier",
        1,
    )
    assert unlocked_cargo != real_text
    cargo_violations = _audit_mutated_yaml(unlocked_cargo)
    assert any("cargo test" in v.message and "--locked" in v.message for v in cargo_violations), (
        f"Esperava rejeição de 'cargo test' sem --locked, obtido: {cargo_violations}"
    )

    # Mutação negativa 2: introduzir `uv sync` sem `--frozen`/`--locked`.
    with_unlocked_uv = real_text.replace(
        "cargo test --locked -p arkhe-rsi-verifier",
        "cargo test --locked -p arkhe-rsi-verifier\n          uv sync --dev",
        1,
    )
    uv_violations = _audit_mutated_yaml(with_unlocked_uv)
    assert any("uv sync" in v.message and "--frozen" in v.message for v in uv_violations), (
        f"Esperava rejeição de 'uv sync' sem --frozen, obtido: {uv_violations}"
    )

    # Mutação negativa 3: introduzir `pnpm install` sem `--frozen-lockfile`.
    with_unlocked_pnpm = real_text.replace(
        "cargo test --locked -p arkhe-rsi-verifier",
        "cargo test --locked -p arkhe-rsi-verifier\n          pnpm install",
        1,
    )
    pnpm_violations = _audit_mutated_yaml(with_unlocked_pnpm)
    assert any(
        "pnpm install" in v.message and "--frozen-lockfile" in v.message for v in pnpm_violations
    ), f"Esperava rejeição de 'pnpm install' sem --frozen-lockfile, obtido: {pnpm_violations}"

    # Mutação negativa 4: introduzir `npm install` em vez de `npm ci`.
    with_npm_install = real_text.replace(
        "cargo test --locked -p arkhe-rsi-verifier",
        "cargo test --locked -p arkhe-rsi-verifier\n          npm install",
        1,
    )
    npm_violations = _audit_mutated_yaml(with_npm_install)
    assert any("npm ci" in v.message for v in npm_violations), (
        f"Esperava rejeição de 'npm install' em favor de 'npm ci', obtido: {npm_violations}"
    )

    # Mutação negativa 5: remover a guarda estática do workflow.
    without_guard = real_text.replace(
        "scripts/check_workflow_permissions.py",
        "echo disabled-guard",
    )
    assert without_guard != real_text
    guard_violations = _audit_mutated_yaml(without_guard)
    assert any("static locked-dependency guard" in v.message for v in guard_violations), (
        f"Esperava rejeição ao remover guarda estática, obtido: {guard_violations}"
    )


class P2pZkLockedDepsGuardTests(unittest.TestCase):
    def test_real_p2p_zk_workflow_enforces_locked_dependency_installs(self) -> None:
        test_p2p_zk_workflow_enforces_locked_dependency_installs()

    def test_accepts_strictly_locked_commands_across_ecosystems(self) -> None:
        workflow_yaml = """
name: Synthetic Locked Workflow
on:
  pull_request:
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Guard
        run: python3 scripts/check_workflow_permissions.py .github/workflows/p2p-zk-contracts.yml
      - name: Locked builds
        run: |
          cargo fmt --check
          cargo check --locked -p demo
          cargo test --frozen -p demo
          uv sync --frozen
          uv run --frozen pytest
          pnpm install --frozen-lockfile
          npm ci
          yarn install --frozen-lockfile
"""
        self.assertEqual(_audit_mutated_yaml(workflow_yaml), [])

    def test_rejects_unlocked_pip_and_locked_flag_after_double_dash(self) -> None:
        workflow_yaml = """
name: Synthetic Unlocked Workflow
on:
  pull_request:
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Guard
        run: python3 scripts/check_workflow_permissions.py .github/workflows/p2p-zk-contracts.yml
      - name: Bypass attempts
        run: |
          cargo test -p demo -- --locked
          python3 -m pip install requests
"""
        violations = _audit_mutated_yaml(workflow_yaml)
        self.assertTrue(any("cargo test" in v.message for v in violations), msg=str(violations))
        self.assertTrue(
            any("python3 -m pip install" in v.message for v in violations),
            msg=str(violations),
        )

    def test_rejects_unverified_curl_download(self) -> None:
        workflow_yaml = """
name: Synthetic Unverified Download
on:
  pull_request:
permissions:
  contents: read
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Guard
        run: python3 scripts/check_workflow_permissions.py .github/workflows/p2p-zk-contracts.yml
      - name: Download without sha256
        run: curl -sSL https://example.com/tool.tar.gz -o /tmp/tool.tar.gz
"""
        violations = _audit_mutated_yaml(workflow_yaml)
        self.assertTrue(any("SHA-256 verification" in v.message for v in violations))

    def test_rejects_conditional_lock_flag_array_in_referenced_script(self) -> None:
        """Rejeita fail-closed script referenciado que passa `--locked` via variável/array condicional."""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            script_rel = Path("p2p/scripts/verify_guest_conditional.sh")
            script_abs = root / script_rel
            script_abs.parent.mkdir(parents=True, exist_ok=True)
            script_abs.write_text(
                "\n".join(
                    [
                        "#!/usr/bin/env bash",
                        "set -euo pipefail",
                        "lock_flag=()",
                        'if [[ -f "Cargo.lock" ]]; then',
                        "  lock_flag=(--locked)",
                        "fi",
                        'cargo build --release "${lock_flag[@]}"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            workflow_yaml = f"""
name: Synthetic Conditional Lock Flag Workflow
on:
  pull_request:
permissions:
  contents: read
jobs:
  zkvm-guest:
    runs-on: ubuntu-latest
    steps:
      - name: Guard
        run: python3 scripts/check_workflow_permissions.py .github/workflows/p2p-zk-contracts.yml
      - name: Verify guest ELF
        run: bash {script_rel.as_posix()}
"""
            violations = _audit_mutated_yaml(workflow_yaml, repo_root=root)
            self.assertEqual(len(violations), 1, msg=str(violations))
            msg = violations[0].message
            self.assertIn("FAIL_CLOSED:", msg)
            self.assertIn("cargo build", msg)
            self.assertIn("conditional/dynamic lock flag expansion", msg)
            self.assertIn("${lock_flag[@]}", msg)
            self.assertIn("literal mandatory --locked or --frozen", msg)

    def test_rejects_generic_array_assigned_locked_flag_in_referenced_script(self) -> None:
        """Rejeita fail-closed array genérico atribuído a `--locked` em script referenciado."""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            script_rel = Path("p2p/scripts/verify_guest_generic_array.sh")
            script_abs = root / script_rel
            script_abs.parent.mkdir(parents=True, exist_ok=True)
            script_abs.write_text(
                "\n".join(
                    [
                        "#!/usr/bin/env bash",
                        "set -euo pipefail",
                        "extra_args=()",
                        'if [[ -f "Cargo.lock" ]]; then',
                        "  extra_args=(--locked)",
                        "fi",
                        'cargo +risc0 build --release "${extra_args[@]}"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            workflow_yaml = f"""
name: Synthetic Generic Array Lock Flag Workflow
on:
  pull_request:
permissions:
  contents: read
jobs:
  zkvm-guest:
    runs-on: ubuntu-latest
    steps:
      - name: Guard
        run: python3 scripts/check_workflow_permissions.py .github/workflows/p2p-zk-contracts.yml
      - name: Verify guest ELF
        run: bash {script_rel.as_posix()}
"""
            violations = _audit_mutated_yaml(workflow_yaml, repo_root=root)
            self.assertEqual(len(violations), 1, msg=str(violations))
            msg = violations[0].message
            self.assertIn("FAIL_CLOSED:", msg)
            self.assertIn("conditional/dynamic lock flag expansion", msg)
            self.assertIn("${extra_args[@]}", msg)
            self.assertIn("literal mandatory --locked or --frozen", msg)

    def test_accepts_literal_locked_flag_with_other_array_expansions(self) -> None:
        """Aceita expansões de array de features quando `--locked` literal obrigatório está presente."""
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            script_rel = Path("p2p/scripts/verify_guest_literal_locked.sh")
            script_abs = root / script_rel
            script_abs.parent.mkdir(parents=True, exist_ok=True)
            script_abs.write_text(
                "\n".join(
                    [
                        "#!/usr/bin/env bash",
                        "set -euo pipefail",
                        "PROVER_FEATURES=()",
                        'cargo test --locked -p arkhe-zkvm-prover "${PROVER_FEATURES[@]}"',
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            workflow_yaml = f"""
name: Synthetic Literal Locked With Features Array
on:
  pull_request:
permissions:
  contents: read
jobs:
  zkvm-guest:
    runs-on: ubuntu-latest
    steps:
      - name: Guard
        run: python3 scripts/check_workflow_permissions.py .github/workflows/p2p-zk-contracts.yml
      - name: Verify guest ELF
        run: bash {script_rel.as_posix()}
"""
            self.assertEqual(_audit_mutated_yaml(workflow_yaml, repo_root=root), [])

    def test_stdlib_yaml_fallback_parses_real_p2p_zk_workflow(self) -> None:
        raw = P2P_ZK_WORKFLOW.read_text(encoding="utf-8")
        parsed = cwp._parse_yaml_stdlib(raw)
        self.assertIsInstance(parsed, dict)
        self.assertIn("jobs", parsed)


if __name__ == "__main__":
    unittest.main()
