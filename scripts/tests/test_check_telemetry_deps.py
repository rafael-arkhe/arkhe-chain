"""Testes de contrato para LockedDepSpec em scripts/check_telemetry_deps.py."""

from __future__ import annotations

import fnmatch
import json
import pathlib
import re
import sys
import tempfile
import tomllib
import unittest

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_telemetry_deps as ctd  # noqa: E402


def test_fails_on_unpinned_eval_harness_dependency(tmp_path: pathlib.Path) -> None:
    """Falha fechada quando dependência do harness de avaliação não tem versão exata ou hash em lockfile."""
    (tmp_path / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "pytest"\nversion = "9.2.0"\n',
        encoding="utf-8",
    )

    unpinned_spec = ctd.LockedDepSpec(
        name="pytest",
        ecosystem="uv",
        lockfile="uv.lock",
        exact_version=">=9.0",
        expected_hash="",
        role="eval_harness",
    )

    errors = ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=(unpinned_spec,))
    assert errors, "esperava falha fechada para dependência de harness de avaliação sem pin/hash"
    joined = "\n".join(errors)
    assert "pytest" in joined
    assert "FAIL_CLOSED:" in joined

    # Mesmo com versão exata e hash válido no spec, lockfile sem hash deve falhar fechado.
    missing_lock_hash_spec = ctd.LockedDepSpec(
        name="pytest",
        ecosystem="uv",
        lockfile="uv.lock",
        exact_version="9.2.0",
        expected_hash="sha256:" + "a" * 64,
        role="eval_harness",
    )
    missing_hash_errors = ctd.check_locked_telemetry_and_eval_deps(
        root=tmp_path, specs=(missing_lock_hash_spec,)
    )
    assert any("sem hash/checksum" in err for err in missing_hash_errors), missing_hash_errors


def test_passes_for_canonical_repo_locked_deps() -> None:
    """O catálogo canônico LOCKED_TELEMETRY_AND_EVAL_DEPS deve validar contra os lockfiles reais do repositório."""
    assert ctd.check_locked_telemetry_and_eval_deps(ctd.ROOT) == []
    assert ctd.main([]) == 0


def test_cargo_lock_validates_exact_version_and_checksum(tmp_path: pathlib.Path) -> None:
    """Valida versão exata e checksum SHA-256 em Cargo.lock, inclusive com múltiplas versões."""
    valid_hash = "8c1f1a6ac9c875a4941e4c7c085b61e8f4daa326de03b4701768c3491a6ad9ee"
    (tmp_path / "Cargo.lock").write_text(
        "\n".join(
            [
                "version = 4",
                "",
                "[[package]]",
                'name = "opentelemetry"',
                'version = "0.33.1"',
                f'checksum = "{valid_hash}"',
                "",
                "[[package]]",
                'name = "tracing-subscriber"',
                'version = "0.2.25"',
                f'checksum = "{"0" * 64}"',
                "",
                "[[package]]",
                'name = "tracing-subscriber"',
                'version = "0.3.23"',
                f'checksum = "{"1" * 64}"',
                "",
                "[[package]]",
                'name = "local-unhashed"',
                'version = "0.1.0"',
            ]
        ),
        encoding="utf-8",
    )

    ok_specs = (
        ctd.LockedDepSpec(
            name="opentelemetry",
            ecosystem="cargo",
            lockfile="Cargo.lock",
            exact_version="0.33.1",
            expected_hash=valid_hash,
            role="telemetry",
        ),
        ctd.LockedDepSpec(
            name="tracing-subscriber",
            ecosystem="cargo",
            lockfile="Cargo.lock",
            exact_version="0.3.23",
            expected_hash="1" * 64,
            role="telemetry",
        ),
    )
    assert ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=ok_specs) == []

    # Divergência de versão
    wrong_version = ctd.LockedDepSpec(
        name="opentelemetry",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.33.2",
        expected_hash=valid_hash,
        role="telemetry",
    )
    ver_errors = ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=(wrong_version,))
    assert any("divergência de versão" in err for err in ver_errors), ver_errors

    # Divergência de checksum
    wrong_hash = ctd.LockedDepSpec(
        name="opentelemetry",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.33.1",
        expected_hash="f" * 64,
        role="telemetry",
    )
    hash_errors = ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=(wrong_hash,))
    assert any("divergência de hash" in err for err in hash_errors), hash_errors

    # Entrada sem checksum em Cargo.lock
    no_checksum = ctd.LockedDepSpec(
        name="local-unhashed",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.1.0",
        expected_hash="a" * 64,
        role="telemetry",
    )
    no_checksum_errors = ctd.check_locked_telemetry_and_eval_deps(
        root=tmp_path, specs=(no_checksum,)
    )
    assert any("sem hash/checksum" in err for err in no_checksum_errors), no_checksum_errors


def test_uv_lock_validates_sdist_and_wheel_hashes(tmp_path: pathlib.Path) -> None:
    """Valida digests sha256 em sdist e wheels no uv.lock."""
    sdist_hash = "sha256:" + "a" * 64
    wheel_hash = "sha256:" + "b" * 64
    (tmp_path / "uv.lock").write_text(
        "\n".join(
            [
                "version = 1",
                "",
                "[[package]]",
                'name = "pytest"',
                'version = "9.2.0"',
                f'sdist = {{ url = "https://example.invalid/pytest-9.2.0.tar.gz", hash = "{sdist_hash}" }}',
                f'wheels = [{{ url = "https://example.invalid/pytest-9.2.0-py3-none-any.whl", hash = "{wheel_hash}" }}]',
            ]
        ),
        encoding="utf-8",
    )

    for digest in (sdist_hash, wheel_hash):
        spec = ctd.LockedDepSpec(
            name="pytest",
            ecosystem="uv",
            lockfile="uv.lock",
            exact_version="9.2.0",
            expected_hash=digest,
            role="eval_harness",
        )
        assert ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=(spec,)) == []

    bad_hash_spec = ctd.LockedDepSpec(
        name="pytest",
        ecosystem="uv",
        lockfile="uv.lock",
        exact_version="9.2.0",
        expected_hash="sha256:" + "c" * 64,
        role="eval_harness",
    )
    errors = ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=(bad_hash_spec,))
    assert any("divergência de hash" in err for err in errors), errors


def test_npm_package_lock_validates_version_and_sri_integrity(tmp_path: pathlib.Path) -> None:
    """Valida versão exata e integridade SRI em package-lock.json (v3 e v1)."""
    sri = "sha512-YCNiTHPXCL7V3SOXfjAW27WcmwhqtInvsSbz8by1nRKZ7n6/GGgZfXtEx2ALLs+yUpiMptPFCT9V4HskTVw8Tg=="
    lock_payload = {
        "name": "eval-harness",
        "lockfileVersion": 3,
        "packages": {
            "node_modules/@playwright/test": {
                "version": "1.65.2",
                "integrity": sri,
            }
        },
        "dependencies": {
            "legacy-eval": {
                "version": "2.0.0",
                "integrity": sri,
            }
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock_payload), encoding="utf-8")

    ok_specs = (
        ctd.LockedDepSpec(
            name="@playwright/test",
            ecosystem="npm",
            lockfile="package-lock.json",
            exact_version="1.65.2",
            expected_hash=sri,
            role="eval_harness",
        ),
        ctd.LockedDepSpec(
            name="legacy-eval",
            ecosystem="npm",
            lockfile="package-lock.json",
            exact_version="2.0.0",
            expected_hash=sri,
            role="eval_harness",
        ),
    )
    assert ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=ok_specs) == []

    tampered_spec = ctd.LockedDepSpec(
        name="@playwright/test",
        ecosystem="npm",
        lockfile="package-lock.json",
        exact_version="1.65.2",
        expected_hash="sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        role="eval_harness",
    )
    errors = ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=(tampered_spec,))
    assert any("divergência de hash" in err for err in errors), errors


def test_pnpm_lock_validates_scoped_and_unscoped_integrity(tmp_path: pathlib.Path) -> None:
    """Valida resolution.integrity inline e multilinha em pnpm-lock.yaml."""
    sri_a = "sha512-YCNiTHPXCL7V3SOXfjAW27WcmwhqtInvsSbz8by1nRKZ7n6/GGgZfXtEx2ALLs+yUpiMptPFCT9V4HskTVw8Tg=="
    sri_b = "sha512-6/b5BJjG6hDaRNtgzLIfKr5DfwyiLHO4+ByTLB0cJgWSM8Ll7KqtdblIS6bEkwSF642/Ex91vNqIl3GLXGlceg=="
    (tmp_path / "pnpm-lock.yaml").write_text(
        "\n".join(
            [
                "lockfileVersion: '9.0'",
                "",
                "packages:",
                "",
                "  '@playwright/test@1.65.2':",
                f"    resolution: {{integrity: {sri_a}}}",
                "",
                "  eval-runner@3.1.4:",
                "    resolution:",
                f"      integrity: {sri_b}",
                "",
                "  unhashed-eval@1.0.0:",
                "    engines: {node: '>=20'}",
                "",
            ]
        ),
        encoding="utf-8",
    )

    ok_specs = (
        ctd.LockedDepSpec(
            name="@playwright/test",
            ecosystem="pnpm",
            lockfile="pnpm-lock.yaml",
            exact_version="1.65.2",
            expected_hash=sri_a,
            role="eval_harness",
        ),
        ctd.LockedDepSpec(
            name="eval-runner",
            ecosystem="pnpm",
            lockfile="pnpm-lock.yaml",
            exact_version="3.1.4",
            expected_hash=sri_b,
            role="eval_harness",
        ),
    )
    assert ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=ok_specs) == []

    no_integrity = ctd.LockedDepSpec(
        name="unhashed-eval",
        ecosystem="pnpm",
        lockfile="pnpm-lock.yaml",
        exact_version="1.0.0",
        expected_hash=sri_a,
        role="eval_harness",
    )
    errors = ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=(no_integrity,))
    assert any("sem hash/checksum" in err for err in errors), errors


def test_rejects_empty_specs_invalid_ecosystem_and_path_traversal(tmp_path: pathlib.Path) -> None:
    """Garante falha fechada para catálogo vazio, ecossistema inválido, path traversal e lockfile ausente."""
    empty_errors = ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=())
    assert any("FAIL_CLOSED:" in err for err in empty_errors), empty_errors

    bad_specs = (
        ctd.LockedDepSpec(
            name="pytest",
            ecosystem="pip",
            lockfile="requirements.txt",
            exact_version="9.2.0",
            expected_hash="sha256:" + "a" * 64,
            role="eval_harness",
        ),
        ctd.LockedDepSpec(
            name="opentelemetry",
            ecosystem="cargo",
            lockfile="../Cargo.lock",
            exact_version="0.33.1",
            expected_hash="a" * 64,
            role="telemetry",
        ),
        ctd.LockedDepSpec(
            name="opentelemetry",
            ecosystem="cargo",
            lockfile="Cargo.lock",
            exact_version="0.33.1",
            expected_hash="a" * 64,
            role="telemetry",
        ),
    )
    errors = ctd.check_locked_telemetry_and_eval_deps(root=tmp_path, specs=bad_specs)
    joined = "\n".join(errors)
    assert "ecossistema não suportado" in joined
    assert "caminho de lockfile inválido" in joined
    assert "lockfile ausente" in joined


def test_uv_lock_forbids_pypi_agi_core_dependency_confusion() -> None:
    """Proíbe dependency confusion de `agi-core` (e família `agi-*`) via PyPI público no `uv.lock`."""
    forbidden_pypi_packages = frozenset({"agi-core", "agi-cluster", "agi-env", "agi-node"})

    uv_lock_path = ctd.ROOT / "uv.lock"
    assert uv_lock_path.is_file(), f"FAIL_CLOSED: lockfile ausente em {uv_lock_path}"
    uv_lock = tomllib.loads(uv_lock_path.read_text(encoding="utf-8"))

    pypi_violations: list[str] = []
    for pkg in uv_lock.get("package", []):
        if not isinstance(pkg, dict):
            continue
        raw_name = pkg.get("name")
        if not isinstance(raw_name, str):
            continue
        normalized_name = re.sub(r"[-_.]+", "-", raw_name).lower()
        if normalized_name not in forbidden_pypi_packages:
            continue
        source = pkg.get("source")
        registry = source.get("registry") if isinstance(source, dict) else None
        if isinstance(registry, str) and "pypi.org" in registry.lower():
            pypi_violations.append(
                f"{raw_name}=={pkg.get('version', '<desconhecida>')} (registry={registry})"
            )

    assert not pypi_violations, (
        "FAIL_CLOSED: risco de dependency confusion detectado em uv.lock — "
        f"pacotes proibidos resolvidos do PyPI público: {', '.join(pypi_violations)}"
    )

    runtime_pyproject_path = ctd.ROOT / "cognition" / "arkhe-runtime" / "pyproject.toml"
    assert runtime_pyproject_path.is_file(), (
        f"FAIL_CLOSED: manifesto ausente em {runtime_pyproject_path}"
    )
    runtime_pyproject = tomllib.loads(runtime_pyproject_path.read_text(encoding="utf-8"))
    project_cfg = runtime_pyproject.get("project", {})

    dep_groups: list[tuple[str, list[str]]] = [
        ("project.dependencies", list(project_cfg.get("dependencies", [])))
    ]
    for extra_name, extra_deps in project_cfg.get("optional-dependencies", {}).items():
        dep_groups.append((f"project.optional-dependencies.{extra_name}", list(extra_deps)))

    unpinned_private_violations: list[str] = []
    for group_label, reqs in dep_groups:
        for req in reqs:
            match = re.match(r"^\s*([A-Za-z0-9_.-]+)", req)
            if not match:
                continue
            normalized_req = re.sub(r"[-_.]+", "-", match.group(1)).lower()
            if normalized_req in forbidden_pypi_packages:
                unpinned_private_violations.append(f"{group_label}: {req!r}")

    assert not unpinned_private_violations, (
        "FAIL_CLOSED: `agi-core` (pacote privado de rafael-arkhe/quadratic-agi) não pode ser "
        "declarado sem fonte privada em cognition/arkhe-runtime/pyproject.toml "
        f"(use cognition/arkhe-runtime/requirements-agi-n1.lock com --require-hashes --no-index): "
        f"{', '.join(unpinned_private_violations)}"
    )

    agi_n1_deps = project_cfg.get("optional-dependencies", {}).get("agi-n1", [])
    assert any(dep.startswith("eth-account") for dep in agi_n1_deps), (
        "FAIL_CLOSED: extra `agi-n1` em cognition/arkhe-runtime/pyproject.toml deve manter `eth-account`"
    )

    agi_n1_lock_path = ctd.ROOT / "cognition" / "arkhe-runtime" / "requirements-agi-n1.lock"
    assert agi_n1_lock_path.is_file(), f"FAIL_CLOSED: lockfile ausente em {agi_n1_lock_path}"
    agi_n1_lock_text = agi_n1_lock_path.read_text(encoding="utf-8")
    assert "agi-core==0.2.0" in agi_n1_lock_text and "--hash=sha256:" in agi_n1_lock_text, (
        "FAIL_CLOSED: cognition/arkhe-runtime/requirements-agi-n1.lock deve fixar "
        "`agi-core==0.2.0` com `--hash=sha256:`"
    )


def _extract_workflow_trigger_paths(workflow_text: str, trigger: str) -> set[str]:
    """Extrai a lista de filtros `paths:` de `on.<trigger>` de um workflow YAML."""
    on_block = ctd._extract_yaml_block(workflow_text, "on", indent=0)
    trigger_block = ctd._extract_yaml_block(on_block, trigger, indent=2)
    paths_block = ctd._extract_yaml_block(trigger_block, "paths", indent=4)
    paths: set[str] = set()
    for raw_line in paths_block.splitlines():
        cleaned = ctd._strip_yaml_comment(raw_line.rstrip("\r")).strip()
        if not cleaned.startswith("-"):
            continue
        item = cleaned[1:].strip().strip("'\"")
        if item:
            paths.add(item)
    return paths


def _parse_dependabot_cargo_ignore_rules(text: str) -> list[tuple[str, set[str]]]:
    """Extrai regras `ignore:` (`dependency-name`, `update-types`) do bloco `cargo` raiz em dependabot.yml."""
    updates_block = ctd._extract_yaml_block(text, "updates", indent=0)
    if not updates_block:
        return []

    # Divide os blocos de cada item `- ...` sob `updates:` (indentação 2).
    entries: list[list[str]] = []
    current: list[str] | None = None
    for raw_line in updates_block.splitlines():
        cleaned = ctd._strip_yaml_comment(raw_line.rstrip("\r"))
        if not cleaned.strip():
            continue
        indent = ctd._indent_of(cleaned)
        stripped = cleaned.strip()
        if indent == 2 and stripped.startswith("- "):
            current = [cleaned]
            entries.append(current)
        elif current is not None:
            current.append(cleaned)

    cargo_block_lines: list[str] | None = None
    for entry_lines in entries:
        ecosystem: str | None = None
        directory: str | None = None
        for line in entry_lines:
            normalized = line.strip().lstrip("-").strip()
            if normalized.startswith("package-ecosystem:"):
                ecosystem = normalized.split(":", 1)[1].strip().strip("\"'")
            elif normalized.startswith("directory:"):
                directory = normalized.split(":", 1)[1].strip().strip("\"'")
        if ecosystem == "cargo" and directory == "/":
            cargo_block_lines = entry_lines
            break

    if cargo_block_lines is None:
        return []

    ignore_block = ctd._extract_yaml_block("\n".join(cargo_block_lines), "ignore", indent=4)
    if not ignore_block:
        return []

    rules: list[tuple[str, set[str]]] = []
    current_dep: str | None = None
    current_types: set[str] = set()
    in_update_types = False

    def _flush() -> None:
        nonlocal current_dep, current_types
        if current_dep is not None:
            rules.append((current_dep, set(current_types)))
        current_dep = None
        current_types = set()

    for raw_line in ignore_block.splitlines():
        cleaned = ctd._strip_yaml_comment(raw_line.rstrip("\r"))
        if not cleaned.strip():
            continue
        indent = ctd._indent_of(cleaned)
        stripped = cleaned.strip()

        if indent == 6 and stripped.startswith("- "):
            _flush()
            in_update_types = False
            rest = stripped[2:].strip()
            if rest.startswith("dependency-name:"):
                current_dep = rest.split(":", 1)[1].strip().strip("\"'")
            continue

        if current_dep is None:
            continue

        if indent == 8 and stripped.startswith("dependency-name:"):
            current_dep = stripped.split(":", 1)[1].strip().strip("\"'")
            in_update_types = False
        elif indent == 8 and stripped.startswith("update-types:"):
            val = stripped.split(":", 1)[1].strip()
            if val:
                current_types.update(ctd._parse_inline_yaml_list(val))
                in_update_types = False
            else:
                in_update_types = True
        elif in_update_types and indent >= 10 and stripped.startswith("-"):
            item = stripped[1:].strip().strip("\"'")
            if item:
                current_types.add(item)
        elif indent <= 8:
            in_update_types = False

    _flush()
    return rules


def test_telemetry_workflows_trigger_on_lockfile_changes() -> None:
    """Garante que os workflows de telemetria disparem em mudanças de Cargo.lock e uv.lock."""
    workflows = (
        ".github/workflows/telemetry-validation.yml",
        ".github/workflows/prometheus-config-check.yml",
    )
    required_lockfiles = ("Cargo.lock", "uv.lock")
    violations: list[str] = []

    for rel_path in workflows:
        wf_path = ctd.ROOT / rel_path
        assert wf_path.is_file(), f"FAIL_CLOSED: workflow ausente em {wf_path}"
        text = wf_path.read_text(encoding="utf-8")
        for trigger in ("pull_request", "push"):
            configured_paths = _extract_workflow_trigger_paths(text, trigger)
            missing = [lf for lf in required_lockfiles if lf not in configured_paths]
            if missing:
                violations.append(
                    f"{rel_path} (on.{trigger}.paths): lockfiles ausentes: {', '.join(missing)}"
                )

    assert not violations, (
        "FAIL_CLOSED: workflows de telemetria permitem bypass de lockfiles em `paths:` — "
        + "; ".join(violations)
    )


def test_dependabot_ignores_locked_cargo_telemetry_crates() -> None:
    """Garante que `.github/dependabot.yml` protege crates Cargo travadas contra bumps semver-minor/patch."""
    dependabot_path = ctd.ROOT / ".github" / "dependabot.yml"
    assert dependabot_path.is_file(), f"FAIL_CLOSED: arquivo ausente: {dependabot_path}"

    rules = _parse_dependabot_cargo_ignore_rules(dependabot_path.read_text(encoding="utf-8"))
    assert rules, (
        "FAIL_CLOSED: bloco `package-ecosystem: cargo` em `.github/dependabot.yml` deve "
        "definir `ignore:` para crates de telemetria travadas por `LOCKED_TELEMETRY_AND_EVAL_DEPS`"
    )

    locked_cargo_crates = sorted(
        {spec.name for spec in ctd.LOCKED_TELEMETRY_AND_EVAL_DEPS if spec.ecosystem == "cargo"}
    )
    assert "tracing" in locked_cargo_crates and "tracing-subscriber" in locked_cargo_crates, (
        "FAIL_CLOSED: `tracing` e `tracing-subscriber` devem constar em LOCKED_TELEMETRY_AND_EVAL_DEPS"
    )

    required_update_types = {
        "version-update:semver-minor",
        "version-update:semver-patch",
    }

    unprotected: list[str] = []
    for crate in locked_cargo_crates:
        covered_types: set[str] = set()
        for pattern, update_types in rules:
            if fnmatch.fnmatchcase(crate, pattern):
                covered_types.update(update_types)
        if not required_update_types.issubset(covered_types):
            unprotected.append(f"{crate} (coberto={sorted(covered_types)})")

    assert not unprotected, (
        "FAIL_CLOSED: `.github/dependabot.yml` não protege todas as crates Cargo travadas "
        "contra `version-update:semver-minor` e `version-update:semver-patch`: "
        f"{', '.join(unprotected)}"
    )


class CheckTelemetryDepsContractTests(unittest.TestCase):
    """Adaptador unittest para compatibilidade com `python3 -m unittest discover -s scripts/tests`."""

    def test_uv_lock_forbids_pypi_agi_core_dependency_confusion(self) -> None:
        test_uv_lock_forbids_pypi_agi_core_dependency_confusion()

    def test_telemetry_workflows_trigger_on_lockfile_changes(self) -> None:
        test_telemetry_workflows_trigger_on_lockfile_changes()

    def test_dependabot_ignores_locked_cargo_telemetry_crates(self) -> None:
        test_dependabot_ignores_locked_cargo_telemetry_crates()

    def test_unittest_locked_dep_spec_suite(self) -> None:
        test_passes_for_canonical_repo_locked_deps()
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            for idx, fn in enumerate(
                (
                    test_fails_on_unpinned_eval_harness_dependency,
                    test_cargo_lock_validates_exact_version_and_checksum,
                    test_uv_lock_validates_sdist_and_wheel_hashes,
                    test_npm_package_lock_validates_version_and_sri_integrity,
                    test_pnpm_lock_validates_scoped_and_unscoped_integrity,
                    test_rejects_empty_specs_invalid_ecosystem_and_path_traversal,
                )
            ):
                case_dir = base / f"case_{idx}"
                case_dir.mkdir(parents=True, exist_ok=True)
                fn(case_dir)
