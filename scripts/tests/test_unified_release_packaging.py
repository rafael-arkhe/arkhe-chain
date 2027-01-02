"""Testes consumidores e de integração da entrega unificada de software instalável.

Guardrail "Se eu deletar isto, qual teste falha?":
- Se qualquer uma das 7 famílias de interface (cli, desktop_windows, desktop_linux,
  docker_compose, api_http_grpc, mcp_server, sdks) for removida de `config/release-manifest.json`,
  `test_manifest_covers_all_required_interface_families_and_fails_on_removal` falha imediatamente.
- Se a validação SHA-256 for removida, desabilitada ou corrompida,
  `test_manifest_fails_closed_when_sha256_validation_removed_or_corrupted` falha imediatamente.
- Se o hook `unified-release-manifest-check` for removido de `.pre-commit-config.yaml` ou se
  `scripts/unified_release_packaging.py --check` for removido de `Makefile:verify`,
  `test_release_manifest_check_wired_in_precommit_and_makefile` falha imediatamente.
- Se qualquer caminho de artefato, `build_paths` ou script de contrato listado em
  `config/release-manifest.json` ou `scripts/unified_release_packaging.py` deixar de casar com
  o regex `files:` do hook `unified-release-manifest-check` em `.pre-commit-config.yaml`,
  `test_precommit_hook_tracks_every_manifest_artifact_path` falha imediatamente.
- Se o hook `unified-release-manifest-check` em `.pre-commit-config.yaml` deixar de usar
  `language: system`, omitir `Cargo.toml` raiz no filtro `files:`, ou se a execução real do
  comando `entry` falhar por drift de SHA-256 em `config/release-manifest.json`,
  `test_precommit_hook_covers_root_cargo_version_and_executes_entry_cleanly` falha imediatamente.
- Se `--generate --check --manifest <caminho_externo>` voltar a lançar `ValueError` em
  `relative_to(repo_root)`, `test_generate_and_check_supports_external_manifest_path` falha imediatamente.
- Se `scripts/unified_release_packaging.py --check` for removido de
  `tools/scripts/guardrail_preflight.py::PREFLIGHT_STEPS`,
  `test_guardrail_preflight_runs_unified_release_manifest_check` falha imediatamente.
- Se o parser JSON estrito (`object_pairs_hook` contra chaves duplicadas e `parse_constant` contra
  `NaN`/`Infinity`) ou a dica de remediação de `[RELEASE_MANIFEST_SHA256_MISMATCH]` forem removidos
  de `scripts/unified_release_packaging.py`,
  `test_check_rejects_duplicate_json_keys_and_non_finite_constants_and_emits_remediation_hint`
  falha imediatamente.
- Se `loads_strict_json` for removido de `scripts/release_governance_contract.py` ou duplicado em
  `scripts/unified_release_packaging.py`,
  `test_strict_json_parser_centralized_in_release_governance_contract` falha imediatamente.
- Se qualquer endurecimento fail-closed de `packaging/linux/build.py::verify_linux_packages`
  (JSON estrito em `SHA256SUMS.json`, inventário fechado, bloqueio de segredos/symlinks ou
  obrigatoriedade de `dpkg-deb`) for removido ou enfraquecido,
  `test_verify_linux_packages_fails_closed_on_strict_json_inventory_secrets_symlinks_and_missing_dpkg`
  falha imediatamente.
- Se a flag `--check-paths` ou a indexação `O(F)` / consulta `O(k)` via `set` de caminhos
  rastreados for removida ou deixar de detectar drift em artefatos alterados,
  `test_check_paths_detects_tracked_drift_in_ok_and_ignores_untracked` falha imediatamente.
- Se qualquer controle fail-closed de `packaging/linux/build.py::verify_linux_packages` (JSON
  estrito/schema/digest em `SHA256SUMS.json`, rejeição de symlinks/path traversal/arquivos
  extras/segredos, igualdade estrita entre `SHA256SUMS` e `SHA256SUMS.json`, ou falha fechada
  sem `dpkg-deb`) for removido ou enfraquecido, os testes
  `test_verify_linux_packages_rejects_malformed_or_non_strict_checksums_json`,
  `test_verify_linux_packages_rejects_symlinks_traversal_extra_and_secret_files`,
  `test_verify_linux_packages_requires_strict_parity_between_sums_txt_and_json` e
  `test_verify_linux_packages_fails_closed_when_dpkg_deb_unavailable` falham imediatamente.
- Se `loads_strict_json` em `scripts/release_governance_contract.py` perder a delegação canônica
  para `verify_federation_contract.loads_strict_json`, o `parse_float` finito `O(1)`
  (`1e309`/`-1e309`/`1e1000`) ou a validação iterativa pós-decode `O(N)` contra surrogates UTF-8
  (`\ud800`/`\udfff`),
  `test_strict_json_rejects_overflow_and_surrogates_in_parser_and_manifest_verification` falha
  imediatamente.
- Se `_matches_json_type` perder `math.isfinite()` para valores `number` em
  `validate_gate0_payload_v2()`, `test_validate_gate0_payload_v2_rejects_non_finite_floats` falha
  imediatamente.
- Se `scripts/release_governance_contract.py` mantiver chamadas `json.loads(...)`/`json.load(...)`
  nuas (incluindo os 6 loaders de schema),
  `test_release_governance_contract_ast_forbids_bare_json_loads` falha imediatamente.
- Se o workflow de CI de PR (`.github/workflows/governance-meta-gate.yml`) deixar de executar
  `python3 scripts/unified_release_packaging.py --check` em modo fail-closed ou passar a filtrar
  `pull_request` omitindo/ignorando qualquer artefato rastreado em `config/release-manifest.json`,
  `test_pr_ci_workflow_runs_unified_release_manifest_check_for_all_tracked_artifacts` falha
  imediatamente.
- Se `packaging/core/crates/arkhe-provenance-mcp/Cargo.toml` perder cobertura no filtro `files:`
  do hook `unified-release-manifest-check` em `.pre-commit-config.yaml`, se
  `verify_release_manifest_checksums`/`check_manifest_paths` deixarem de reportar a família afetada
  (`cli`, `mcp_server`) em `[RELEASE_MANIFEST_SHA256_MISMATCH]`, ou se o diagnóstico de drift
  (commit e seção `[dev-dependencies]` vs. build) deixar de ser emitido em `stderr` mantendo o
  SHA-256 bruto fail-closed,
  `test_provenance_mcp_cargo_drift_reports_families_and_cargo_section_diagnostics` falha
  imediatamente.
- Se `config/release-manifest.json` ficar dessincronizado ou se o passo rápido `--check-paths` em
  `.github/workflows/governance-meta-gate.yml` perder o job dedicado com `concurrency` próprio,
  passar a depender (`needs:`) de jobs pesados ou misturar etapas pesadas (`pip install`,
  `unittest`, `sparse-checkout`),
  `test_fast_check_paths_job_has_dedicated_concurrency_and_no_heavy_dependencies` falha
  imediatamente.
- Se `HEALTHCHECK` nativo for removido de `ops/runtime/Dockerfile` ou `ops/mcp/Dockerfile`, se
  `USER` não-root for removido ou substituído por `USER root`/`USER 0`, ou se a guarda fail-closed
  `_validate_dockerfile_prod_hardening` for removida de `_smoke_docker_compose`,
  `test_smoke_docker_compose_enforces_nonroot_user_and_healthcheck_fail_closed` falha
  imediatamente.
"""

from __future__ import annotations

import ast
import contextlib
import copy
import importlib.util
import io
import json
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import release_governance_contract  # noqa: E402
import verify_federation_contract  # noqa: E402
from release_governance_contract import (  # noqa: E402
    ERR_RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH,
    ERR_RELEASE_MANIFEST_MISSING_INTERFACE_FAMILY,
    ERR_RELEASE_MANIFEST_SHA256_INVALID,
    ERR_RELEASE_MANIFEST_SHA256_MISMATCH,
    ERR_RELEASE_MANIFEST_SHA256_VALIDATION_DISABLED,
    GATE0_V2_SCHEMA_REL,
    LINUX_PACKAGING_BUILD_REL,
    RELEASE_MANIFEST_REL,
    REQUIRED_RELEASE_INTERFACE_FAMILIES,
    UNIFIED_RELEASE_PACKAGING_SCRIPT_REL,
    load_gate0_v2_schema,
    loads_strict_json,
    validate_gate0_payload_v2,
    validate_release_manifest_contract,
    verify_release_manifest_checksums,
)

RELEASE_GOVERNANCE_CONTRACT_REL = "scripts/release_governance_contract.py"
GUARDRAIL_PREFLIGHT_SCRIPT_REL = "tools/scripts/guardrail_preflight.py"
GOVERNANCE_META_GATE_WORKFLOW_REL = ".github/workflows/governance-meta-gate.yml"
PRECOMMIT_HOOK_ID = "unified-release-manifest-check"


def _load_manifest() -> dict:
    manifest_path = ROOT / RELEASE_MANIFEST_REL
    if not manifest_path.is_file():
        raise AssertionError(f"Manifesto único de release ausente: {manifest_path}")
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def _load_precommit_hook_fields(hook_id: str) -> dict[str, str] | None:
    precommit_path = ROOT / ".pre-commit-config.yaml"
    if not precommit_path.is_file():
        raise AssertionError(f".pre-commit-config.yaml ausente: {precommit_path}")
    hook_fields: dict[str, str] | None = None
    hook_indent: int | None = None
    for raw_line in precommit_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if hook_fields is None:
            if stripped == f"- id: {hook_id}":
                hook_fields = {"id": hook_id}
                hook_indent = indent
            continue
        assert hook_indent is not None
        if indent <= hook_indent:
            break
        key, sep, raw_value = stripped.partition(":")
        if not sep:
            continue
        value = raw_value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        hook_fields[key.strip()] = value
    return hook_fields


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Converte um glob estilo GitHub Actions (`paths`/`paths-ignore`) em regex ancorada."""
    cleaned = pattern.strip().strip("'\"")
    parts: list[str] = ["^"]
    idx = 0
    length = len(cleaned)
    while idx < length:
        if cleaned[idx : idx + 3] == "**/":
            parts.append("(?:.*/)?")
            idx += 3
        elif cleaned[idx : idx + 2] == "**":
            parts.append(".*")
            idx += 2
        elif cleaned[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif cleaned[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(cleaned[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def _extract_pull_request_path_filters(
    workflow_text: str,
) -> tuple[bool, list[str], list[str]]:
    """Extrai `(has_pull_request, paths, paths_ignore)` do bloco `on:` sem depender de PyYAML."""
    lines = workflow_text.splitlines()
    in_on = False
    on_indent = 0
    has_pr = False
    in_pr = False
    pr_indent = 0
    active_list_key: str | None = None
    active_list_indent = 0
    paths_filter: list[str] = []
    paths_ignore: list[str] = []

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if not in_on:
            if re.match(r"^on\s*:", stripped):
                in_on = True
                on_indent = indent
            continue

        if indent <= on_indent:
            break

        if in_pr and indent <= pr_indent:
            in_pr = False
            active_list_key = None

        if not in_pr:
            if re.match(r"^pull_request\s*:", stripped):
                has_pr = True
                in_pr = True
                pr_indent = indent
            continue

        if active_list_key is not None and indent <= active_list_indent:
            if not stripped.startswith("-"):
                active_list_key = None

        if re.match(r"^paths\s*:", stripped):
            _, _, tail = stripped.partition(":")
            tail = tail.strip()
            if tail.startswith("[") and tail.endswith("]"):
                for item in tail[1:-1].split(","):
                    val = item.strip().strip("'\"")
                    if val:
                        paths_filter.append(val)
                active_list_key = None
            else:
                active_list_key = "paths"
                active_list_indent = indent
            continue

        if re.match(r"^paths-ignore\s*:", stripped):
            _, _, tail = stripped.partition(":")
            tail = tail.strip()
            if tail.startswith("[") and tail.endswith("]"):
                for item in tail[1:-1].split(","):
                    val = item.strip().strip("'\"")
                    if val:
                        paths_ignore.append(val)
                active_list_key = None
            else:
                active_list_key = "paths-ignore"
                active_list_indent = indent
            continue

        if active_list_key is not None and stripped.startswith("- "):
            val = stripped[2:].split(" #", 1)[0].strip().strip("'\"")
            if val:
                if active_list_key == "paths":
                    paths_filter.append(val)
                else:
                    paths_ignore.append(val)

    return has_pr, paths_filter, paths_ignore


def _validate_pr_workflow_release_manifest_check(
    workflow_text: str,
    tracked_paths: set[str],
) -> list[str]:
    """Valida que um workflow de PR executa `unified_release_packaging.py --check` fail-closed para todo caminho rastreado."""
    errors: list[str] = []
    has_pr, paths_filter, paths_ignore = _extract_pull_request_path_filters(workflow_text)
    if not has_pr:
        errors.append("Workflow de CI deve declarar gatilho `pull_request:` em `on:`.")
        return errors

    if paths_filter:
        include_res = [_glob_to_regex(pat) for pat in paths_filter]
        uncovered = sorted(
            path for path in tracked_paths if not any(rx.match(path) for rx in include_res)
        )
        if uncovered:
            errors.append(
                "Filtro `pull_request.paths` omite artefatos rastreados no manifesto de release: "
                f"{uncovered}"
            )

    if paths_ignore:
        ignore_res = [_glob_to_regex(pat) for pat in paths_ignore]
        ignored = sorted(path for path in tracked_paths if any(rx.match(path) for rx in ignore_res))
        if ignored:
            errors.append(
                "Filtro `pull_request.paths-ignore` exclui artefatos rastreados no manifesto de "
                f"release: {ignored}"
            )

    expected_cmd = f"python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check"
    steps_blocks: list[list[str]] = []
    current_step: list[str] | None = None
    step_indent: int | None = None

    for raw_line in workflow_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if re.match(r"^-\s+(?:name|id|uses|run)\s*:", stripped):
            if current_step is not None:
                steps_blocks.append(current_step)
            current_step = [stripped]
            step_indent = indent
        elif current_step is not None and step_indent is not None:
            if indent > step_indent:
                current_step.append(stripped)
            else:
                steps_blocks.append(current_step)
                current_step = None
                step_indent = None
    if current_step is not None:
        steps_blocks.append(current_step)

    expected_cmd_re = re.compile(rf"{re.escape(expected_cmd)}(?:\s|$)")
    matching_steps = [
        block for block in steps_blocks if any(expected_cmd_re.search(line) for line in block)
    ]
    if not matching_steps:
        errors.append(f"Workflow de PR não possui step executando `{expected_cmd}`.")
        return errors

    fail_closed_step_found = False
    for block in matching_steps:
        has_continue_on_error = any(
            re.match(r"^continue-on-error\s*:\s*true\b", line, re.IGNORECASE) for line in block
        )
        has_conditional_if = any(re.match(r"^if\s*:", line) for line in block)
        if not has_continue_on_error and not has_conditional_if:
            fail_closed_step_found = True
            break

    if not fail_closed_step_found:
        errors.append(
            f"Step `{expected_cmd}` no workflow de PR deve ser incondicional e fail-closed "
            "(sem `continue-on-error: true` e sem `if:` condicional)."
        )

    return errors


def _extract_workflow_jobs(
    workflow_text: str,
) -> tuple[dict[str, str], dict[str, dict[str, object]]]:
    """Extrai `concurrency` de topo e blocos de `jobs:` (needs, concurrency, steps) sem PyYAML."""
    lines = workflow_text.splitlines()
    top_concurrency: dict[str, str] = {}
    jobs: dict[str, dict[str, object]] = {}

    in_top_concurrency = False
    top_conc_indent = 0
    in_jobs = False
    jobs_indent = 0
    current_job_id: str | None = None
    job_indent = 0
    active_job_section: str | None = None
    section_indent = 0

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if in_top_concurrency:
            if indent <= top_conc_indent:
                in_top_concurrency = False
            else:
                key, sep, val = stripped.partition(":")
                if sep:
                    top_concurrency[key.strip()] = val.strip().strip("'\"")
                continue

        if not in_jobs:
            if indent == 0 and re.match(r"^concurrency\s*:", stripped):
                in_top_concurrency = True
                top_conc_indent = indent
                continue
            if indent == 0 and re.match(r"^jobs\s*:", stripped):
                in_jobs = True
                jobs_indent = indent
            continue

        if indent <= jobs_indent:
            break

        if current_job_id is None or indent <= job_indent:
            match = re.match(r"^([A-Za-z0-9_-]+)\s*:", stripped)
            if match is not None and indent > jobs_indent:
                current_job_id = match.group(1)
                job_indent = indent
                active_job_section = None
                jobs[current_job_id] = {
                    "needs": [],
                    "concurrency": {},
                    "steps": [],
                    "raw_lines": [],
                }
            continue

        job = jobs[current_job_id]
        raw_lines = job["raw_lines"]
        assert isinstance(raw_lines, list)
        raw_lines.append(raw_line)

        if active_job_section is not None and indent <= section_indent:
            active_job_section = None

        if active_job_section is None:
            if re.match(r"^needs\s*:", stripped):
                _, _, tail = stripped.partition(":")
                tail = tail.strip()
                needs_list = job["needs"]
                assert isinstance(needs_list, list)
                if tail.startswith("[") and tail.endswith("]"):
                    for item in tail[1:-1].split(","):
                        val = item.strip().strip("'\"")
                        if val:
                            needs_list.append(val)
                elif tail:
                    needs_list.append(tail.strip("'\""))
                else:
                    active_job_section = "needs"
                    section_indent = indent
                continue

            if re.match(r"^concurrency\s*:", stripped):
                active_job_section = "concurrency"
                section_indent = indent
                continue

            if re.match(r"^steps\s*:", stripped):
                active_job_section = "steps"
                section_indent = indent
                continue
            continue

        if active_job_section == "needs":
            if stripped.startswith("- "):
                val = stripped[2:].split(" #", 1)[0].strip().strip("'\"")
                if val:
                    needs_list = job["needs"]
                    assert isinstance(needs_list, list)
                    needs_list.append(val)
        elif active_job_section == "concurrency":
            key, sep, val = stripped.partition(":")
            if sep:
                conc_map = job["concurrency"]
                assert isinstance(conc_map, dict)
                conc_map[key.strip()] = val.strip().strip("'\"")
        elif active_job_section == "steps":
            steps_list = job["steps"]
            assert isinstance(steps_list, list)
            if re.match(r"^-\s+(?:name|id|uses|run)\s*:", stripped):
                steps_list.append([stripped])
            elif steps_list:
                steps_list[-1].append(stripped)

    return top_concurrency, jobs


def _validate_fast_check_paths_job(workflow_text: str) -> list[str]:
    """Valida que `--check-paths` roda em job rápido dedicado com `concurrency` próprio e sem depender de jobs pesados."""
    errors: list[str] = []
    top_concurrency, jobs = _extract_workflow_jobs(workflow_text)
    if not jobs:
        return ["Workflow não declara bloco `jobs:` válido."]

    check_paths_cmd = f"python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check-paths"
    remediation_cmd = f"python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --generate --check"
    heavy_markers = (
        "pip install",
        "python3 -m unittest",
        "sparse-checkout",
        "guardrail_preflight.py",
    )

    candidate_jobs: list[tuple[str, dict[str, object]]] = []
    for job_id, job_data in jobs.items():
        raw_lines = job_data["raw_lines"]
        assert isinstance(raw_lines, list)
        if any(check_paths_cmd in line for line in raw_lines):
            candidate_jobs.append((job_id, job_data))

    if not candidate_jobs:
        return [f"Nenhum job em `governance-meta-gate.yml` executa `{check_paths_cmd}`."]

    top_group = top_concurrency.get("group", "")
    job_errors_by_id: dict[str, list[str]] = {}
    for job_id, job_data in candidate_jobs:
        j_errors: list[str] = []
        needs_list = job_data["needs"]
        conc_map = job_data["concurrency"]
        steps_list = job_data["steps"]
        raw_lines = job_data["raw_lines"]
        assert isinstance(needs_list, list)
        assert isinstance(conc_map, dict)
        assert isinstance(steps_list, list)
        assert isinstance(raw_lines, list)

        if needs_list:
            j_errors.append(
                f"Job rápido `{job_id}` não pode depender de jobs pesados (`needs: {needs_list}`)."
            )

        job_group = conc_map.get("group", "")
        job_cancel = conc_map.get("cancel-in-progress", "")
        if not job_group:
            j_errors.append(
                f"Job rápido `{job_id}` deve declarar bloco `concurrency.group` dedicado no próprio job."
            )
        elif top_group and job_group == top_group:
            j_errors.append(
                f"Job rápido `{job_id}` deve usar `concurrency.group` distinto do grupo de topo (`{top_group}`)."
            )
        if not job_cancel:
            j_errors.append(
                f"Job rápido `{job_id}` deve declarar `concurrency.cancel-in-progress` explícito."
            )

        job_blob = "\n".join(raw_lines)
        for marker in heavy_markers:
            if marker in job_blob:
                j_errors.append(
                    f"Job rápido `{job_id}` não deve misturar etapas pesadas (`{marker}`)."
                )

        if remediation_cmd not in job_blob:
            j_errors.append(
                f"Job rápido `{job_id}` deve emitir dica de remediação `{remediation_cmd}`."
            )

        matching_steps = [
            block for block in steps_list if any(check_paths_cmd in line for line in block)
        ]
        fail_closed_found = False
        for block in matching_steps:
            has_coe = any(
                re.match(r"^continue-on-error\s*:\s*true\b", line, re.IGNORECASE) for line in block
            )
            has_if = any(re.match(r"^if\s*:", line) for line in block)
            if not has_coe and not has_if:
                fail_closed_found = True
                break
        if not fail_closed_found:
            j_errors.append(
                f"Step `{check_paths_cmd}` no job `{job_id}` deve ser incondicional e fail-closed."
            )

        if not j_errors:
            return []
        job_errors_by_id[job_id] = j_errors

    for job_id, j_errors in job_errors_by_id.items():
        errors.extend(j_errors)
    return errors


def _import_module(module_name: str, rel_path: str):
    path = ROOT / rel_path
    if not path.is_file():
        raise AssertionError(f"Módulo obrigatório ausente: {path}")
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


class UnifiedReleasePackagingConsumerTests(unittest.TestCase):
    def test_manifest_covers_all_required_interface_families_and_fails_on_removal(self) -> None:
        manifest = _load_manifest()
        result = verify_release_manifest_checksums(manifest, root=ROOT, require_smoke_pass=True)
        self.assertTrue(result.ok, msg="\n".join(result.errors))
        self.assertEqual(set(result.checked_families), set(REQUIRED_RELEASE_INTERFACE_FAMILIES))
        self.assertGreaterEqual(result.checked_artifacts, len(REQUIRED_RELEASE_INTERFACE_FAMILIES))

        for family in REQUIRED_RELEASE_INTERFACE_FAMILIES:
            with self.subTest(removed_family=family):
                mutated = copy.deepcopy(manifest)
                mutated["interfaces"] = [
                    iface for iface in mutated["interfaces"] if iface.get("family") != family
                ]
                mutated_result = validate_release_manifest_contract(mutated, root=ROOT)
                self.assertFalse(mutated_result.ok)
                self.assertIn(
                    ERR_RELEASE_MANIFEST_MISSING_INTERFACE_FAMILY,
                    mutated_result.error_codes,
                )

    def test_manifest_fails_closed_when_sha256_validation_removed_or_corrupted(self) -> None:
        manifest = _load_manifest()

        # 1. Remoção completa do bloco checksum_verification deve falhar fechado.
        without_checksum_block = copy.deepcopy(manifest)
        del without_checksum_block["checksum_verification"]
        res_removed = validate_release_manifest_contract(without_checksum_block, root=ROOT)
        self.assertFalse(res_removed.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_VALIDATION_DISABLED, res_removed.error_codes)

        # 2. Desabilitação de fail_closed ou enabled deve falhar fechado.
        disabled_fail_closed = copy.deepcopy(manifest)
        disabled_fail_closed["checksum_verification"]["fail_closed"] = False
        res_disabled = validate_release_manifest_contract(disabled_fail_closed, root=ROOT)
        self.assertFalse(res_disabled.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_VALIDATION_DISABLED, res_disabled.error_codes)

        # 3. Digest zerado (placeholder) deve ser rejeitado.
        zero_sha = copy.deepcopy(manifest)
        zero_sha["interfaces"][0]["artifacts"][0]["sha256"] = "0" * 64
        res_zero = validate_release_manifest_contract(zero_sha, root=ROOT)
        self.assertFalse(res_zero.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_INVALID, res_zero.error_codes)

        # 4. Digest divergente do arquivo em disco deve falhar fechado.
        corrupted = copy.deepcopy(manifest)
        original = corrupted["interfaces"][0]["artifacts"][0]["sha256"]
        corrupted["interfaces"][0]["artifacts"][0]["sha256"] = (
            "f" if original[0] != "f" else "e"
        ) + original[1:]
        res_corrupted = verify_release_manifest_checksums(corrupted, root=ROOT)
        self.assertFalse(res_corrupted.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_MISMATCH, res_corrupted.error_codes)
        self.assertIn(ERR_RELEASE_MANIFEST_CONTENT_DIGEST_MISMATCH, res_corrupted.error_codes)

    def test_linux_deb_and_appimage_build_deterministic_and_verified(self) -> None:
        linux_build = _import_module("arkhe_linux_build", LINUX_PACKAGING_BUILD_REL)
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            out1 = Path(tmp1) / "dist"
            out2 = Path(tmp2) / "dist"
            res1 = linux_build.build_linux_packages(
                version="0.1.0",
                out_dir=out1,
                source_date_epoch=1760000000,
            )
            res2 = linux_build.build_linux_packages(
                version="0.1.0",
                out_dir=out2,
                source_date_epoch=1760000000,
            )
            self.assertEqual(res1["artifacts"]["deb"]["sha256"], res2["artifacts"]["deb"]["sha256"])
            self.assertEqual(
                res1["artifacts"]["appimage"]["sha256"],
                res2["artifacts"]["appimage"]["sha256"],
            )
            verify_out = linux_build.verify_linux_packages(out1)
            self.assertEqual(verify_out["status"], "PASS")
            self.assertEqual(verify_out["checked_files"], 2)

            appimage_path = out1 / res1["artifacts"]["appimage"]["filename"]
            proc = subprocess.run(
                [str(appimage_path), "--version"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            self.assertIn("0.1.0", proc.stdout)

    def test_unified_smoke_suite_executes_all_interfaces(self) -> None:
        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        smoke_report = unified.run_all_smoke_tests(root=ROOT)
        self.assertEqual(smoke_report["status"], "PASS", msg=json.dumps(smoke_report, indent=2))
        self.assertEqual(
            set(smoke_report["results"].keys()),
            set(REQUIRED_RELEASE_INTERFACE_FAMILIES),
        )
        for family, entry in smoke_report["results"].items():
            self.assertEqual(entry["status"], "PASS", msg=f"Falha no smoke test de {family}")

    def test_generate_and_check_supports_external_manifest_path(self) -> None:
        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        with tempfile.TemporaryDirectory() as tmp_dir:
            external_manifest = Path(tmp_dir) / "release-manifest.json"
            exit_code = unified.main(
                ["--generate", "--check", "--manifest", str(external_manifest)]
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue(external_manifest.is_file())
            generated = json.loads(external_manifest.read_text(encoding="utf-8"))
            verification = verify_release_manifest_checksums(
                generated, root=ROOT, require_smoke_pass=True
            )
            self.assertTrue(verification.ok, msg="\n".join(verification.errors))

    def test_release_manifest_check_wired_in_precommit_and_makefile(self) -> None:
        # 1. Makefile: alvo `verify:` deve executar `scripts/unified_release_packaging.py --check`.
        makefile_path = ROOT / "Makefile"
        self.assertTrue(makefile_path.is_file(), msg=f"Makefile ausente: {makefile_path}")
        verify_recipe: list[str] = []
        in_verify_target = False
        for line in makefile_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("verify:"):
                in_verify_target = True
                continue
            if in_verify_target:
                if line.startswith("\t"):
                    verify_recipe.append(line.strip())
                else:
                    break
        expected_check_cmd = f"{UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check"
        self.assertTrue(
            any(expected_check_cmd in cmd for cmd in verify_recipe),
            msg=f"Alvo `verify` em Makefile deve executar `{expected_check_cmd}`.",
        )

        # 2. .pre-commit-config.yaml: deve declarar o hook local `unified-release-manifest-check`.
        hook_fields = _load_precommit_hook_fields(PRECOMMIT_HOOK_ID)
        self.assertIsNotNone(
            hook_fields,
            msg=f"Hook `{PRECOMMIT_HOOK_ID}` não encontrado em `.pre-commit-config.yaml`.",
        )
        assert hook_fields is not None
        self.assertIn(
            expected_check_cmd,
            hook_fields.get("entry", ""),
            msg=f"Entry inesperada no hook {PRECOMMIT_HOOK_ID}: {hook_fields!r}",
        )
        self.assertEqual(
            hook_fields.get("pass_filenames"),
            "false",
            msg=(
                f"Hook `{PRECOMMIT_HOOK_ID}` deve definir `pass_filenames: false` ({hook_fields!r})."
            ),
        )
        self.assertNotIn(
            "manual",
            hook_fields.get("stages", ""),
            msg=(
                f"Hook `{PRECOMMIT_HOOK_ID}` não pode ficar restrito a "
                "`stages: [manual]`; deve executar fail-closed em commits normais."
            ),
        )

    def test_precommit_hook_tracks_every_manifest_artifact_path(self) -> None:
        """Falha se qualquer caminho do manifesto ou de INTERFACE_SPECS escapar do hook pre-commit."""
        hook_fields = _load_precommit_hook_fields(PRECOMMIT_HOOK_ID)
        self.assertIsNotNone(
            hook_fields,
            msg=f"Hook `{PRECOMMIT_HOOK_ID}` não encontrado em `.pre-commit-config.yaml`.",
        )
        assert hook_fields is not None

        files_regex = hook_fields.get("files")
        self.assertTrue(
            files_regex,
            msg=(
                f"Hook `{PRECOMMIT_HOOK_ID}` deve definir `files:` cobrindo "
                f"`{RELEASE_MANIFEST_REL}`, os scripts de contrato e todos os artefatos."
            ),
        )
        assert files_regex is not None
        compiled = re.compile(files_regex)

        # Sonda negativa: o regex não pode ser um catch-all permissivo.
        self.assertIsNone(
            compiled.search("packaging/core/crates/untracked-sentinel/Cargo.toml"),
            msg=(
                f"O filtro `files:` do hook `{PRECOMMIT_HOOK_ID}` não deve casar com "
                "caminhos arbitrários fora do manifesto de release."
            ),
        )

        manifest = _load_manifest()
        manifest_paths: set[str] = set()
        for iface in manifest.get("interfaces", []):
            for rel_path in iface.get("build_paths", []):
                if isinstance(rel_path, str) and rel_path:
                    manifest_paths.add(rel_path)
            for artifact in iface.get("artifacts", []):
                rel_path = artifact.get("path")
                if isinstance(rel_path, str) and rel_path:
                    manifest_paths.add(rel_path)

        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        spec_paths: set[str] = set()
        for spec in unified.INTERFACE_SPECS:
            for rel_path in spec.get("build_paths", ()):
                if isinstance(rel_path, str) and rel_path:
                    spec_paths.add(rel_path)
            for _art_id, rel_path, _kind in spec.get("artifacts", ()):
                if isinstance(rel_path, str) and rel_path:
                    spec_paths.add(rel_path)

        self.assertEqual(
            manifest_paths,
            spec_paths,
            msg=(
                "Divergência de caminhos entre `config/release-manifest.json` e "
                "`scripts/unified_release_packaging.py::INTERFACE_SPECS`: "
                f"somente_manifesto={sorted(manifest_paths - spec_paths)}, "
                f"somente_specs={sorted(spec_paths - manifest_paths)}"
            ),
        )

        watched_paths = (
            manifest_paths
            | spec_paths
            | {
                RELEASE_MANIFEST_REL,
                UNIFIED_RELEASE_PACKAGING_SCRIPT_REL,
                RELEASE_GOVERNANCE_CONTRACT_REL,
            }
        )
        uncovered = sorted(path for path in watched_paths if compiled.search(path) is None)
        self.assertEqual(
            uncovered,
            [],
            msg=(
                f"O filtro `files:` do hook `{PRECOMMIT_HOOK_ID}` em "
                "`.pre-commit-config.yaml` não cobre todos os artefatos/contratos do manifesto: "
                f"{uncovered}"
            ),
        )

        # Controle negativo (fail-closed): remover um caminho rastreado do regex deve ser detectado.
        sample_path = "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml"
        self.assertIn(sample_path, watched_paths)
        mutated_regex = files_regex.replace(
            r"packaging/core/crates/arkhe-provenance-mcp/Cargo\.toml|", ""
        )
        self.assertNotEqual(
            mutated_regex,
            files_regex,
            msg="Caminho de controle esperado ausente no regex `files:` do hook pre-commit.",
        )
        mutated_uncovered = sorted(
            path for path in watched_paths if re.compile(mutated_regex).search(path) is None
        )
        self.assertIn(sample_path, mutated_uncovered)

    def test_precommit_hook_covers_root_cargo_version_and_executes_entry_cleanly(self) -> None:
        """Falha se o hook pre-commit omitir `Cargo.toml` raiz, perder `language: system` ou falhar ao executar `entry`."""
        hook_fields = _load_precommit_hook_fields(PRECOMMIT_HOOK_ID)
        self.assertIsNotNone(
            hook_fields,
            msg=f"Hook `{PRECOMMIT_HOOK_ID}` não encontrado em `.pre-commit-config.yaml`.",
        )
        assert hook_fields is not None

        self.assertEqual(
            hook_fields.get("language"),
            "system",
            msg=f"Hook `{PRECOMMIT_HOOK_ID}` deve declarar `language: system` ({hook_fields!r}).",
        )
        self.assertEqual(
            hook_fields.get("pass_filenames"),
            "false",
            msg=f"Hook `{PRECOMMIT_HOOK_ID}` deve declarar `pass_filenames: false` ({hook_fields!r}).",
        )
        entry = hook_fields.get("entry", "")
        self.assertEqual(
            entry,
            f"python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check",
            msg=f"Comando `entry` inesperado no hook `{PRECOMMIT_HOOK_ID}`: {entry!r}",
        )

        files_regex = hook_fields.get("files", "")
        compiled = re.compile(files_regex)
        for critical_path in (
            "Cargo.toml",
            "packaging/core/sdk/arkhe_sdk.py",
            "orchestration/arkhe-runtime/openapi.json",
            "integrations/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto",
            "cognition/arkhe-cognition-sdk/Cargo.toml",
        ):
            self.assertIsNotNone(
                compiled.search(critical_path),
                msg=(
                    f"O filtro `files:` do hook `{PRECOMMIT_HOOK_ID}` deve cobrir "
                    f"`{critical_path}`."
                ),
            )
        self.assertIsNone(
            compiled.search("packaging/core/crates/untracked-sentinel/Cargo.toml"),
            msg=(
                f"O filtro `files:` do hook `{PRECOMMIT_HOOK_ID}` deve ancorar `Cargo.toml` "
                "na raiz sem capturar manifestos Cargo não rastreados."
            ),
        )

        cmd = shlex.split(entry)
        if cmd and cmd[0] == "python3":
            cmd[0] = sys.executable
        proc = subprocess.run(
            cmd,
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=(
                f"Execução do comando `entry` do hook `{PRECOMMIT_HOOK_ID}` falhou "
                f"(exit={proc.returncode}):\nstdout={proc.stdout}\nstderr={proc.stderr}"
            ),
        )
        self.assertIn("PASS:", proc.stdout)

    def test_guardrail_preflight_runs_unified_release_manifest_check(self) -> None:
        """Falha se `guardrail_preflight.py::PREFLIGHT_STEPS` omitir `unified_release_packaging.py --check`."""
        preflight = _import_module("guardrail_preflight", GUARDRAIL_PREFLIGHT_SCRIPT_REL)
        steps = getattr(preflight, "PREFLIGHT_STEPS", None)
        self.assertIsInstance(
            steps,
            list,
            msg="`tools/scripts/guardrail_preflight.py` deve expor `PREFLIGHT_STEPS` como lista.",
        )
        matching_steps = [
            (name, cmd)
            for name, cmd in steps
            if UNIFIED_RELEASE_PACKAGING_SCRIPT_REL in cmd and "--check" in cmd
        ]
        self.assertTrue(
            matching_steps,
            msg=(
                "`tools/scripts/guardrail_preflight.py::PREFLIGHT_STEPS` deve incluir uma etapa "
                f"invocando `{UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check`."
            ),
        )
        step_name, step_cmd = matching_steps[0]
        self.assertEqual(step_name, "unified-release-manifest")
        self.assertEqual(
            step_cmd,
            [sys.executable, UNIFIED_RELEASE_PACKAGING_SCRIPT_REL, "--check"],
        )

    def test_pr_ci_workflow_runs_unified_release_manifest_check_for_all_tracked_artifacts(
        self,
    ) -> None:
        """Falha se o workflow de PR deixar de rodar `unified_release_packaging.py --check` para qualquer artefato rastreado."""
        workflow_path = ROOT / GOVERNANCE_META_GATE_WORKFLOW_REL
        self.assertTrue(
            workflow_path.is_file(),
            msg=f"Workflow de CI de PR ausente: {workflow_path}",
        )
        workflow_text = workflow_path.read_text(encoding="utf-8")

        manifest = _load_manifest()
        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        tracked_paths = unified.collect_tracked_manifest_paths(manifest) | {
            RELEASE_MANIFEST_REL,
            UNIFIED_RELEASE_PACKAGING_SCRIPT_REL,
            RELEASE_GOVERNANCE_CONTRACT_REL,
            "Cargo.toml",
        }
        self.assertIn("packaging/core/crates/arkhe-provenance-mcp/Cargo.toml", tracked_paths)
        self.assertIn("packaging/core/sdk/arkhe_sdk.py", tracked_paths)

        # 1. Validação positiva no workflow real de PR.
        errors = _validate_pr_workflow_release_manifest_check(workflow_text, tracked_paths)
        self.assertEqual(
            errors,
            [],
            msg=(
                f"`{GOVERNANCE_META_GATE_WORKFLOW_REL}` deve executar "
                f"`python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check` em modo fail-closed "
                f"para todos os artefatos rastreados no manifesto:\n" + "\n".join(errors)
            ),
        )

        # 2. Anti-vacuidade: remover o step `--check` deve falhar imediatamente.
        expected_cmd = f"python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check"
        without_step = workflow_text.replace(expected_cmd, "echo skipped")
        self.assertNotEqual(without_step, workflow_text)
        removed_errors = _validate_pr_workflow_release_manifest_check(without_step, tracked_paths)
        self.assertTrue(
            removed_errors,
            msg="Validador deve falhar quando o step `unified_release_packaging.py --check` é removido.",
        )

        # 3. Anti-vacuidade: adicionar `continue-on-error: true` ao step deve falhar fechado.
        weakened_step = workflow_text.replace(
            f"run: {expected_cmd}",
            f"continue-on-error: true\n        run: {expected_cmd}",
            1,
        )
        self.assertNotEqual(weakened_step, workflow_text)
        weakened_errors = _validate_pr_workflow_release_manifest_check(weakened_step, tracked_paths)
        self.assertTrue(
            weakened_errors,
            msg="Validador deve rejeitar `continue-on-error: true` no step do manifesto de release.",
        )

        # 4. Anti-vacuidade: filtrar `pull_request.paths` omitindo artefatos rastreados deve falhar.
        narrow_pr_workflow = (
            "name: synthetic-narrow\n"
            "on:\n"
            "  pull_request:\n"
            "    paths:\n"
            "      - 'docs/**'\n"
            "jobs:\n"
            "  gate:\n"
            "    steps:\n"
            "      - name: Check manifest\n"
            f"        run: {expected_cmd}\n"
        )
        narrow_errors = _validate_pr_workflow_release_manifest_check(
            narrow_pr_workflow, tracked_paths
        )
        self.assertTrue(
            narrow_errors,
            msg="Validador deve falhar se `pull_request.paths` omitir artefatos rastreados.",
        )

        # 5. Anti-vacuidade: ignorar um artefato rastreado via `paths-ignore` deve falhar.
        ignored_pr_workflow = (
            "name: synthetic-ignored\n"
            "on:\n"
            "  pull_request:\n"
            "    paths-ignore:\n"
            "      - 'packaging/core/crates/**'\n"
            "jobs:\n"
            "  gate:\n"
            "    steps:\n"
            "      - name: Check manifest\n"
            f"        run: {expected_cmd}\n"
        )
        ignored_errors = _validate_pr_workflow_release_manifest_check(
            ignored_pr_workflow, tracked_paths
        )
        self.assertTrue(
            ignored_errors,
            msg="Validador deve falhar se `pull_request.paths-ignore` excluir artefatos rastreados.",
        )

    def test_check_rejects_duplicate_json_keys_and_non_finite_constants_and_emits_remediation_hint(
        self,
    ) -> None:
        """Falha se o parser JSON estrito ou a dica de remediação forem removidos de `--check`."""
        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        expected_remediation_cmd = "python3 scripts/unified_release_packaging.py --generate --check"

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            base_manifest = tmp_path / "valid-release-manifest.json"
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                gen_rc = unified.main(["--generate", "--manifest", str(base_manifest)])
            self.assertEqual(gen_rc, 0)
            valid_raw = base_manifest.read_text(encoding="utf-8")

            # 1. Chave JSON duplicada em manifesto válido deve falhar fechado (sem sobrescrita silenciosa).
            version_line = '  "version": '
            self.assertIn(version_line, valid_raw)
            dup_lines: list[str] = []
            duplicated = False
            for line in valid_raw.splitlines():
                dup_lines.append(line)
                if not duplicated and line.startswith(version_line):
                    dup_lines.append(line)
                    duplicated = True
            self.assertTrue(duplicated)
            dup_manifest = tmp_path / "duplicate-key-manifest.json"
            dup_manifest.write_text("\n".join(dup_lines) + "\n", encoding="utf-8")

            dup_stderr = io.StringIO()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(dup_stderr),
            ):
                dup_rc = unified.main(["--check", "--manifest", str(dup_manifest)])
            self.assertEqual(
                dup_rc, 1, msg="Manifesto com chave JSON duplicada deve ser rejeitado."
            )
            dup_err_text = dup_stderr.getvalue()
            self.assertIn("FAIL_CLOSED", dup_err_text)
            self.assertIn("duplicada", dup_err_text.lower())

            # 2. Constantes JSON não finitas (NaN, Infinity, -Infinity) devem falhar fechado.
            for constant in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(non_finite_constant=constant):
                    bad_raw = re.sub(
                        r'"artifact_count":\s*\d+',
                        f'"artifact_count": {constant}',
                        valid_raw,
                        count=1,
                    )
                    self.assertIn(f'"artifact_count": {constant}', bad_raw)
                    non_finite_manifest = tmp_path / f"non-finite-{constant}.json"
                    non_finite_manifest.write_text(bad_raw, encoding="utf-8")

                    nf_stderr = io.StringIO()
                    with (
                        contextlib.redirect_stdout(io.StringIO()),
                        contextlib.redirect_stderr(nf_stderr),
                    ):
                        nf_rc = unified.main(["--check", "--manifest", str(non_finite_manifest)])
                    self.assertEqual(
                        nf_rc,
                        1,
                        msg=f"Manifesto com constante não finita {constant} deve ser rejeitado.",
                    )
                    nf_err_text = nf_stderr.getvalue()
                    self.assertIn("FAIL_CLOSED", nf_err_text)
                    self.assertIn(constant, nf_err_text)

            # 3. Divergência SHA-256 deve emitir [RELEASE_MANIFEST_SHA256_MISMATCH] e dica acionável.
            corrupted_obj = json.loads(valid_raw)
            original_sha = corrupted_obj["interfaces"][0]["artifacts"][0]["sha256"]
            corrupted_obj["interfaces"][0]["artifacts"][0]["sha256"] = (
                "f" if original_sha[0] != "f" else "e"
            ) + original_sha[1:]
            mismatch_manifest = tmp_path / "mismatch-manifest.json"
            mismatch_manifest.write_text(
                json.dumps(corrupted_obj, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

            mismatch_stderr = io.StringIO()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(mismatch_stderr),
            ):
                mismatch_rc = unified.main(["--check", "--manifest", str(mismatch_manifest)])
            self.assertEqual(mismatch_rc, 1)
            mismatch_err_text = mismatch_stderr.getvalue()
            self.assertIn(f"[{ERR_RELEASE_MANIFEST_SHA256_MISMATCH}]", mismatch_err_text)
            self.assertIn(expected_remediation_cmd, mismatch_err_text)

    def test_strict_json_parser_centralized_in_release_governance_contract(self) -> None:
        """Falha se `loads_strict_json` for removido do contrato ou duplicado em unified_release_packaging."""
        self.assertEqual(loads_strict_json('{"ok": true, "n": 1}'), {"ok": True, "n": 1})

        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED.*duplicada"):
            loads_strict_json('{"a": 1, "a": 2}')

        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED.*colisão.*NFC"):
            loads_strict_json('{"caf\\u00e9": 1, "cafe\\u0301": 2}')

        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(constant=constant):
                with self.assertRaisesRegex(ValueError, f"FAIL_CLOSED.*{re.escape(constant)}"):
                    loads_strict_json(f'{{"x": {constant}}}')

        self.assertIs(
            loads_strict_json,
            verify_federation_contract.loads_strict_json,
            msg=(
                "`scripts/release_governance_contract.py` deve delegar `loads_strict_json` "
                "diretamente a `verify_federation_contract.loads_strict_json` (AACA/F0.1)."
            ),
        )
        for duplicate_helper in (
            "_reject_duplicate_json_keys",
            "_reject_non_finite_json_constant",
        ):
            self.assertFalse(
                hasattr(release_governance_contract, duplicate_helper),
                msg=(
                    f"`scripts/release_governance_contract.py` não deve manter cópia paralela "
                    f"`{duplicate_helper}`."
                ),
            )

        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        self.assertFalse(
            hasattr(unified, "_loads_strict_json"),
            msg="`scripts/unified_release_packaging.py` não deve duplicar `_loads_strict_json`.",
        )
        self.assertIs(unified.loads_strict_json, loads_strict_json)

    def test_strict_json_rejects_overflow_and_surrogates_in_parser_and_manifest_verification(
        self,
    ) -> None:
        """Falha se `loads_strict_json` ou a verificação do manifesto aceitar overflow IEEE-754 ou surrogates."""
        for literal in ("1e309", "-1e309", "1e1000"):
            with self.subTest(overflow_literal=literal):
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    loads_strict_json(f'{{"value": {literal}}}')

        for label, payload in (
            ("dict_value_high", '{"msg": "\\ud800"}'),
            ("dict_value_low", '{"msg": "\\udfff"}'),
            ("nested_list", '{"items": [{"nested": ["ok", "\\udc00"]}]}'),
            ("dict_key", '{"\\ud800": 1}'),
            ("root_string", '"\\ud800"'),
        ):
            with self.subTest(surrogate_case=label):
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                    loads_strict_json(payload)

        # Par substituto válido (`\ud83d\ude00` -> 😀) e floats finitos permanecem aceitos.
        self.assertEqual(
            loads_strict_json('{"emoji": "\\ud83d\\ude00", "score": 0.25}'),
            {"emoji": "\U0001f600", "score": 0.25},
        )

        # Validação iterativa O(N) em payload profundamente aninhado sem RecursionError.
        depth = 400
        nested_payload = "[" * depth + '"\\ud800"' + "]" * depth
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
            loads_strict_json(nested_payload)

        # Loader de schema migrado deve herdar o mesmo bloqueio fail-closed.
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            schema_file = tmp_root / GATE0_V2_SCHEMA_REL
            schema_file.parent.mkdir(parents=True, exist_ok=True)
            schema_file.write_text('{"type": "object", "x": 1e309}\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "FAIL_CLOSED"):
                load_gate0_v2_schema(tmp_root)

        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            base_manifest = tmp_path / "valid-release-manifest.json"
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                gen_rc = unified.main(["--generate", "--manifest", str(base_manifest)])
            self.assertEqual(gen_rc, 0)
            valid_raw = base_manifest.read_text(encoding="utf-8")

            for literal in ("1e309", "-1e309"):
                with self.subTest(manifest_overflow=literal):
                    bad_raw = re.sub(
                        r'"artifact_count":\s*\d+',
                        f'"artifact_count": {literal}',
                        valid_raw,
                        count=1,
                    )
                    self.assertIn(f'"artifact_count": {literal}', bad_raw)
                    bad_manifest = tmp_path / f"overflow-{literal}.json"
                    bad_manifest.write_text(bad_raw, encoding="utf-8")
                    stderr_buf = io.StringIO()
                    with (
                        contextlib.redirect_stdout(io.StringIO()),
                        contextlib.redirect_stderr(stderr_buf),
                    ):
                        rc = unified.main(["--check", "--manifest", str(bad_manifest)])
                    self.assertEqual(
                        rc,
                        1,
                        msg=f"Manifesto com overflow IEEE-754 ({literal}) deve ser rejeitado.",
                    )
                    self.assertIn("FAIL_CLOSED", stderr_buf.getvalue())

            for surrogate_escape in ("\\ud800", "\\udfff"):
                with self.subTest(manifest_surrogate=surrogate_escape):
                    bad_raw = valid_raw.replace(
                        '"schema": "arkhe-release-manifest/v1"',
                        f'"schema": "arkhe-release-manifest/v1-{surrogate_escape}"',
                        1,
                    )
                    self.assertIn(surrogate_escape, bad_raw)
                    bad_manifest = tmp_path / f"surrogate-{surrogate_escape[2:]}.json"
                    bad_manifest.write_text(bad_raw, encoding="utf-8")
                    stderr_buf = io.StringIO()
                    with (
                        contextlib.redirect_stdout(io.StringIO()),
                        contextlib.redirect_stderr(stderr_buf),
                    ):
                        rc = unified.main(["--check", "--manifest", str(bad_manifest)])
                    self.assertEqual(
                        rc,
                        1,
                        msg=f"Manifesto com escape surrogate ({surrogate_escape}) deve ser rejeitado.",
                    )
                    self.assertIn("FAIL_CLOSED", stderr_buf.getvalue())

    def test_validate_gate0_payload_v2_rejects_non_finite_floats(self) -> None:
        """Falha se `_matches_json_type` / `validate_gate0_payload_v2` aceitar `inf`, `-inf` ou `nan`."""
        number_schema = {
            "type": "object",
            "additionalProperties": False,
            "required": ["score"],
            "properties": {
                "score": {"type": "number"},
            },
        }
        self.assertEqual(validate_gate0_payload_v2({"score": 0.5}, schema=number_schema), [])
        self.assertEqual(validate_gate0_payload_v2({"score": 42}, schema=number_schema), [])
        self.assertEqual(validate_gate0_payload_v2({"score": 10**400}, schema=number_schema), [])
        self.assertTrue(validate_gate0_payload_v2({"score": True}, schema=number_schema))

        for bad_float in (float("inf"), float("-inf"), float("nan")):
            with self.subTest(bad_float=bad_float):
                errors = validate_gate0_payload_v2({"score": bad_float}, schema=number_schema)
                self.assertTrue(
                    errors,
                    msg=f"`validate_gate0_payload_v2` deve rejeitar float não finito: {bad_float!r}",
                )

    def test_release_governance_contract_ast_forbids_bare_json_loads(self) -> None:
        """Guarda AST: proíbe chamadas diretas a `json.loads`/`json.load` em `scripts/release_governance_contract.py`."""

        def _find_json_load_calls(source: str, label: str) -> list[str]:
            tree = ast.parse(source, filename=label)
            json_aliases: set[str] = set()
            direct_load_aliases: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == "json":
                            json_aliases.add(alias.asname or alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module == "json":
                    for alias in node.names:
                        if alias.name in ("loads", "load"):
                            direct_load_aliases.add(alias.asname or alias.name)

            hits: list[str] = []
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                func = node.func
                if (
                    isinstance(func, ast.Attribute)
                    and func.attr in ("loads", "load")
                    and isinstance(func.value, ast.Name)
                    and func.value.id in json_aliases
                ):
                    hits.append(f"{label}:{node.lineno}")
                elif isinstance(func, ast.Name) and func.id in direct_load_aliases:
                    hits.append(f"{label}:{node.lineno}")
            return hits

        # Anti-vacuidade: o detector AST deve sinalizar `json.loads` e `from json import loads`.
        self.assertEqual(
            _find_json_load_calls("import json\nx = json.loads('{}')\n", "<synthetic>"),
            ["<synthetic>:2"],
        )
        self.assertEqual(
            _find_json_load_calls("from json import loads as jl\nx = jl('{}')\n", "<synthetic>"),
            ["<synthetic>:2"],
        )

        contract_path = ROOT / RELEASE_GOVERNANCE_CONTRACT_REL
        violations = _find_json_load_calls(
            contract_path.read_text(encoding="utf-8"),
            RELEASE_GOVERNANCE_CONTRACT_REL,
        )
        self.assertEqual(
            violations,
            [],
            msg=(
                "Chamadas diretas a `json.loads`/`json.load` proibidas em "
                f"`{RELEASE_GOVERNANCE_CONTRACT_REL}` (use `loads_strict_json` canônico): "
                f"{violations}"
            ),
        )

    def test_verify_linux_packages_fails_closed_on_strict_json_inventory_secrets_symlinks_and_missing_dpkg(
        self,
    ) -> None:
        """Falha se `verify_linux_packages` aceitar JSON frouxo, inventário aberto, segredos, symlinks ou ausência de `dpkg-deb`."""
        linux_build = _import_module("arkhe_linux_build", LINUX_PACKAGING_BUILD_REL)

        def _build_fresh(base: Path) -> Path:
            out_dir = base / "dist"
            linux_build.build_linux_packages(
                version="0.1.0",
                out_dir=out_dir,
                source_date_epoch=1760000000,
            )
            return out_dir

        # 1. JSON estrito: chave duplicada em SHA256SUMS.json deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            dist = _build_fresh(Path(tmp))
            sums_json_path = dist / "SHA256SUMS.json"
            raw = sums_json_path.read_text(encoding="utf-8")
            dup_raw = raw.replace(
                '"architecture": "amd64",',
                '"architecture": "amd64",\n  "architecture": "amd64",',
                1,
            )
            self.assertNotEqual(dup_raw, raw)
            sums_json_path.write_text(dup_raw, encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "FAIL_CLOSED"):
                linux_build.verify_linux_packages(dist)

        # 2. JSON estrito: constantes não finitas (NaN/Infinity/-Infinity) em SHA256SUMS.json devem falhar fechado.
        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(non_finite_constant=constant), tempfile.TemporaryDirectory() as tmp:
                dist = _build_fresh(Path(tmp))
                sums_json_path = dist / "SHA256SUMS.json"
                raw = sums_json_path.read_text(encoding="utf-8")
                bad_raw = re.sub(
                    r'"source_date_epoch":\s*\d+',
                    f'"source_date_epoch": {constant}',
                    raw,
                    count=1,
                )
                sums_json_path.write_text(bad_raw, encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, "FAIL_CLOSED"):
                    linux_build.verify_linux_packages(dist)

        # 3. Inventário fechado: arquivo extra não declarado em dist_dir deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            dist = _build_fresh(Path(tmp))
            (dist / "unexpected-extra.bin").write_bytes(b"rogue")
            with self.assertRaisesRegex(RuntimeError, "FAIL_CLOSED"):
                linux_build.verify_linux_packages(dist)

        # 4. Inventário fechado: entrada extra em SHA256SUMS.json ausente em SHA256SUMS deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            dist = _build_fresh(Path(tmp))
            sums_json_path = dist / "SHA256SUMS.json"
            data = json.loads(sums_json_path.read_text(encoding="utf-8"))
            data["files"]["ghost.deb"] = "a" * 64
            sums_json_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "FAIL_CLOSED"):
                linux_build.verify_linux_packages(dist)

        # 5. Inventário fechado: entrada duplicada em SHA256SUMS deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            dist = _build_fresh(Path(tmp))
            sums_txt_path = dist / "SHA256SUMS"
            lines = sums_txt_path.read_text(encoding="utf-8").splitlines()
            sums_txt_path.write_text("\n".join(lines + [lines[0]]) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "FAIL_CLOSED"):
                linux_build.verify_linux_packages(dist)

        # 6. Bloqueio de segredos: arquivo proibido (ex.: credentials.json) em dist_dir deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            dist = _build_fresh(Path(tmp))
            (dist / "credentials.json").write_text('{"token":"secret"}\n', encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "FAIL_CLOSED"):
                linux_build.verify_linux_packages(dist)

        # 7. Bloqueio de symlinks: symlink em dist_dir (ou no manifesto) deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist = _build_fresh(tmp_path)
            outside = tmp_path / "outside.txt"
            outside.write_text("outside\n", encoding="utf-8")
            (dist / "link.txt").symlink_to(outside)
            with self.assertRaisesRegex(RuntimeError, "FAIL_CLOSED"):
                linux_build.verify_linux_packages(dist)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dist = _build_fresh(tmp_path)
            real_json = tmp_path / "real-sums.json"
            sums_json_path = dist / "SHA256SUMS.json"
            real_json.write_text(sums_json_path.read_text(encoding="utf-8"), encoding="utf-8")
            sums_json_path.unlink()
            sums_json_path.symlink_to(real_json)
            with self.assertRaisesRegex(RuntimeError, "FAIL_CLOSED"):
                linux_build.verify_linux_packages(dist)

        # 8. `dpkg-deb` obrigatório: ausência de `dpkg-deb` deve falhar fechado (não pular validação).
        with tempfile.TemporaryDirectory() as tmp:
            dist = _build_fresh(Path(tmp))
            with mock.patch.object(linux_build.shutil, "which", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "FAIL_CLOSED.*dpkg-deb"):
                    linux_build.verify_linux_packages(dist)

    def test_check_paths_detects_tracked_drift_in_ok_and_ignores_untracked(self) -> None:
        """Falha se `--check-paths` ou o índice O(F)/O(k) via `set` for removido ou não detectar drift."""
        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        expected_remediation_cmd = "python3 scripts/unified_release_packaging.py --generate --check"
        tracked_cargo = "cognition/arkhe-cognition-sdk/Cargo.toml"
        tracked_sdk = "packaging/core/sdk/arkhe_sdk.py"

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            base_manifest = tmp_path / "valid-release-manifest.json"
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                gen_rc = unified.main(["--generate", "--manifest", str(base_manifest)])
            self.assertEqual(gen_rc, 0)
            valid_manifest = json.loads(base_manifest.read_text(encoding="utf-8"))

            # 1. Índice O(F) deve retornar `set[str]` contendo todos os caminhos rastreados.
            tracked_index = unified.collect_tracked_manifest_paths(valid_manifest)
            self.assertIsInstance(tracked_index, set)
            self.assertIn(tracked_cargo, tracked_index)
            self.assertIn(tracked_sdk, tracked_index)
            self.assertNotIn("README.md", tracked_index)

            # 2. Caminhos não rastreados devem retornar PASS (exit 0) em O(k) sem falso positivo.
            untracked_stdout = io.StringIO()
            with (
                contextlib.redirect_stdout(untracked_stdout),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                untracked_rc = unified.main(
                    [
                        "--manifest",
                        str(base_manifest),
                        "--check-paths",
                        "README.md",
                        "docs/STATUS.md",
                        "/tmp/outside-repo-sentinel.txt",
                    ]
                )
            self.assertEqual(untracked_rc, 0)
            self.assertIn("PASS", untracked_stdout.getvalue())

            # 3. Caminhos rastreados íntegros (inclusive ./, separador \ e absoluto) devem passar.
            tracked_stdout = io.StringIO()
            with (
                contextlib.redirect_stdout(tracked_stdout),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                tracked_rc = unified.main(
                    [
                        "--manifest",
                        str(base_manifest),
                        "--check-paths",
                        f"./{tracked_cargo}",
                        tracked_sdk.replace("/", "\\"),
                        str(ROOT / tracked_cargo),
                    ]
                )
            self.assertEqual(tracked_rc, 0)
            tracked_out_text = tracked_stdout.getvalue()
            self.assertIn("PASS", tracked_out_text)
            self.assertIn(tracked_cargo, tracked_out_text)
            self.assertIn(tracked_sdk, tracked_out_text)

            # 4. Drift em caminho rastreado deve falhar fechado (exit 1) com código e remediação.
            drifted_obj = copy.deepcopy(valid_manifest)
            mutated = False
            for iface in drifted_obj["interfaces"]:
                for art in iface["artifacts"]:
                    if art["path"] == tracked_cargo:
                        orig = art["sha256"]
                        art["sha256"] = ("f" if orig[0] != "f" else "e") + orig[1:]
                        mutated = True
            self.assertTrue(mutated)
            drifted_manifest = tmp_path / "drifted-release-manifest.json"
            drifted_manifest.write_text(
                json.dumps(drifted_obj, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

            # Caminho não rastreado contra manifesto com drift em outro arquivo segue O(k) -> PASS.
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                unrelated_rc = unified.main(
                    [
                        "--manifest",
                        str(drifted_manifest),
                        "--check-paths",
                        "README.md",
                    ]
                )
            self.assertEqual(unrelated_rc, 0)

            # Caminho rastreado com drift deve falhar fechado imediatamente.
            drift_stderr = io.StringIO()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(drift_stderr),
            ):
                drift_rc = unified.main(
                    [
                        "--manifest",
                        str(drifted_manifest),
                        "--check-paths",
                        "README.md",
                        tracked_cargo,
                    ]
                )
            self.assertEqual(drift_rc, 1)
            drift_err_text = drift_stderr.getvalue()
            self.assertIn(f"[{ERR_RELEASE_MANIFEST_SHA256_MISMATCH}]", drift_err_text)
            self.assertIn(tracked_cargo, drift_err_text)
            self.assertIn(expected_remediation_cmd, drift_err_text)

    def test_verify_linux_packages_rejects_malformed_or_non_strict_checksums_json(self) -> None:
        """Falha se `verify_linux_packages` aceitar chaves duplicadas, NaN/Infinity, schema ou digest inválidos."""
        linux_build = _import_module("arkhe_linux_build", LINUX_PACKAGING_BUILD_REL)

        def _build_fixture(tmp_dir: str) -> Path:
            out_dir = Path(tmp_dir) / "dist"
            linux_build.build_linux_packages(
                version="0.1.0",
                out_dir=out_dir,
                source_date_epoch=1760000000,
            )
            return out_dir

        # 1. Chave JSON duplicada em SHA256SUMS.json deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = _build_fixture(tmp_dir)
            sums_json_path = out_dir / "SHA256SUMS.json"
            raw_json = sums_json_path.read_text(encoding="utf-8")
            dup_json = raw_json.replace(
                '  "schema": "arkhe-linux-checksums/v1",',
                '  "schema": "arkhe-linux-checksums/v1",\n  "schema": "arkhe-linux-checksums/v1",',
                1,
            )
            self.assertNotEqual(dup_json, raw_json)
            sums_json_path.write_text(dup_json, encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                linux_build.verify_linux_packages(out_dir)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 2. Constantes JSON não finitas (NaN, Infinity, -Infinity) devem falhar fechado.
        for constant in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(non_finite_constant=constant):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    out_dir = _build_fixture(tmp_dir)
                    sums_json_path = out_dir / "SHA256SUMS.json"
                    raw_json = sums_json_path.read_text(encoding="utf-8")
                    bad_json = re.sub(
                        r'"source_date_epoch":\s*\d+',
                        f'"source_date_epoch": {constant}',
                        raw_json,
                        count=1,
                    )
                    self.assertIn(f'"source_date_epoch": {constant}', bad_json)
                    sums_json_path.write_text(bad_json, encoding="utf-8")
                    with self.assertRaises(RuntimeError) as ctx:
                        linux_build.verify_linux_packages(out_dir)
                    self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 3. Schema diferente de "arkhe-linux-checksums/v1" deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = _build_fixture(tmp_dir)
            sums_json_path = out_dir / "SHA256SUMS.json"
            payload = json.loads(sums_json_path.read_text(encoding="utf-8"))
            payload["schema"] = "arkhe-linux-checksums/v2"
            sums_json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                linux_build.verify_linux_packages(out_dir)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 4. Digest fora de ^[0-9a-f]{64}$ (ex.: maiúsculas ou comprimento inválido) deve falhar fechado.
        for bad_digest_case in ("uppercase", "short"):
            with self.subTest(bad_digest_case=bad_digest_case):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    out_dir = _build_fixture(tmp_dir)
                    sums_json_path = out_dir / "SHA256SUMS.json"
                    payload = json.loads(sums_json_path.read_text(encoding="utf-8"))
                    first_name = next(iter(payload["files"]))
                    valid_digest = payload["files"][first_name]
                    payload["files"][first_name] = (
                        valid_digest.upper() if bad_digest_case == "uppercase" else "abc123"
                    )
                    sums_json_path.write_text(
                        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
                    )
                    with self.assertRaises(RuntimeError) as ctx:
                        linux_build.verify_linux_packages(out_dir)
                    self.assertIn("FAIL_CLOSED", str(ctx.exception))

    def test_verify_linux_packages_rejects_symlinks_traversal_extra_and_secret_files(self) -> None:
        """Falha se `verify_linux_packages` permitir symlinks, path traversal, arquivos extras ou segredos."""
        linux_build = _import_module("arkhe_linux_build", LINUX_PACKAGING_BUILD_REL)

        def _build_fixture(tmp_dir: str) -> Path:
            out_dir = Path(tmp_dir) / "dist"
            linux_build.build_linux_packages(
                version="0.1.0",
                out_dir=out_dir,
                source_date_epoch=1760000000,
            )
            return out_dir

        # 1. Symlink em artefato (mesmo apontando para arquivo dentro do diretório e listado nos checksums) deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = _build_fixture(tmp_dir)
            deb_file = next(out_dir.glob("*.deb"))
            deb_sha = linux_build.sha256_file(deb_file)
            symlink_name = "arkhe-alias.bin"
            (out_dir / symlink_name).symlink_to(deb_file.name)
            sums_txt = out_dir / "SHA256SUMS"
            sums_txt.write_text(
                sums_txt.read_text(encoding="utf-8") + f"{deb_sha}  {symlink_name}\n",
                encoding="utf-8",
            )
            sums_json_path = out_dir / "SHA256SUMS.json"
            payload = json.loads(sums_json_path.read_text(encoding="utf-8"))
            payload["files"][symlink_name] = deb_sha
            sums_json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                linux_build.verify_linux_packages(out_dir)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 2. Path traversal em SHA256SUMS / SHA256SUMS.json deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = _build_fixture(tmp_dir)
            outside = Path(tmp_dir) / "outside.txt"
            outside.write_text("fora\n", encoding="utf-8")
            outside_sha = linux_build.sha256_file(outside)
            traversal_name = "../outside.txt"
            sums_txt = out_dir / "SHA256SUMS"
            sums_txt.write_text(
                sums_txt.read_text(encoding="utf-8") + f"{outside_sha}  {traversal_name}\n",
                encoding="utf-8",
            )
            sums_json_path = out_dir / "SHA256SUMS.json"
            payload = json.loads(sums_json_path.read_text(encoding="utf-8"))
            payload["files"][traversal_name] = outside_sha
            sums_json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                linux_build.verify_linux_packages(out_dir)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 3. Arquivo extra não listado no diretório de saída deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = _build_fixture(tmp_dir)
            (out_dir / "unexpected-extra.bin").write_bytes(b"extra")
            with self.assertRaises(RuntimeError) as ctx:
                linux_build.verify_linux_packages(out_dir)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 4. Arquivo sensível no diretório de saída (mesmo listado em SHA256SUMS/JSON) deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = _build_fixture(tmp_dir)
            secret_file = out_dir / "credentials.json"
            secret_file.write_text('{"token":"segredo"}\n', encoding="utf-8")
            secret_sha = linux_build.sha256_file(secret_file)
            sums_txt = out_dir / "SHA256SUMS"
            sums_txt.write_text(
                sums_txt.read_text(encoding="utf-8") + f"{secret_sha}  credentials.json\n",
                encoding="utf-8",
            )
            sums_json_path = out_dir / "SHA256SUMS.json"
            payload = json.loads(sums_json_path.read_text(encoding="utf-8"))
            payload["files"]["credentials.json"] = secret_sha
            sums_json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                linux_build.verify_linux_packages(out_dir)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

    def test_verify_linux_packages_requires_strict_parity_between_sums_txt_and_json(self) -> None:
        """Falha se `verify_linux_packages` aceitar divergência ou duplicidade entre `SHA256SUMS` e `SHA256SUMS.json`."""
        linux_build = _import_module("arkhe_linux_build", LINUX_PACKAGING_BUILD_REL)

        def _build_fixture(tmp_dir: str) -> Path:
            out_dir = Path(tmp_dir) / "dist"
            linux_build.build_linux_packages(
                version="0.1.0",
                out_dir=out_dir,
                source_date_epoch=1760000000,
            )
            return out_dir

        # 1. Linha duplicada em SHA256SUMS deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = _build_fixture(tmp_dir)
            sums_txt = out_dir / "SHA256SUMS"
            lines = sums_txt.read_text(encoding="utf-8").splitlines()
            sums_txt.write_text("\n".join(lines + [lines[0]]) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                linux_build.verify_linux_packages(out_dir)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 2. Entrada extra presente em SHA256SUMS.json['files'] mas ausente em SHA256SUMS deve falhar fechado.
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = _build_fixture(tmp_dir)
            sums_json_path = out_dir / "SHA256SUMS.json"
            payload = json.loads(sums_json_path.read_text(encoding="utf-8"))
            payload["files"]["ghost.tar.gz"] = "a" * 64
            sums_json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(RuntimeError) as ctx:
                linux_build.verify_linux_packages(out_dir)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

    def test_verify_linux_packages_fails_closed_when_dpkg_deb_unavailable(self) -> None:
        """Falha se `verify_linux_packages` pular silenciosamente a verificação `.deb` quando `dpkg-deb` faltar no PATH."""
        linux_build = _import_module("arkhe_linux_build", LINUX_PACKAGING_BUILD_REL)
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_dir = Path(tmp_dir) / "dist"
            linux_build.build_linux_packages(
                version="0.1.0",
                out_dir=out_dir,
                source_date_epoch=1760000000,
            )
            with mock.patch.object(linux_build.shutil, "which", return_value=None):
                with self.assertRaises(RuntimeError) as ctx:
                    linux_build.verify_linux_packages(out_dir)
            self.assertIn("FAIL_CLOSED", str(ctx.exception))
            self.assertIn("dpkg-deb", str(ctx.exception))

    def test_provenance_mcp_cargo_drift_reports_families_and_cargo_section_diagnostics(
        self,
    ) -> None:
        """Falha se provenance-mcp Cargo.toml perder cobertura, família no mismatch ou diagnóstico de seção/commit."""
        target_rel = "packaging/core/crates/arkhe-provenance-mcp/Cargo.toml"

        # 1. Cobertura explícita no filtro `files:` do hook `unified-release-manifest-check`.
        hook_fields = _load_precommit_hook_fields(PRECOMMIT_HOOK_ID)
        self.assertIsNotNone(hook_fields)
        assert hook_fields is not None
        files_regex = hook_fields.get("files", "")
        self.assertIsNotNone(
            re.compile(files_regex).search(target_rel),
            msg=(
                f"O filtro `files:` do hook `{PRECOMMIT_HOOK_ID}` em `.pre-commit-config.yaml` "
                f"deve cobrir `{target_rel}`."
            ),
        )

        # 2. Mutação de SHA-256 em `packaging/core/crates/arkhe-provenance-mcp/Cargo.toml` deve
        # reportar as famílias afetadas (`cli` e `mcp_server`) em `[RELEASE_MANIFEST_SHA256_MISMATCH]`.
        manifest = _load_manifest()
        drifted = copy.deepcopy(manifest)
        mutated_families: list[str] = []
        for iface in drifted["interfaces"]:
            for art in iface.get("artifacts", []):
                if art.get("path") == target_rel:
                    orig = art["sha256"]
                    art["sha256"] = ("f" if orig[0] != "f" else "e") + orig[1:]
                    mutated_families.append(iface["family"])
        self.assertEqual(
            set(mutated_families),
            {"cli", "mcp_server"},
            msg=f"`{target_rel}` deve estar rastreado nas famílias `cli` e `mcp_server`.",
        )

        verification = verify_release_manifest_checksums(drifted, root=ROOT)
        self.assertFalse(verification.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_MISMATCH, verification.error_codes)
        mismatch_errors = [
            err for err in verification.errors if f"[{ERR_RELEASE_MANIFEST_SHA256_MISMATCH}]" in err
        ]
        self.assertEqual(len(mismatch_errors), 2, msg="\n".join(mismatch_errors))
        for expected_family in ("cli", "mcp_server"):
            self.assertTrue(
                any(
                    target_rel in err and f"família={expected_family}" in err
                    for err in mismatch_errors
                ),
                msg=(
                    f"`verify_release_manifest_checksums` deve reportar `família={expected_family}` "
                    f"em `[RELEASE_MANIFEST_SHA256_MISMATCH]`; erros obtidos:\n"
                    + "\n".join(mismatch_errors)
                ),
            )

        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        path_check = unified.check_manifest_paths([target_rel], drifted, root=ROOT)
        self.assertFalse(path_check.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_MISMATCH, path_check.error_codes)
        path_mismatches = [
            err for err in path_check.errors if f"[{ERR_RELEASE_MANIFEST_SHA256_MISMATCH}]" in err
        ]
        self.assertEqual(len(path_mismatches), 2, msg="\n".join(path_mismatches))
        for expected_family in ("cli", "mcp_server"):
            self.assertTrue(
                any(
                    target_rel in err and f"família={expected_family}" in err
                    for err in path_mismatches
                ),
                msg=(
                    f"`check_manifest_paths` deve reportar `família={expected_family}` "
                    f"em `[RELEASE_MANIFEST_SHA256_MISMATCH]`; erros obtidos:\n"
                    + "\n".join(path_mismatches)
                ),
            )

        # 3. Classificação de seções Cargo.toml (`[dev-dependencies]` vs. build).
        dev_only_diff = (
            "@@ -1,6 +1,7 @@\n"
            " [package]\n"
            ' name = "arkhe-provenance-mcp"\n'
            " [dependencies]\n"
            ' serde = "1"\n'
            " [dev-dependencies]\n"
            '+arkhe-platform = { path = "../arkhe-platform", features = ["http", "test-support"] }\n'
        )
        self.assertEqual(
            unified.classify_cargo_toml_drift_sections(dev_only_diff),
            ("dev-dependencies", ("dev-dependencies",)),
        )

        build_only_diff = (
            "@@ -1,5 +1,6 @@\n"
            " [package]\n"
            ' name = "arkhe-provenance-mcp"\n'
            " [dependencies]\n"
            '+tokio = "1"\n'
            " [dev-dependencies]\n"
            ' serde = "1"\n'
        )
        self.assertEqual(
            unified.classify_cargo_toml_drift_sections(build_only_diff),
            ("build", ("dependencies",)),
        )

        mixed_diff = (
            "@@ -1,5 +1,7 @@\n"
            " [package]\n"
            ' name = "arkhe-provenance-mcp"\n'
            " [dependencies]\n"
            '+tokio = "1"\n'
            " [dev-dependencies]\n"
            '+proptest = "1"\n'
        )
        self.assertEqual(
            unified.classify_cargo_toml_drift_sections(mixed_diff),
            ("build+dev-dependencies", ("dependencies", "dev-dependencies")),
        )

        # 4. Execução CLI `--check` e `--check-paths` em manifesto com drift deve falhar fechado
        # (exit 1) destacando família, commit e seção `[dev-dependencies]` / build em stderr.
        with tempfile.TemporaryDirectory() as tmp_dir:
            drifted_manifest_path = Path(tmp_dir) / "drifted-provenance-manifest.json"
            drifted_manifest_path.write_text(
                json.dumps(drifted, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            check_stderr = io.StringIO()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(check_stderr),
            ):
                rc_check = unified.main(["--check", "--manifest", str(drifted_manifest_path)])
            self.assertEqual(rc_check, 1)
            check_err_text = check_stderr.getvalue()
            self.assertIn("família=cli", check_err_text)
            self.assertIn("família=mcp_server", check_err_text)
            self.assertIn("Diagnóstico de drift", check_err_text)
            self.assertIn("fail-closed", check_err_text)
            self.assertRegex(
                check_err_text,
                r"escopo=(build|dev-dependencies|build\+dev-dependencies)",
            )
            self.assertRegex(check_err_text, r"seções=\[[^\]]+\]")
            self.assertIn("unified_release_packaging.py --generate --check", check_err_text)

            paths_stderr = io.StringIO()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(paths_stderr),
            ):
                rc_paths = unified.main(
                    [
                        "--manifest",
                        str(drifted_manifest_path),
                        "--check-paths",
                        target_rel,
                    ]
                )
            self.assertEqual(rc_paths, 1)
            paths_err_text = paths_stderr.getvalue()
            self.assertIn("família=cli", paths_err_text)
            self.assertIn("família=mcp_server", paths_err_text)
            self.assertIn("Diagnóstico de drift", paths_err_text)
            self.assertIn("fail-closed", paths_err_text)
            self.assertRegex(
                paths_err_text,
                r"escopo=(build|dev-dependencies|build\+dev-dependencies)",
            )
            self.assertRegex(paths_err_text, r"seções=\[[^\]]+\]")
            self.assertIn("unified_release_packaging.py --generate --check", paths_err_text)

        # 5. Repositório git sintético: alteração não commitada em `[dev-dependencies]` vs. build.
        with tempfile.TemporaryDirectory() as tmp_repo_str:
            tmp_repo = Path(tmp_repo_str)
            cargo_file = tmp_repo / "Cargo.toml"
            cargo_file.write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
                '[dependencies]\nserde = "1"\n\n'
                "[dev-dependencies]\n",
                encoding="utf-8",
            )
            for git_cmd in (
                ["git", "init"],
                ["git", "config", "user.email", "test@arkhe.local"],
                ["git", "config", "user.name", "Arkhe Test"],
                ["git", "add", "Cargo.toml"],
                ["git", "commit", "-m", "chore: initial cargo"],
            ):
                proc = subprocess.run(
                    git_cmd, cwd=tmp_repo, capture_output=True, text=True, check=False
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)

            # Alteração somente em [dev-dependencies] no working tree.
            cargo_file.write_text(
                cargo_file.read_text(encoding="utf-8") + 'proptest = "1"\n',
                encoding="utf-8",
            )
            diag_lines = unified.diagnose_manifest_drift(["Cargo.toml"], root=tmp_repo)
            self.assertEqual(len(diag_lines), 1)
            self.assertIn("working-tree", diag_lines[0])
            self.assertIn("escopo=dev-dependencies", diag_lines[0])
            self.assertIn("[dev-dependencies]", diag_lines[0])
            self.assertIn("fail-closed", diag_lines[0])

    def test_python_sdk_drift_check_paths_fails_closed(self) -> None:
        """Falha se alterações em `packaging/core/sdk/arkhe_sdk.py` sem ressincronização passarem por `--check-paths`."""
        target_rel = "packaging/core/sdk/arkhe_sdk.py"

        # 1. Cobertura explícita no filtro `files:` do hook `unified-release-manifest-check`.
        hook_fields = _load_precommit_hook_fields(PRECOMMIT_HOOK_ID)
        self.assertIsNotNone(hook_fields)
        if hook_fields is None:
            self.fail(f"Hook `{PRECOMMIT_HOOK_ID}` ausente em `.pre-commit-config.yaml`.")
        files_regex = hook_fields.get("files", "")
        self.assertIsNotNone(
            re.compile(files_regex).search(target_rel),
            msg=(
                f"O filtro `files:` do hook `{PRECOMMIT_HOOK_ID}` em `.pre-commit-config.yaml` "
                f"deve cobrir `{target_rel}`."
            ),
        )

        # 2. O manifesto canônico do repositório deve estar sincronizado com `packaging/core/sdk/arkhe_sdk.py`.
        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)
        sync_stderr = io.StringIO()
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(sync_stderr),
        ):
            rc_sync = unified.main(["--check-paths", target_rel])
        self.assertEqual(
            rc_sync,
            0,
            msg=(
                f"`unified_release_packaging.py --check-paths {target_rel}` falhou "
                f"(exit={rc_sync}); ressincronize `config/release-manifest.json`:\n"
                f"{sync_stderr.getvalue()}"
            ),
        )

        # 3. Mutação de SHA-256 em `packaging/core/sdk/arkhe_sdk.py` sem ressincronização deve
        # ser rejeitada fail-closed por `check_manifest_paths` e pela CLI `--check-paths`
        # com `[RELEASE_MANIFEST_SHA256_MISMATCH]` e família `sdks`.
        manifest = _load_manifest()
        drifted = copy.deepcopy(manifest)
        mutated_families: list[str] = []
        for iface in drifted["interfaces"]:
            for art in iface.get("artifacts", []):
                if art.get("path") == target_rel:
                    orig = art["sha256"]
                    art["sha256"] = ("f" if orig[0] != "f" else "e") + orig[1:]
                    mutated_families.append(iface["family"])
        self.assertEqual(
            mutated_families,
            ["sdks"],
            msg=f"`{target_rel}` deve estar rastreado na família `sdks`.",
        )

        path_check = unified.check_manifest_paths([target_rel], drifted, root=ROOT)
        self.assertFalse(path_check.ok)
        self.assertIn(ERR_RELEASE_MANIFEST_SHA256_MISMATCH, path_check.error_codes)
        path_mismatches = [
            err for err in path_check.errors if f"[{ERR_RELEASE_MANIFEST_SHA256_MISMATCH}]" in err
        ]
        self.assertEqual(len(path_mismatches), 1, msg="\n".join(path_mismatches))
        self.assertIn(target_rel, path_mismatches[0])
        self.assertIn("família=sdks", path_mismatches[0])

        with tempfile.TemporaryDirectory() as tmp_dir:
            drifted_manifest_path = Path(tmp_dir) / "drifted-sdk-manifest.json"
            drifted_manifest_path.write_text(
                json.dumps(drifted, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            paths_stderr = io.StringIO()
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(paths_stderr),
            ):
                rc_paths = unified.main(
                    [
                        "--manifest",
                        str(drifted_manifest_path),
                        "--check-paths",
                        target_rel,
                    ]
                )
            self.assertEqual(rc_paths, 1)
            paths_err_text = paths_stderr.getvalue()
            self.assertIn(f"[{ERR_RELEASE_MANIFEST_SHA256_MISMATCH}]", paths_err_text)
            self.assertIn(target_rel, paths_err_text)
            self.assertIn("família=sdks", paths_err_text)
            self.assertIn("Diagnóstico de drift", paths_err_text)
            self.assertIn("fail-closed", paths_err_text)
            self.assertIn("unified_release_packaging.py --generate --check", paths_err_text)

    def test_fast_check_paths_job_has_dedicated_concurrency_and_no_heavy_dependencies(
        self,
    ) -> None:
        """Falha se o manifesto estiver dessincronizado ou se `--check-paths` não rodar em job rápido dedicado."""
        # 1. `config/release-manifest.json` deve estar sincronizado com os 31 artefatos rastreados.
        manifest = _load_manifest()
        verification = verify_release_manifest_checksums(
            manifest, root=ROOT, require_smoke_pass=True
        )
        self.assertTrue(
            verification.ok,
            msg="Manifesto de release dessincronizado:\n" + "\n".join(verification.errors),
        )
        self.assertEqual(
            verification.checked_artifacts,
            31,
            msg="Manifesto de release deve cobrir os 31 artefatos rastreados.",
        )

        # 2. `.github/workflows/governance-meta-gate.yml` deve isolar `--check-paths` em job leve
        # dedicado com `concurrency` próprio e sem `needs:` em jobs pesados.
        workflow_path = ROOT / GOVERNANCE_META_GATE_WORKFLOW_REL
        self.assertTrue(workflow_path.is_file(), msg=f"Workflow ausente: {workflow_path}")
        workflow_text = workflow_path.read_text(encoding="utf-8")
        fast_job_errors = _validate_fast_check_paths_job(workflow_text)
        self.assertEqual(
            fast_job_errors,
            [],
            msg=(
                f"`{GOVERNANCE_META_GATE_WORKFLOW_REL}` deve executar `--check-paths` em job "
                "dedicado com `concurrency` próprio e sem depender de jobs pesados:\n"
                + "\n".join(fast_job_errors)
            ),
        )

        # 3. Controles negativos anti-vacuidade:
        # 3a. Adicionar dependência `needs:` em job pesado deve falhar.
        dependent_workflow = (
            "name: synthetic-dependent\n"
            "on:\n"
            "  pull_request:\n"
            "concurrency:\n"
            "  group: ${{ github.workflow }}-${{ github.ref }}\n"
            "  cancel-in-progress: true\n"
            "jobs:\n"
            "  release-manifest-fast-gate:\n"
            "    needs: [governance-meta-gate]\n"
            "    concurrency:\n"
            "      group: ${{ github.workflow }}-fast-${{ github.ref }}\n"
            "      cancel-in-progress: true\n"
            "    steps:\n"
            "      - name: Fast check\n"
            "        run: |\n"
            f"          python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check-paths foo\n"
            f"          echo 'python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --generate --check'\n"
        )
        dep_errors = _validate_fast_check_paths_job(dependent_workflow)
        self.assertTrue(
            any("needs:" in err for err in dep_errors),
            msg=f"Esperava rejeição de `needs:` no job rápido; obtido: {dep_errors}",
        )

        # 3b. Omitir `concurrency` dedicado no job rápido deve falhar.
        no_conc_workflow = (
            "name: synthetic-no-conc\n"
            "on:\n"
            "  pull_request:\n"
            "concurrency:\n"
            "  group: ${{ github.workflow }}-${{ github.ref }}\n"
            "  cancel-in-progress: true\n"
            "jobs:\n"
            "  release-manifest-fast-gate:\n"
            "    steps:\n"
            "      - name: Fast check\n"
            "        run: |\n"
            f"          python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check-paths foo\n"
            f"          echo 'python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --generate --check'\n"
        )
        no_conc_errors = _validate_fast_check_paths_job(no_conc_workflow)
        self.assertTrue(
            any("concurrency.group" in err for err in no_conc_errors),
            msg=f"Esperava rejeição de ausência de `concurrency` dedicado; obtido: {no_conc_errors}",
        )

        # 3c. Misturar etapa pesada (`python3 -m unittest`) no mesmo job rápido deve falhar.
        heavy_mixed_workflow = (
            "name: synthetic-heavy\n"
            "on:\n"
            "  pull_request:\n"
            "concurrency:\n"
            "  group: ${{ github.workflow }}-${{ github.ref }}\n"
            "  cancel-in-progress: true\n"
            "jobs:\n"
            "  release-manifest-fast-gate:\n"
            "    concurrency:\n"
            "      group: ${{ github.workflow }}-fast-${{ github.ref }}\n"
            "      cancel-in-progress: true\n"
            "    steps:\n"
            "      - name: Fast check\n"
            "        run: |\n"
            f"          python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --check-paths foo\n"
            f"          echo 'python3 {UNIFIED_RELEASE_PACKAGING_SCRIPT_REL} --generate --check'\n"
            "      - name: Heavy tests\n"
            "        run: python3 -m unittest discover -s scripts/tests\n"
        )
        heavy_errors = _validate_fast_check_paths_job(heavy_mixed_workflow)
        self.assertTrue(
            any("etapas pesadas" in err for err in heavy_errors),
            msg=f"Esperava rejeição de etapa pesada no job rápido; obtido: {heavy_errors}",
        )

    def test_smoke_docker_compose_enforces_nonroot_distroless_and_probe_readyz_healthcheck(
        self,
    ) -> None:
        """Falha se _smoke_docker_compose deixar de impor USER não-root, distroless ou HEALTHCHECK --probe-readyz."""
        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)

        # 1. Repositório real deve passar integralmente.
        status = unified._smoke_docker_compose(ROOT)
        self.assertEqual(status.status, "PASS")
        self.assertIn("ops/runtime/Dockerfile", status.checked_targets)
        self.assertIn("ops/mcp/Dockerfile", status.checked_targets)
        self.assertIn("deploy/federation/Dockerfile.arkhe-runtime", status.checked_targets)

        # 2. Controles negativos fail-closed em `_validate_dockerfile_hardening`:
        # 2a. Dockerfile sem USER ou com USER root/0 no estágio final deve falhar.
        for bad_user in ("", "USER root", "USER 0", "USER 0:0"):
            with self.subTest(bad_user=bad_user or "<missing>"):
                df = (
                    "FROM gcr.io/distroless/cc-debian12:nonroot\n"
                    f"{bad_user}\n"
                    'ENTRYPOINT ["/usr/local/bin/app"]\n'
                )
                errs = unified._validate_dockerfile_hardening("ops/health-agent/Dockerfile", df)
                self.assertTrue(
                    any("USER não-root" in e for e in errs),
                    msg=f"Esperava falha de USER não-root para {bad_user!r}, obtido: {errs}",
                )

        # 2b. Dockerfile não-distroless sem HEALTHCHECK, com HEALTHCHECK NONE ou em forma shell deve falhar.
        for bad_hc in (
            "",
            "HEALTHCHECK NONE",
            "HEALTHCHECK CMD node src/index.js --probe-readyz",
        ):
            with self.subTest(bad_hc=bad_hc or "<missing>"):
                df = (
                    "FROM docker.io/library/node:24-alpine\n"
                    "USER node\n"
                    f"{bad_hc}\n"
                    'CMD ["node", "src/index.js"]\n'
                )
                errs = unified._validate_dockerfile_hardening("ops/custom/Dockerfile", df)
                self.assertTrue(
                    any("HEALTHCHECK" in e for e in errs),
                    msg=f"Esperava falha de HEALTHCHECK para {bad_hc!r}, obtido: {errs}",
                )

        # 2c. ops/runtime/Dockerfile e deploy/federation/Dockerfile.arkhe-runtime devem rejeitar
        #     base não-distroless, uso de curl/apt-get/bash ou ausência de --probe-readyz.
        for runtime_df_rel in (
            "ops/runtime/Dockerfile",
            "deploy/federation/Dockerfile.arkhe-runtime",
        ):
            with self.subTest(runtime_df=runtime_df_rel):
                non_distroless = (
                    "FROM docker.io/library/debian:bookworm-slim\n"
                    "RUN apt-get update && apt-get install -y curl\n"
                    "USER 65532:65532\n"
                    'HEALTHCHECK CMD ["/usr/local/bin/arkhe-runtime", "--probe-readyz"]\n'
                )
                errs = unified._validate_dockerfile_hardening(runtime_df_rel, non_distroless)
                self.assertTrue(any("gcr.io/distroless/cc-debian12:nonroot" in e for e in errs))
                self.assertTrue(any("apt-get/bash/curl" in e for e in errs))

                missing_probe = (
                    "FROM gcr.io/distroless/cc-debian12:nonroot\n"
                    "USER 65532:65532\n"
                    'ENTRYPOINT ["/usr/local/bin/arkhe-runtime"]\n'
                )
                errs_probe = unified._validate_dockerfile_hardening(runtime_df_rel, missing_probe)
                self.assertTrue(any("--probe-readyz" in e for e in errs_probe))

        # 2d. ops/mcp/Dockerfile sem HEALTHCHECK --probe-readyz deve falhar.
        mcp_no_probe = (
            "FROM docker.io/library/node:24-alpine\n"
            "USER node\n"
            'HEALTHCHECK CMD ["node", "-e", "process.exit(0)"]\n'
            'CMD ["node", "src/index.js"]\n'
        )
        errs_mcp = unified._validate_dockerfile_hardening("ops/mcp/Dockerfile", mcp_no_probe)
        self.assertTrue(any("--probe-readyz" in e for e in errs_mcp))

    def test_smoke_docker_compose_enforces_nonroot_user_and_healthcheck_fail_closed(self) -> None:
        """Falha se `_smoke_docker_compose` deixar de exigir USER não-root e HEALTHCHECK fail-closed."""
        unified = _import_module("unified_release_packaging", UNIFIED_RELEASE_PACKAGING_SCRIPT_REL)

        # 1. Execução no repositório real deve passar com todos os Dockerfiles endurecidos.
        smoke_status = unified._smoke_docker_compose(ROOT)
        self.assertEqual(smoke_status.status, "PASS")
        self.assertIn("ops/runtime/Dockerfile", smoke_status.checked_targets)
        self.assertIn("ops/mcp/Dockerfile", smoke_status.checked_targets)

        tracked_docker_compose_files = (
            "docker-compose.yml",
            "packaging/core/deploy/compose.yaml",
            "deploy/federation/docker-compose.yml",
            "ops/runtime/Dockerfile",
            "ops/mcp/Dockerfile",
            "ops/health-agent/Dockerfile",
            "packaging/core/deploy/Dockerfile",
            "deploy/federation/Dockerfile.arkhe-runtime",
        )

        def _stage_copy(tmp_root: Path) -> None:
            for rel in tracked_docker_compose_files:
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text((ROOT / rel).read_text(encoding="utf-8"), encoding="utf-8")

        # 2. Remover HEALTHCHECK ou trocar por HEALTHCHECK NONE em ops/runtime e ops/mcp deve falhar.
        for dockerfile_rel in ("ops/runtime/Dockerfile", "ops/mcp/Dockerfile"):
            with self.subTest(case="missing_healthcheck", dockerfile=dockerfile_rel):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = Path(tmp_dir)
                    _stage_copy(tmp_root)
                    target = tmp_root / dockerfile_rel
                    without_hc = "\n".join(
                        line
                        for line in target.read_text(encoding="utf-8").splitlines()
                        if not line.lstrip().upper().startswith("HEALTHCHECK ")
                    )
                    target.write_text(without_hc + "\n", encoding="utf-8")
                    with self.assertRaises(RuntimeError) as ctx:
                        unified._smoke_docker_compose(tmp_root)
                    self.assertIn("HEALTHCHECK", str(ctx.exception))

            with self.subTest(case="healthcheck_none", dockerfile=dockerfile_rel):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = Path(tmp_dir)
                    _stage_copy(tmp_root)
                    target = tmp_root / dockerfile_rel
                    with_none = "\n".join(
                        "HEALTHCHECK NONE"
                        if line.lstrip().upper().startswith("HEALTHCHECK ")
                        else line
                        for line in target.read_text(encoding="utf-8").splitlines()
                    )
                    target.write_text(with_none + "\n", encoding="utf-8")
                    with self.assertRaises(RuntimeError) as ctx:
                        unified._smoke_docker_compose(tmp_root)
                    self.assertIn("HEALTHCHECK NONE", str(ctx.exception))

        # 3. Remover USER não-root ou definir USER root / USER 0 deve falhar fechado.
        for dockerfile_rel in (
            "ops/runtime/Dockerfile",
            "ops/mcp/Dockerfile",
            "ops/health-agent/Dockerfile",
            "packaging/core/deploy/Dockerfile",
            "deploy/federation/Dockerfile.arkhe-runtime",
        ):
            with self.subTest(case="missing_user", dockerfile=dockerfile_rel):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = Path(tmp_dir)
                    _stage_copy(tmp_root)
                    target = tmp_root / dockerfile_rel
                    without_user = "\n".join(
                        line
                        for line in target.read_text(encoding="utf-8").splitlines()
                        if not line.lstrip().upper().startswith("USER ")
                    )
                    target.write_text(without_user + "\n", encoding="utf-8")
                    with self.assertRaises(RuntimeError) as ctx:
                        unified._smoke_docker_compose(tmp_root)
                    self.assertIn("USER", str(ctx.exception))

        for bad_user in ("USER root", "USER 0", "USER 0:0"):
            with self.subTest(case="root_user", directive=bad_user):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = Path(tmp_dir)
                    _stage_copy(tmp_root)
                    target = tmp_root / "ops/runtime/Dockerfile"
                    with_root = "\n".join(
                        bad_user if line.lstrip().upper().startswith("USER ") else line
                        for line in target.read_text(encoding="utf-8").splitlines()
                    )
                    target.write_text(with_root + "\n", encoding="utf-8")
                    with self.assertRaises(RuntimeError) as ctx:
                        unified._smoke_docker_compose(tmp_root)
                    self.assertIn("root/0", str(ctx.exception))

        # 4. Estágio distroless com HEALTHCHECK baseado em CMD-SHELL deve falhar fechado.
        for distroless_rel in ("packaging/core/deploy/Dockerfile", "ops/health-agent/Dockerfile"):
            with self.subTest(case="distroless_cmd_shell", dockerfile=distroless_rel):
                with tempfile.TemporaryDirectory() as tmp_dir:
                    tmp_root = Path(tmp_dir)
                    _stage_copy(tmp_root)
                    target = tmp_root / distroless_rel
                    text = target.read_text(encoding="utf-8")
                    target.write_text(
                        text + "\nHEALTHCHECK CMD-SHELL curl -sf http://127.0.0.1:8080/health\n",
                        encoding="utf-8",
                    )
                    with self.assertRaises(RuntimeError) as ctx:
                        unified._smoke_docker_compose(tmp_root)
                    self.assertIn("CMD-SHELL", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
