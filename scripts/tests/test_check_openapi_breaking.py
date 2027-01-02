"""Testes consumidores fail-closed para `scripts/check_openapi_breaking.py` e alvo `make check-contracts`."""

from __future__ import annotations

import copy
import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = Path(__file__).resolve().parent.parent
MAKEFILE_PATH = REPO_ROOT / "Makefile"
WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "openapi-contracts.yml"
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
PRECOMMIT_CONFIG_PATH = REPO_ROOT / ".pre-commit-config.yaml"
ASK_SPEC_REL = "apps/arkhe-ask/openapi.json"
CUSTODY_SPEC_REL = "apps/arkhe-custody/openapi.json"
RUNTIME_SPEC_REL = "orchestration/arkhe-runtime/openapi.json"
SOLANA_SWAP_SPEC_REL = "orchestration/arkhe-runtime/config/solana-swap-openapi.json"
RUNTIME_HTTP_ROUTES_PATH = REPO_ROOT / "orchestration/arkhe-runtime/src/http_routes.rs"
SERVING_SPEC_REL = "integrations/arkhe-python-runtime/openapi.json"
AACA_EVIDENCE_SPEC_REL = "schemas/aaca/aaca-evidence-api.openapi.v1.json"
RELEASE_MANIFEST_REL = "config/release-manifest.json"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_openapi_breaking as openapi_gate  # noqa: E402


def _git(repo_dir: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        rc = openapi_gate.main(argv)
    return rc, stdout_buf.getvalue(), stderr_buf.getvalue()


def _load_real_spec(relpath: str) -> dict[str, Any]:
    return json.loads((REPO_ROOT / relpath).read_text(encoding="utf-8"))


def _init_openapi_git_fixture(tmp_root: Path) -> tuple[Path, str]:
    """Cria um repositório git temporário com as especificações OpenAPI reais como baseline."""
    repo_dir = tmp_root / "arkhe-chain"
    for rel in (
        ASK_SPEC_REL,
        CUSTODY_SPEC_REL,
        RUNTIME_SPEC_REL,
        SOLANA_SWAP_SPEC_REL,
        SERVING_SPEC_REL,
        AACA_EVIDENCE_SPEC_REL,
    ):
        dst = repo_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / rel, dst)

    _git(repo_dir, "init")
    _git(repo_dir, "config", "user.name", "Arkhe Test")
    _git(repo_dir, "config", "user.email", "test@arkhe.local")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "chore: baseline openapi specs")
    base_sha = _git(repo_dir, "rev-parse", "HEAD")
    return repo_dir, base_sha


def _write_json(path: Path, doc: dict[str, Any]) -> None:
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def test_openapi_breaking_gate_blocks_removed_route_and_required_request_field() -> None:
    """Falha se o gate OpenAPI ou o acoplamento em `Makefile` (`check-contracts`) for removido."""
    # 1. Acoplamento obrigatório em `Makefile` (`check-contracts:`).
    makefile_text = MAKEFILE_PATH.read_text(encoding="utf-8")
    match = re.search(
        r"(?ms)^check-contracts:\s*\n((?:\t[^\n]*\n?)+)",
        makefile_text,
    )
    assert match is not None, "Alvo `check-contracts:` não encontrado no Makefile."
    recipe = match.group(1)
    assert "scripts/check_openapi_breaking.py --check-breaking $(BASE_REF)" in recipe, (
        "Alvo `check-contracts` no Makefile deve invocar "
        "`scripts/check_openapi_breaking.py --check-breaking $(BASE_REF)`."
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        repo_dir, base_sha = _init_openapi_git_fixture(Path(tmpdir))

        # 2. Baseline intacto deve passar com schema `arkhe-openapi-breaking-v1`.
        rc_ok, stdout_ok, stderr_ok = _run_main(
            ["--check-breaking", base_sha, "--repo-root", str(repo_dir)]
        )
        assert rc_ok == 0, f"baseline deveria passar, obtido rc={rc_ok}, stderr={stderr_ok}"
        payload_ok = json.loads(stdout_ok)
        assert payload_ok["schema_version"] == "arkhe-openapi-breaking-v1"
        assert payload_ok["status"] == "ok"
        assert payload_ok["specs_checked"] == len(openapi_gate.DEFAULT_OPENAPI_SPECS)
        assert payload_ok["breaking_changes"] == []

        # 3. Remover rota em `arkhe-ask` + adicionar campo obrigatório em request de `arkhe-custody`
        #    deve falhar com exit 1 e reportar ambos os códigos de quebra.
        ask_path = repo_dir / ASK_SPEC_REL
        ask_doc = json.loads(ask_path.read_text(encoding="utf-8"))
        del ask_doc["paths"]["/v1/ask/stream"]
        _write_json(ask_path, ask_doc)

        custody_path = repo_dir / CUSTODY_SPEC_REL
        custody_doc = json.loads(custody_path.read_text(encoding="utf-8"))
        commit_req = custody_doc["components"]["schemas"]["CustodyCommitRequest"]
        commit_req["properties"]["mandatory_nonce"] = {"type": "string"}
        commit_req["required"].append("mandatory_nonce")
        _write_json(custody_path, custody_doc)

        rc_fail, stdout_fail, stderr_fail = _run_main(
            ["--check-breaking", base_sha, "--repo-root", str(repo_dir)]
        )
        assert rc_fail == 1, f"quebra OpenAPI deve retornar exit 1, obtido {rc_fail}"
        assert "FAIL" in stderr_fail or "quebra" in stderr_fail.lower()
        payload_fail = json.loads(stdout_fail)
        assert payload_fail["schema_version"] == "arkhe-openapi-breaking-v1"
        assert payload_fail["status"] == "breaking_rejected"
        codes = {(item["spec"], item["code"]) for item in payload_fail["breaking_changes"]}
        assert (ASK_SPEC_REL, openapi_gate.CODE_PATH_REMOVED) in codes, (
            f"esperava {openapi_gate.CODE_PATH_REMOVED} para {ASK_SPEC_REL}, obtido: {payload_fail}"
        )
        assert (CUSTODY_SPEC_REL, openapi_gate.CODE_REQUEST_REQUIRED_FIELD_ADDED) in codes, (
            f"esperava {openapi_gate.CODE_REQUEST_REQUIRED_FIELD_ADDED} para {CUSTODY_SPEC_REL}, "
            f"obtido: {payload_fail}"
        )


def test_default_specs_include_runtime_and_solana_swap() -> None:
    """Falha se `arkhe-runtime/openapi.json` ou `solana-swap-openapi.json` sair do gate padrão."""
    assert RUNTIME_SPEC_REL in openapi_gate.DEFAULT_OPENAPI_SPECS, (
        f"{RUNTIME_SPEC_REL} deve estar registrado em DEFAULT_OPENAPI_SPECS"
    )
    assert SOLANA_SWAP_SPEC_REL in openapi_gate.DEFAULT_OPENAPI_SPECS, (
        f"{SOLANA_SWAP_SPEC_REL} deve estar registrado em DEFAULT_OPENAPI_SPECS"
    )

    runtime_doc = _load_real_spec(RUNTIME_SPEC_REL)
    assert runtime_doc["openapi"] == "3.1.0"
    routes_src = RUNTIME_HTTP_ROUTES_PATH.read_text(encoding="utf-8")
    declared_routes = re.findall(r'\.route\("([^"]+)"', routes_src)
    assert len(declared_routes) == 19, (
        f"esperadas 19 rotas core em http_routes.rs, encontradas {len(declared_routes)}"
    )
    declared_route_set = set(declared_routes)
    documented_routes = set(runtime_doc["paths"].keys())
    missing_routes = [route for route in declared_routes if route not in documented_routes]
    assert not missing_routes, (
        f"rotas de http_routes.rs ausentes em {RUNTIME_SPEC_REL}: {missing_routes}"
    )
    phantom_routes = sorted(documented_routes - declared_route_set)
    assert not phantom_routes, (
        f"rotas fantasmas em {RUNTIME_SPEC_REL} ausentes em http_routes.rs: {phantom_routes}"
    )

    for immutable_route in (
        "/evidence/{digest}",
        "/v1/evidence/{digest}",
        "/objects/{kind}/{digest}",
        "/v1/objects/{kind}/{digest}",
    ):
        get_op = runtime_doc["paths"][immutable_route]["get"]
        resp_200 = get_op["responses"]["200"]
        assert "ETag" in resp_200.get("headers", {}), (
            f"{immutable_route} deve documentar header ETag na resposta 200"
        )
        assert "Cache-Control" in resp_200.get("headers", {}), (
            f"{immutable_route} deve documentar header Cache-Control na resposta 200"
        )
        assert "304" in get_op["responses"], (
            f"{immutable_route} deve documentar resposta 304 Not Modified"
        )

    solana_doc = _load_real_spec(SOLANA_SWAP_SPEC_REL)
    assert solana_doc["openapi"] == "3.1.0"


def test_runtime_openapi_synced_with_release_manifest() -> None:
    """Falha fechado se `orchestration/arkhe-runtime/openapi.json` divergir de `config/release-manifest.json`."""
    manifest_path = REPO_ROOT / RELEASE_MANIFEST_REL
    if not manifest_path.is_file():
        raise AssertionError(f"Manifesto de release ausente: {manifest_path}")

    runtime_spec_path = REPO_ROOT / RUNTIME_SPEC_REL
    if not runtime_spec_path.is_file():
        raise AssertionError(f"Especificação OpenAPI do runtime ausente: {runtime_spec_path}")

    raw_bytes = runtime_spec_path.read_bytes()
    actual_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    actual_size_bytes = len(raw_bytes)

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    matching_artifacts = [
        artifact
        for iface in manifest.get("interfaces", [])
        if isinstance(iface, dict)
        for artifact in iface.get("artifacts", [])
        if isinstance(artifact, dict) and artifact.get("path") == RUNTIME_SPEC_REL
    ]
    if not matching_artifacts:
        raise AssertionError(
            f"Artefato `{RUNTIME_SPEC_REL}` não encontrado em `{RELEASE_MANIFEST_REL}`. "
            "Execute `python3 scripts/unified_release_packaging.py --generate --check`."
        )

    for artifact in matching_artifacts:
        expected_sha256 = artifact.get("sha256")
        expected_size_bytes = artifact.get("size_bytes")
        if expected_sha256 != actual_sha256 or expected_size_bytes != actual_size_bytes:
            raise AssertionError(
                f"Drift detectado entre `{RUNTIME_SPEC_REL}` e `{RELEASE_MANIFEST_REL}` "
                f"(id={artifact.get('id')!r}): esperado sha256={expected_sha256} "
                f"({expected_size_bytes} B), obtido sha256={actual_sha256} "
                f"({actual_size_bytes} B). Execute "
                "`python3 scripts/unified_release_packaging.py --generate --check` "
                "para ressincronizar `config/release-manifest.json`."
            )


def test_all_default_specs_enforce_rfc9457_problem_details() -> None:
    """Falha se qualquer spec em DEFAULT_OPENAPI_SPECS regredir para HttpApiError/ErrorResponse ou application/json em 4xx/5xx."""
    assert AACA_EVIDENCE_SPEC_REL in openapi_gate.DEFAULT_OPENAPI_SPECS, (
        f"{AACA_EVIDENCE_SPEC_REL} deve estar registrado em DEFAULT_OPENAPI_SPECS"
    )
    required_problem_fields = {"type", "title", "status", "detail", "code"}
    solana_domain_error_schemas = {
        "#/components/schemas/EvaluateSwapResponse",
        "#/components/schemas/SigningBoundaryResponse",
        "#/components/schemas/SignedConfirmationReceipt",
        "#/components/schemas/VerifyBundleResponse",
    }

    for spec_rel in openapi_gate.DEFAULT_OPENAPI_SPECS:
        doc = _load_real_spec(spec_rel)
        schemas = doc.get("components", {}).get("schemas", {})
        assert "HttpApiError" not in schemas, (
            f"{spec_rel} não deve manter o schema legado HttpApiError"
        )
        assert "ErrorResponse" not in schemas, (
            f"{spec_rel} não deve manter o schema legado ErrorResponse"
        )
        assert "ProblemDetails" in schemas, (
            f"{spec_rel} deve declarar components.schemas.ProblemDetails (RFC 9457)"
        )
        problem_schema = schemas["ProblemDetails"]
        missing_required = required_problem_fields - set(problem_schema.get("required", []))
        assert not missing_required, (
            f"{spec_rel} ProblemDetails sem campos RFC 9457 obrigatórios: {sorted(missing_required)}"
        )

        if spec_rel == RUNTIME_SPEC_REL:
            props = problem_schema.get("properties", {})
            assert "error" in props and "message" in props, (
                f"{spec_rel} ProblemDetails deve documentar extensões retrocompatíveis `error` e `message`"
            )
            responses_comp = doc.get("components", {}).get("responses", {})
            for resp_name in (
                "BadRequestError",
                "UnauthorizedError",
                "ForbiddenError",
                "NotFoundError",
                "ServiceUnavailableError",
            ):
                resp_obj = responses_comp.get(resp_name, {})
                content = resp_obj.get("content", {})
                assert "application/json" not in content, (
                    f"{spec_rel} components.responses.{resp_name} não deve usar application/json"
                )
                assert (
                    content.get("application/problem+json", {}).get("schema", {}).get("$ref")
                    == "#/components/schemas/ProblemDetails"
                ), (
                    f"{spec_rel} components.responses.{resp_name} deve usar application/problem+json "
                    "com $ref #/components/schemas/ProblemDetails"
                )

        for path, methods in doc.get("paths", {}).items():
            for method, operation in methods.items():
                if not isinstance(operation, dict):
                    continue
                for status_code, raw_resp in operation.get("responses", {}).items():
                    if not (status_code.startswith("4") or status_code.startswith("5")):
                        continue
                    resolved_resp, _ = openapi_gate._resolve_ref(doc, raw_resp)
                    content = resolved_resp.get("content", {})
                    if not content:
                        continue
                    if spec_rel == SOLANA_SWAP_SPEC_REL:
                        json_ref = content.get("application/json", {}).get("schema", {}).get("$ref")
                        if json_ref in solana_domain_error_schemas:
                            continue
                    assert "application/json" not in content, (
                        f"{spec_rel} {method.upper()} {path} ({status_code}) não deve usar "
                        "application/json em resposta de erro 4xx/5xx"
                    )
                    problem_ref = (
                        content.get("application/problem+json", {}).get("schema", {}).get("$ref")
                    )
                    assert problem_ref == "#/components/schemas/ProblemDetails", (
                        f"{spec_rel} {method.upper()} {path} ({status_code}) deve usar "
                        "application/problem+json -> #/components/schemas/ProblemDetails, "
                        f"obtido: {content}"
                    )


def _extract_yaml_job_block(workflow_text: str, job_id: str) -> str | None:
    """Extrai o bloco YAML de um job sob `jobs:` em um workflow GitHub Actions."""
    lines = workflow_text.splitlines()
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        if line == f"  {job_id}:":
            start_idx = idx
            break
    if start_idx is None:
        return None
    end_idx = len(lines)
    for idx in range(start_idx + 1, len(lines)):
        line = lines[idx]
        if re.match(r"^  [A-Za-z0-9_-]+:\s*$", line) or (line and not line.startswith(" ")):
            end_idx = idx
            break
    return "\n".join(lines[start_idx:end_idx])


def _extract_precommit_hook_block(precommit_text: str, hook_id: str) -> str | None:
    """Extrai o bloco YAML de um hook específico em `.pre-commit-config.yaml`."""
    lines = precommit_text.splitlines()
    start_idx: int | None = None
    hook_indent = 0
    for idx, line in enumerate(lines):
        stripped = line.lstrip(" ")
        if stripped == f"- id: {hook_id}":
            start_idx = idx
            hook_indent = len(line) - len(stripped)
            break
    if start_idx is None:
        return None
    end_idx = len(lines)
    for idx in range(start_idx + 1, len(lines)):
        line = lines[idx]
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= hook_indent:
            end_idx = idx
            break
    return "\n".join(lines[start_idx:end_idx])


def test_openapi_breaking_gate_wired_in_ci_and_precommit() -> None:
    """Garante acoplamento fail-closed de `check_openapi_breaking.py --check-breaking` no CI e pre-commit."""
    # 1. Job `openapi-contracts` em `.github/workflows/ci.yml`.
    ci_text = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    job_block = _extract_yaml_job_block(ci_text, "openapi-contracts")
    assert job_block is not None, (
        "Job `openapi-contracts` não encontrado em `.github/workflows/ci.yml`."
    )
    assert re.search(r"^\s+contents:\s*read\b", job_block, re.MULTILINE), (
        "Job `openapi-contracts` deve declarar `permissions: contents: read`."
    )
    assert not re.search(r"^\s+continue-on-error:\s*true\b", job_block, re.MULTILINE), (
        "Job `openapi-contracts` não pode usar `continue-on-error: true`."
    )
    assert re.search(r"actions/checkout@[0-9a-f]{40}\b", job_block), (
        "Job `openapi-contracts` deve fixar `actions/checkout` por commit SHA de 40 caracteres."
    )
    assert "scripts/check_openapi_breaking.py" in job_block, (
        "Job `openapi-contracts` deve invocar `scripts/check_openapi_breaking.py`."
    )
    assert "--check-breaking" in job_block, (
        "Job `openapi-contracts` deve passar `--check-breaking` ao gate OpenAPI."
    )
    assert "scripts/tests/test_check_openapi_breaking.py" in job_block, (
        "Job `openapi-contracts` deve executar `scripts/tests/test_check_openapi_breaking.py`."
    )

    aggregator_block = _extract_yaml_job_block(ci_text, "ci-evidence-gate")
    assert aggregator_block is not None and "- openapi-contracts" in aggregator_block, (
        "Job `openapi-contracts` deve estar conectado ao agregador fail-closed `ci-evidence-gate`."
    )

    # 2. Hook local `openapi-breaking-check` em `.pre-commit-config.yaml`.
    precommit_text = PRECOMMIT_CONFIG_PATH.read_text(encoding="utf-8")
    hook_block = _extract_precommit_hook_block(precommit_text, "openapi-breaking-check")
    assert hook_block is not None, (
        "Hook local `openapi-breaking-check` não encontrado em `.pre-commit-config.yaml`."
    )
    assert not re.search(r"^\s+continue-on-error:\s*true\b", hook_block, re.MULTILINE), (
        "Hook `openapi-breaking-check` não pode usar `continue-on-error: true`."
    )
    assert re.search(
        r"^\s+entry:\s*.*scripts/check_openapi_breaking\.py\s+.*--check-breaking\b",
        hook_block,
        re.MULTILINE,
    ), (
        "Hook `openapi-breaking-check` deve executar `scripts/check_openapi_breaking.py` "
        "com `--check-breaking`."
    )
    files_match = re.search(r"^\s+files:\s*['\"]?([^'\"\n]+)['\"]?", hook_block, re.MULTILINE)
    assert files_match is not None, (
        "Hook `openapi-breaking-check` deve declarar filtro `files` cobrindo especificações OpenAPI."
    )
    files_pattern = files_match.group(1).strip()
    for spec_rel in openapi_gate.DEFAULT_OPENAPI_SPECS:
        assert re.search(files_pattern, spec_rel), (
            f"Filtro `files` ({files_pattern!r}) de `openapi-breaking-check` deve casar com `{spec_rel}`."
        )
    assert not re.search(files_pattern, "schemas/aaca/other.json"), (
        f"Filtro `files` ({files_pattern!r}) não deve casar com JSON genérico fora do padrão OpenAPI."
    )
    assert re.search(r"^\s+pass_filenames:\s*false\b", hook_block, re.MULTILINE), (
        "Hook `openapi-breaking-check` deve definir `pass_filenames: false`."
    )

    # 3. Workflow dedicado `.github/workflows/openapi-contracts.yml` deve cobrir `*.openapi.v1.json`.
    openapi_workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    assert re.search(
        r"(?ms)^on:\s*.*?\bpull_request:\s*.*?\bpaths:\s*.*?['\"]?schemas/aaca/\*\.openapi\.v1\.json['\"]?",
        openapi_workflow_text,
    ), (
        "Workflow `.github/workflows/openapi-contracts.yml` deve incluir "
        "`schemas/aaca/*.openapi.v1.json` em `on.pull_request.paths`."
    )
    assert re.search(
        r"(?ms)^on:\s*.*?\bpush:\s*.*?\bpaths:\s*.*?['\"]?schemas/aaca/\*\.openapi\.v1\.json['\"]?",
        openapi_workflow_text,
    ), (
        "Workflow `.github/workflows/openapi-contracts.yml` deve incluir "
        "`schemas/aaca/*.openapi.v1.json` em `on.push.paths`."
    )


class CheckOpenApiBreakingTest(unittest.TestCase):
    """Testes unitários e de integração do verificador de compatibilidade OpenAPI 3.1."""

    def test_default_specs_include_runtime_and_solana_swap(self) -> None:
        test_default_specs_include_runtime_and_solana_swap()

    def test_runtime_openapi_synced_with_release_manifest(self) -> None:
        test_runtime_openapi_synced_with_release_manifest()

    def test_all_default_specs_enforce_rfc9457_problem_details(self) -> None:
        test_all_default_specs_enforce_rfc9457_problem_details()

    def test_openapi_breaking_gate_blocks_removed_route_and_required_request_field(self) -> None:
        test_openapi_breaking_gate_blocks_removed_route_and_required_request_field()

    def test_openapi_breaking_gate_wired_in_ci_and_precommit(self) -> None:
        test_openapi_breaking_gate_wired_in_ci_and_precommit()

    def test_blocks_removed_method_and_required_request_param(self) -> None:
        base_doc = _load_real_spec(CUSTODY_SPEC_REL)
        head_doc = copy.deepcopy(base_doc)

        # Remove método POST de `/v1/custody/proofs/{receipt_id}/compensate` mantendo o path.
        del head_doc["paths"]["/v1/custody/proofs/{receipt_id}/compensate"]["post"]

        # Promove header opcional `x-tenant-id` para obrigatório e adiciona novo query param obrigatório.
        commit_params = head_doc["paths"]["/v1/custody/commit"]["post"]["parameters"]
        commit_params[0]["required"] = True
        commit_params.append(
            {
                "name": "idempotency_key",
                "in": "header",
                "required": True,
                "schema": {"type": "string"},
            }
        )

        diffs = openapi_gate.diff_openapi_compatibility(CUSTODY_SPEC_REL, base_doc, head_doc)
        codes = [item.code for item in diffs]
        self.assertIn(openapi_gate.CODE_METHOD_REMOVED, codes)
        self.assertEqual(codes.count(openapi_gate.CODE_REQUEST_REQUIRED_PARAM_ADDED), 2)

    def test_blocks_removed_2xx_status_and_response_field(self) -> None:
        base_doc = _load_real_spec(ASK_SPEC_REL)
        head_doc = copy.deepcopy(base_doc)

        # Remove código 200 de `/v1/ask/stream`.
        del head_doc["paths"]["/v1/ask/stream"]["post"]["responses"]["200"]

        # Remove campo `evidence_id` de `ClaimData` (referenciado em `AskResponse.claims`).
        del head_doc["components"]["schemas"]["ClaimData"]["properties"]["evidence_id"]
        head_doc["components"]["schemas"]["ClaimData"]["required"].remove("evidence_id")

        diffs = openapi_gate.diff_openapi_compatibility(ASK_SPEC_REL, base_doc, head_doc)
        codes = {item.code for item in diffs}
        self.assertIn(openapi_gate.CODE_RESPONSE_2XX_REMOVED, codes)
        self.assertIn(openapi_gate.CODE_RESPONSE_FIELD_REMOVED, codes)

    def test_blocks_incompatible_type_changes_including_openapi31_nullability(self) -> None:
        base_doc = _load_real_spec(CUSTODY_SPEC_REL)
        head_doc = copy.deepcopy(base_doc)

        # Request: estreitar `["string", "null"]` -> `"string"` em `CustodyCommitRequest.tenant_id`.
        head_doc["components"]["schemas"]["CustodyCommitRequest"]["properties"]["tenant_id"] = {
            "type": "string"
        }
        # Response 201: alterar `created_at_unix` de `integer` para `string`.
        head_doc["components"]["schemas"]["CustodyCommitResponse"]["properties"][
            "created_at_unix"
        ] = {"type": "string"}
        # Response 200: tornar `receipt_id` nulável (`string` -> `["string", "null"]`).
        head_doc["components"]["schemas"]["MultiRailCustodyBundle"]["properties"]["receipt_id"] = {
            "type": ["string", "null"]
        }

        diffs = openapi_gate.diff_openapi_compatibility(CUSTODY_SPEC_REL, base_doc, head_doc)
        codes = {item.code for item in diffs}
        self.assertIn(openapi_gate.CODE_REQUEST_TYPE_INCOMPATIBLE, codes)
        self.assertIn(openapi_gate.CODE_RESPONSE_TYPE_INCOMPATIBLE, codes)
        response_type_symbols = {
            item.symbol
            for item in diffs
            if item.code == openapi_gate.CODE_RESPONSE_TYPE_INCOMPATIBLE
        }
        self.assertTrue(
            any("created_at_unix" in sym for sym in response_type_symbols),
            msg=f"esperava quebra de tipo em created_at_unix, obtido: {response_type_symbols}",
        )
        self.assertTrue(
            any("receipt_id" in sym for sym in response_type_symbols),
            msg=f"esperava quebra de nulabilidade em receipt_id, obtido: {response_type_symbols}",
        )

    def test_allows_additive_backward_compatible_changes(self) -> None:
        base_doc = _load_real_spec(ASK_SPEC_REL)
        head_doc = copy.deepcopy(base_doc)

        # Nova rota aditiva.
        head_doc["paths"]["/v1/ask/health"] = {
            "get": {
                "operationId": "askHealth",
                "responses": {
                    "200": {
                        "description": "OK",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"ok": {"type": "boolean"}},
                                }
                            }
                        },
                    }
                },
            }
        }
        # Novo campo opcional em request.
        head_doc["components"]["schemas"]["AskRequest"]["properties"]["locale"] = {"type": "string"}
        # Novo campo aditivo em response 200.
        head_doc["components"]["schemas"]["AskResponse"]["properties"]["trace_id"] = {
            "type": "string"
        }
        # Novo código 2xx aditivo.
        head_doc["paths"]["/v1/ask"]["post"]["responses"]["202"] = {
            "description": "Accepted",
            "content": {
                "application/json": {
                    "schema": {"$ref": "#/components/schemas/AskResponse"},
                }
            },
        }

        diffs = openapi_gate.diff_openapi_compatibility(ASK_SPEC_REL, base_doc, head_doc)
        self.assertEqual(diffs, [], msg=f"mudanças aditivas não devem quebrar: {diffs}")

    def test_cli_allow_breaking_and_invalid_base_ref_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir, base_sha = _init_openapi_git_fixture(Path(tmpdir))

            # Introduz quebra (remoção de rota).
            ask_path = repo_dir / ASK_SPEC_REL
            ask_doc = json.loads(ask_path.read_text(encoding="utf-8"))
            del ask_doc["paths"]["/v1/proofs/{receipt_id}"]
            _write_json(ask_path, ask_doc)

            # Com --allow-breaking: exit 0 e status `breaking_allowed`.
            rc_allow, stdout_allow, stderr_allow = _run_main(
                ["--check-breaking", base_sha, "--allow-breaking", "--repo-root", str(repo_dir)]
            )
            self.assertEqual(rc_allow, 0, msg=stderr_allow)
            payload_allow = json.loads(stdout_allow)
            self.assertEqual(payload_allow["status"], "breaking_allowed")
            self.assertTrue(payload_allow["allow_breaking"])
            self.assertTrue(len(payload_allow["breaking_changes"]) >= 1)

            # base_ref inexistente: fail-closed (exit 1) mesmo com --allow-breaking.
            rc_bad, stdout_bad, _ = _run_main(
                [
                    "--check-breaking",
                    "refs/heads/nonexistent-openapi-ref",
                    "--allow-breaking",
                    "--repo-root",
                    str(repo_dir),
                ]
            )
            self.assertEqual(rc_bad, 1)
            payload_bad = json.loads(stdout_bad)
            self.assertEqual(payload_bad["status"], "breaking_rejected")
            self.assertEqual(
                payload_bad["breaking_changes"][0]["code"],
                openapi_gate.CODE_INVALID_BASE_REF,
            )

    def test_real_repo_specs_pass_against_head(self) -> None:
        rc, stdout, stderr = _run_main(["--check-breaking", "HEAD", "--repo-root", str(REPO_ROOT)])
        self.assertEqual(rc, 0, msg=stderr)
        payload = json.loads(stdout)
        self.assertEqual(payload["schema_version"], openapi_gate.OPENAPI_BREAKING_SCHEMA_VERSION)
        self.assertEqual(payload["status"], "ok")
        self.assertEqual(payload["specs_checked"], len(openapi_gate.DEFAULT_OPENAPI_SPECS))
        self.assertEqual(payload["breaking_changes"], [])

    def test_default_specs_include_serving_gateway(self) -> None:
        self.assertIn(SERVING_SPEC_REL, openapi_gate.DEFAULT_OPENAPI_SPECS)
        spec_path = REPO_ROOT / SERVING_SPEC_REL
        self.assertTrue(spec_path.is_file(), msg=f"spec ausente em {spec_path}")
        spec_doc = _load_real_spec(SERVING_SPEC_REL)
        self.assertTrue(str(spec_doc.get("openapi", "")).startswith("3.1."))
        self.assertIn("/v1/serving/jobs", spec_doc.get("paths", {}))
        self.assertIn(
            "ProblemDetails",
            spec_doc.get("components", {}).get("schemas", {}),
        )
        jobs_post = spec_doc["paths"]["/v1/serving/jobs"]["post"]
        params = jobs_post.get("parameters", [])
        self.assertTrue(
            any(
                p.get("in") == "header" and str(p.get("name", "")).lower() == "idempotency-key"
                for p in params
            ),
            msg=f"POST /v1/serving/jobs deve declarar header Idempotency-Key: {params}",
        )
        conflict_resp = jobs_post.get("responses", {}).get("409", {})
        self.assertEqual(
            conflict_resp.get("content", {})
            .get("application/problem+json", {})
            .get("schema", {})
            .get("$ref"),
            "#/components/schemas/ProblemDetails",
        )

    def test_rejects_duplicate_keys_nfc_collision_and_nan_in_openapi_spec(self) -> None:
        """Falha em modo fail-closed (CODE_SPEC_INVALID) para chaves duplicadas, colisão NFC e NaN/Infinity."""
        payloads = (
            (
                "duplicate_path_key",
                '{"openapi": "3.1.0", "paths": {"/v1/items": {"get": {}}, "/v1/items": {"post": {}}}}',
            ),
            (
                "nfc_collision",
                '{"openapi": "3.1.0", "paths": {}, "x-meta": {"caf\\u00e9": 1, "cafe\\u0301": 2}}',
            ),
            (
                "non_finite_nan",
                '{"openapi": "3.1.0", "paths": {}, "x-score": NaN}',
            ),
            (
                "non_finite_infinity",
                '{"openapi": "3.1.0", "paths": {}, "x-score": Infinity}',
            ),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir, base_sha = _init_openapi_git_fixture(Path(tmpdir))
            ask_path = repo_dir / ASK_SPEC_REL
            for label, raw_json in payloads:
                with self.subTest(case=label):
                    ask_path.write_text(raw_json + "\n", encoding="utf-8")
                    rc, stdout_text, _ = _run_main(
                        [
                            "--check-breaking",
                            base_sha,
                            "--allow-breaking",
                            "--repo-root",
                            str(repo_dir),
                            "--spec",
                            ASK_SPEC_REL,
                        ]
                    )
                    self.assertEqual(
                        rc, 1, msg=f"{label} deveria retornar exit 1, stdout={stdout_text}"
                    )
                    report = json.loads(stdout_text)
                    self.assertEqual(report["status"], "breaking_rejected", msg=report)
                    codes = {item["code"] for item in report["breaking_changes"]}
                    self.assertIn(openapi_gate.CODE_SPEC_INVALID, codes, msg=report)

    def test_git_subprocess_timeout_fails_closed(self) -> None:
        """Timeout em subprocesso `git` deve retornar CODE_INVALID_BASE_REF com exit 1 e passar timeout=30."""
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir, base_sha = _init_openapi_git_fixture(Path(tmpdir))
            real_run = subprocess.run

            # 1. Timeout em `git rev-parse --verify`.
            seen_timeouts: list[object] = []

            def _timeout_on_rev_parse(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
                seen_timeouts.append(kwargs.get("timeout"))
                if "rev-parse" in cmd and "--verify" in cmd:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=30)
                return real_run(cmd, *args, **kwargs)

            with mock.patch.object(
                openapi_gate.subprocess, "run", side_effect=_timeout_on_rev_parse
            ):
                rc, report = openapi_gate.check_openapi_breaking_against_ref(
                    base_sha,
                    specs=(ASK_SPEC_REL,),
                    allow_breaking=True,
                    repo_root=repo_dir,
                )
            self.assertEqual(rc, 1, msg=report)
            self.assertEqual(report["status"], "breaking_rejected", msg=report)
            self.assertEqual(
                report["breaking_changes"][0]["code"],
                openapi_gate.CODE_INVALID_BASE_REF,
                msg=report,
            )
            self.assertTrue(
                seen_timeouts and all(t == 30 for t in seen_timeouts),
                msg=f"todas as chamadas subprocess.run devem passar timeout=30, obtido: {seen_timeouts}",
            )

            # 2. Timeout em `git show`.
            seen_show_timeouts: list[object] = []

            def _timeout_on_show(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
                seen_show_timeouts.append(kwargs.get("timeout"))
                if "show" in cmd:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=30)
                return real_run(cmd, *args, **kwargs)

            with mock.patch.object(openapi_gate.subprocess, "run", side_effect=_timeout_on_show):
                rc_show, report_show = openapi_gate.check_openapi_breaking_against_ref(
                    base_sha,
                    specs=(ASK_SPEC_REL,),
                    allow_breaking=True,
                    repo_root=repo_dir,
                )
            self.assertEqual(rc_show, 1, msg=report_show)
            self.assertEqual(report_show["status"], "breaking_rejected", msg=report_show)
            self.assertEqual(
                report_show["breaking_changes"][0]["code"],
                openapi_gate.CODE_INVALID_BASE_REF,
                msg=report_show,
            )
            self.assertTrue(
                seen_show_timeouts and all(t == 30 for t in seen_show_timeouts),
                msg=f"todas as chamadas subprocess.run devem passar timeout=30, obtido: {seen_show_timeouts}",
            )


def test_default_specs_include_serving_gateway() -> None:
    """Função de nível de módulo para compatibilidade com pytest/unittest."""
    CheckOpenApiBreakingTest("test_default_specs_include_serving_gateway").run()


class TestCheckOpenApiBreaking(unittest.TestCase):
    """Testes de contrato para o workflow dedicado `.github/workflows/openapi-contracts.yml` e CLI `--base-ref`."""

    def test_openapi_contracts_workflow_present(self) -> None:
        """Falha se `.github/workflows/openapi-contracts.yml` ausente ou fora do contrato fail-closed."""
        self.assertTrue(
            WORKFLOW_PATH.is_file(),
            msg=f"Workflow dedicado não encontrado: {WORKFLOW_PATH}",
        )
        content = WORKFLOW_PATH.read_text(encoding="utf-8")

        # 1. Gatilhos por `paths` cobrindo contratos OpenAPI e o próprio verificador.
        self.assertRegex(
            content,
            r"(?ms)^on:\s*.*?\bpull_request:\s*.*?\bpaths:\s*.*?['\"]?\*\*/openapi\.json['\"]?",
            msg="Workflow deve acionar em pull_request com path '**/openapi.json'.",
        )
        self.assertIn(
            "scripts/check_openapi_breaking.py",
            content,
            msg="Workflow deve incluir 'scripts/check_openapi_breaking.py' nos paths e/ou execução.",
        )

        # 2. Privilégio mínimo: `permissions:` com `contents: read` e nenhuma permissão `: write`.
        self.assertRegex(
            content,
            r"(?ms)^permissions:\s*\n\s+contents:\s*read\b",
            msg="Workflow deve declarar `permissions: contents: read`.",
        )
        self.assertNotRegex(
            content,
            r"(?m)^\s+[a-z0-9-]+:\s*write\b",
            msg="Workflow de contratos OpenAPI não pode solicitar permissões `write`.",
        )

        # 3. `concurrency.group` único e `cancel-in-progress`.
        self.assertRegex(
            content,
            r"(?ms)^concurrency:\s*\n\s+group:\s*\S+",
            msg="Workflow deve declarar `concurrency.group` único.",
        )

        # 4. Actions externas pinadas por SHA-40.
        uses_refs = re.findall(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)", content)
        self.assertTrue(uses_refs, msg="Workflow deve declarar steps `uses:` pinados por SHA.")
        for ref in uses_refs:
            self.assertRegex(
                ref,
                r"@[0-9a-f]{40}$",
                msg=f"Action `{ref}` deve estar pinada por SHA de 40 caracteres.",
            )

        # 5. Invocação obrigatória de `--check-breaking` com `--base-ref` e `github.base_ref || 'main'`.
        self.assertIn(
            "scripts/check_openapi_breaking.py",
            content,
            msg="Workflow deve invocar `scripts/check_openapi_breaking.py`.",
        )
        self.assertIn(
            "--check-breaking",
            content,
            msg="Workflow deve passar `--check-breaking` para `scripts/check_openapi_breaking.py`.",
        )
        self.assertIn(
            "--base-ref",
            content,
            msg="Workflow deve passar `--base-ref` para `scripts/check_openapi_breaking.py`.",
        )
        self.assertIn(
            "origin/${{ github.base_ref || 'main' }}",
            content,
            msg="Workflow deve resolver a referência base como `origin/${{ github.base_ref || 'main' }}`.",
        )

        # 6. Fail-closed: ausência de `continue-on-error: true`.
        self.assertNotRegex(
            content,
            r"(?mi)\bcontinue-on-error\s*:\s*true\b",
            msg="Workflow não pode mascarar falhas com `continue-on-error: true`.",
        )

    def test_cli_supports_default_base_ref_and_explicit_base_ref_flag(self) -> None:
        """Verifica suporte a `--check-breaking` (padrão `origin/main`) e `--check-breaking --base-ref <ref>`."""
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_dir, base_sha = _init_openapi_git_fixture(Path(tmpdir))
            _git(repo_dir, "update-ref", "refs/remotes/origin/main", base_sha)

            # 1. `--check-breaking` sem valor posicional usa `origin/main` por padrão.
            rc_default, stdout_default, stderr_default = _run_main(
                ["--check-breaking", "--repo-root", str(repo_dir)]
            )
            self.assertEqual(rc_default, 0, msg=stderr_default)
            payload_default = json.loads(stdout_default)
            self.assertEqual(payload_default["status"], "ok")
            self.assertEqual(payload_default["base_ref"], "origin/main")

            # 2. `--check-breaking --base-ref <ref>` aceita referência explícita.
            rc_flag, stdout_flag, stderr_flag = _run_main(
                ["--check-breaking", "--base-ref", base_sha, "--repo-root", str(repo_dir)]
            )
            self.assertEqual(rc_flag, 0, msg=stderr_flag)
            payload_flag = json.loads(stdout_flag)
            self.assertEqual(payload_flag["status"], "ok")
            self.assertEqual(payload_flag["base_ref"], base_sha)

            # 3. Referências conflitantes (`--check-breaking ref1 --base-ref ref2`) falham fechado.
            with self.assertRaises(SystemExit) as ctx:
                _run_main(
                    [
                        "--check-breaking",
                        base_sha,
                        "--base-ref",
                        "origin/main",
                        "--repo-root",
                        str(repo_dir),
                    ]
                )
            self.assertNotEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
