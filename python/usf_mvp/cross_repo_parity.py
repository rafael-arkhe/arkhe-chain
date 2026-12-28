"""Contratos tipados e imutáveis de paridade cross-repo da USF P7.

Define o esquema fechado, os tipos de especificação/projeção e os códigos de erro
*fail-closed* que vinculam o SSOT `schemas/usf/registry.json` (`rafael-arkhe/arkhe-chain`)
às projeções contratuais de `rafael-arkhe/arkhe` (`governance/usf-p7-contract.v1.json`),
`rafael-arkhe/arkhe-os` (`crates/arkhe-usf`) e `rafael-arkhe/quadratic-agi`
(`packages/agi-core/src/agi_core/usf_p7_studio.py`).

`rafael-arkhe/rbb-arkhe` permanece estritamente fora do escopo.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from usf_mvp.agi_checklist_o06 import (
    FREEZE_GATE_NOT_AUTHORIZED,
    audit_workspace_agi_checklist_48,
)
from usf_mvp.contracts import (
    CANONICAL_LABS,
    ORIGINAL_RC4_SOURCE_127ED848_STATUS,
    USF_FREEZE_GATE_STATUS,
    USF_NO_SECURITY_AUTHORITY_LABEL,
    USF_P7_CANONICAL_VIEWS,
    USF_POLICY_ENGINE_ID,
    ErrorCode,
    UsfError,
    verify_usf_schema_registry_digests,
)
from usf_mvp.rc4_canon_validator import serialize_rfc8785_jcs

USF_P7_CROSS_REPO_PARITY_SCHEMA_VERSION = "usf.p7-cross-repo-parity.v1"
USF_P7_SSOT_REPO = "rafael-arkhe/arkhe-chain"
USF_P7_IN_SCOPE_REPOS: tuple[str, ...] = (
    "rafael-arkhe/arkhe-chain",
    "rafael-arkhe/arkhe",
    "rafael-arkhe/arkhe-os",
    "rafael-arkhe/quadratic-agi",
)
USF_P7_OUT_OF_SCOPE_REPOS: tuple[str, ...] = ("rafael-arkhe/rbb-arkhe",)

PARITY_DIMENSIONS: tuple[str, ...] = (
    "views",
    "normative_gates",
    "canonical_lab_ids",
    "normative_schema_files",
)

ALLOWED_PROJECTION_JSON_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "repo_id",
        "source_path",
        "views",
        "normative_gates",
        "canonical_lab_ids",
        "normative_schema_files",
        "asserted_dimensions",
    }
)

ALLOWED_NORMATIVE_GATE_KEYS: frozenset[str] = frozenset(
    {
        "freeze_gate",
        "ui_authority",
        "authority_engine",
        "original_rc4_source_127ed848",
    }
)


class ParityErrorCode(str, Enum):
    """Códigos determinísticos de erro *fail-closed* para paridade cross-repo USF P7."""

    CONTRACT_FILE_MISSING = "PARITY_CONTRACT_FILE_MISSING"
    CONTRACT_PARSE_ERROR = "PARITY_CONTRACT_PARSE_ERROR"
    CLOSED_SCHEMA_VIOLATION = "PARITY_CLOSED_SCHEMA_VIOLATION"
    REPO_OUT_OF_SCOPE = "PARITY_REPO_OUT_OF_SCOPE"
    VIEW_DRIFT = "PARITY_VIEW_DRIFT"
    NORMATIVE_GATE_DRIFT = "PARITY_NORMATIVE_GATE_DRIFT"
    LAB_CATALOG_DRIFT = "PARITY_LAB_CATALOG_DRIFT"
    SCHEMA_REGISTRY_DRIFT = "PARITY_SCHEMA_REGISTRY_DRIFT"
    JCS_DIGEST_MISMATCH = "PARITY_JCS_DIGEST_MISMATCH"


@dataclass(frozen=True)
class NormativeGatesSpec:
    """Os 4 portões normativos *fail-closed* obrigatórios da USF P7."""

    freeze_gate: str = USF_FREEZE_GATE_STATUS
    ui_authority: str = USF_NO_SECURITY_AUTHORITY_LABEL
    authority_engine: str = USF_POLICY_ENGINE_ID
    original_rc4_source_127ed848: str = ORIGINAL_RC4_SOURCE_127ED848_STATUS

    def to_dict(self) -> dict[str, str]:
        return {
            "freeze_gate": self.freeze_gate,
            "ui_authority": self.ui_authority,
            "authority_engine": self.authority_engine,
            "original_rc4_source_127ed848": self.original_rc4_source_127ed848,
        }


@dataclass(frozen=True)
class CrossRepoParitySpec:
    """Especificação SSOT imutável da paridade cross-repo USF P7 (`arkhe-chain`)."""

    spec_version: str
    ssot_repo: str
    registry_version: str
    views: tuple[str, ...]
    normative_gates: NormativeGatesSpec
    canonical_lab_ids: tuple[str, ...]
    canonical_lab_names: tuple[tuple[str, str], ...]
    normative_schema_files: tuple[str, ...]
    jcs_digest: str
    out_of_scope_repos: tuple[str, ...] = USF_P7_OUT_OF_SCOPE_REPOS

    def canonical_payload(self) -> dict[str, Any]:
        """Retorna a projeção canônica usada no cálculo de digest RFC 8785 JCS."""
        return {
            "views": list(self.views),
            "normative_gates": self.normative_gates.to_dict(),
            "canonical_lab_ids": list(self.canonical_lab_ids),
            "normative_schema_files": list(self.normative_schema_files),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec_version": self.spec_version,
            "ssot_repo": self.ssot_repo,
            "registry_version": self.registry_version,
            "views": list(self.views),
            "normative_gates": self.normative_gates.to_dict(),
            "canonical_lab_ids": list(self.canonical_lab_ids),
            "canonical_lab_names": [
                {"lab_id": lab_id, "name": name} for lab_id, name in self.canonical_lab_names
            ],
            "normative_schema_files": list(self.normative_schema_files),
            "out_of_scope_repos": list(self.out_of_scope_repos),
            "jcs_digest": self.jcs_digest,
        }


@dataclass(frozen=True)
class RepoContractProjection:
    """Projeção contratual imutável extraída de um repositório participante."""

    repo_id: str
    source_path: str
    views: tuple[str, ...]
    normative_gates: NormativeGatesSpec
    canonical_lab_ids: tuple[str, ...]
    normative_schema_files: tuple[str, ...] = ()
    asserted_dimensions: tuple[str, ...] = PARITY_DIMENSIONS

    def canonical_payload(self) -> dict[str, Any]:
        """Retorna o corpo canônico da projeção para digest RFC 8785 JCS."""
        return {
            "views": list(self.views),
            "normative_gates": self.normative_gates.to_dict(),
            "canonical_lab_ids": list(self.canonical_lab_ids),
            "normative_schema_files": list(self.normative_schema_files),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_id": self.repo_id,
            "source_path": self.source_path,
            "views": list(self.views),
            "normative_gates": self.normative_gates.to_dict(),
            "canonical_lab_ids": list(self.canonical_lab_ids),
            "normative_schema_files": list(self.normative_schema_files),
            "asserted_dimensions": list(self.asserted_dimensions),
        }


@dataclass(frozen=True)
class ParityDriftItem:
    """Registro individual e determinístico de deriva entre SSOT e projeção."""

    repo_id: str
    code: ParityErrorCode
    dimension: str
    expected: Any
    actual: Any
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_id": self.repo_id,
            "code": self.code.value,
            "dimension": self.dimension,
            "expected": self.expected,
            "actual": self.actual,
            "message": self.message,
        }


@dataclass(frozen=True)
class RepoParityResult:
    """Resultado determinístico de paridade para um repositório avaliado."""

    repo_id: str
    source_path: str
    passed: bool
    projection_jcs_digest: str
    ssot_jcs_digest: str
    drifts: tuple[ParityDriftItem, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "repo_id": self.repo_id,
            "source_path": self.source_path,
            "passed": self.passed,
            "projection_jcs_digest": self.projection_jcs_digest,
            "ssot_jcs_digest": self.ssot_jcs_digest,
            "drifts": [drift.to_dict() for drift in self.drifts],
        }


@dataclass(frozen=True)
class ParityDriftReport:
    """Relatório consolidado e imutável da verificação de paridade cross-repo USF P7."""

    schema_version: str
    status: str
    passed: bool
    ssot_jcs_digest: str
    checked_repos: tuple[str, ...]
    out_of_scope_repos: tuple[str, ...]
    results: tuple[RepoParityResult, ...]
    drifts: tuple[ParityDriftItem, ...]
    report_jcs_digest: str
    agi_checklist_o06: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": self.schema_version,
            "status": self.status,
            "passed": self.passed,
            "ssot_jcs_digest": self.ssot_jcs_digest,
            "checked_repos": list(self.checked_repos),
            "out_of_scope_repos": list(self.out_of_scope_repos),
            "results": [result.to_dict() for result in self.results],
            "drifts": [drift.to_dict() for drift in self.drifts],
            "report_jcs_digest": self.report_jcs_digest,
        }
        if self.agi_checklist_o06 is not None:
            payload["agi_checklist_o06"] = self.agi_checklist_o06
        return payload


@runtime_checkable
class CrossRepoParityVerifierProtocol(Protocol):
    """Interface estrutural para verificadores determinísticos de paridade cross-repo."""

    def verify_cross_repo_parity(
        self,
        spec: CrossRepoParitySpec,
        projections: Sequence[RepoContractProjection],
        *,
        fail_on_drift: bool = False,
    ) -> ParityDriftReport:
        """Compara projeções contratuais contra o SSOT e retorna relatório determinístico."""
        ...


QUADRATIC_AGI_VIEW_ID_MAP: dict[str, str] = {
    "usf_p7_unified_studio_workspace": "workspace",
    "usf_p7_grafo_de_depend_ncias_25_laborat_rios": "dependency-graph",
    "usf_p7_inspe_o_de_execu_o_e_debugger_usf_exec_002": "execution-debugger",
    "usf_p7_policy_mount_manager": "policy-mount",
    "usf_p7_artefatos_e_evid_ncias_worm": "artifacts-worm",
    "usf_p7_executor_de_conformidade_14_testes": "conformance",
    "usf_p7_revis_o_de_consist_ncia_cruzada_xcf_001..009": "xcf-review",
    "usf_p7_auditoria_de_trust_identidade": "trust-identity",
    "usf_p7_protocolo_ipc_rpc_usf_rpc_1": "ipc-rpc",
}

ARKHE_INTRA_VIEW_ID_MAP: dict[str, str] = {
    "workspace": "workspace",
    "graph": "dependency-graph",
    "execution": "execution-debugger",
    "policy": "policy-mount",
    "artifacts": "artifacts-worm",
    "conformance": "conformance",
    "xcf": "xcf-review",
    "trust": "trust-identity",
    "rpc": "ipc-rpc",
}

_RUST_LAB_ENTRY_RE = re.compile(r'\(\s*"(LAB-\d{2})"\s*,\s*"([^"]+)"\s*\)')


def canonical_jcs_digest(obj: Any) -> str:
    """Calcula digest ``sha256:<hex>`` determinístico sobre serialização RFC 8785 JCS."""
    raw = serialize_rfc8785_jcs(obj)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def build_ssot_cross_repo_parity_spec(repo_root: Path | None = None) -> CrossRepoParitySpec:
    """Constrói a especificação SSOT imutável a partir de ``schemas/usf/registry.json``."""
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    schema_dir = root / "schemas" / "usf"
    registry = verify_usf_schema_registry_digests(schema_dir)

    normative_schema_files = tuple(
        sorted(entry.file for entry in registry.entries if entry.role == "normative_contract")
    )
    canonical_lab_ids = tuple(sorted(CANONICAL_LABS.keys()))
    canonical_lab_names = tuple(
        (lab_id, CANONICAL_LABS[lab_id].name) for lab_id in canonical_lab_ids
    )
    gates = NormativeGatesSpec()
    canonical_payload = {
        "views": list(USF_P7_CANONICAL_VIEWS),
        "normative_gates": gates.to_dict(),
        "canonical_lab_ids": list(canonical_lab_ids),
        "normative_schema_files": list(normative_schema_files),
    }
    return CrossRepoParitySpec(
        spec_version=USF_P7_CROSS_REPO_PARITY_SCHEMA_VERSION,
        ssot_repo=USF_P7_SSOT_REPO,
        registry_version=registry.registry_version,
        views=USF_P7_CANONICAL_VIEWS,
        normative_gates=gates,
        canonical_lab_ids=canonical_lab_ids,
        canonical_lab_names=canonical_lab_names,
        normative_schema_files=normative_schema_files,
        jcs_digest=canonical_jcs_digest(canonical_payload),
        out_of_scope_repos=USF_P7_OUT_OF_SCOPE_REPOS,
    )


def load_projection_from_json(path: Path) -> RepoContractProjection:
    """Carrega uma projeção contratual JSON com validação estrita de schema fechado."""
    target = path.resolve()
    if not target.is_file():
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"Arquivo de projeção contratual ausente: {target}",
            details={"parity_code": ParityErrorCode.CONTRACT_FILE_MISSING.value},
        )
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Falha ao analisar JSON da projeção contratual ({target}): {exc}",
            details={"parity_code": ParityErrorCode.CONTRACT_PARSE_ERROR.value},
        ) from exc

    if not isinstance(raw, dict):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Projeção contratual deve ser um objeto JSON fechado: {target}",
            details={"parity_code": ParityErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )

    unknown_keys = sorted(set(raw.keys()) - ALLOWED_PROJECTION_JSON_KEYS)
    if unknown_keys:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Chaves desconhecidas rejeitadas pelo schema fechado em {target}: {unknown_keys}",
            details={
                "parity_code": ParityErrorCode.CLOSED_SCHEMA_VIOLATION.value,
                "unknown_keys": unknown_keys,
            },
        )

    required_keys = ("repo_id", "views", "normative_gates", "canonical_lab_ids")
    missing_keys = [key for key in required_keys if key not in raw]
    if missing_keys:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Campos obrigatórios ausentes na projeção contratual ({target}): {missing_keys}",
            details={
                "parity_code": ParityErrorCode.CLOSED_SCHEMA_VIOLATION.value,
                "missing_keys": missing_keys,
            },
        )

    repo_id = raw["repo_id"]
    if not isinstance(repo_id, str) or not repo_id.strip():
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Campo 'repo_id' deve ser string não vazia em {target}.",
            details={"parity_code": ParityErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if repo_id in USF_P7_OUT_OF_SCOPE_REPOS:
        raise UsfError(
            ErrorCode.POLICY_DENIED,
            f"Repositório fora do escopo da paridade USF P7: {repo_id}.",
            details={
                "parity_code": ParityErrorCode.REPO_OUT_OF_SCOPE.value,
                "repo_id": repo_id,
            },
        )

    gates_raw = raw["normative_gates"]
    if not isinstance(gates_raw, dict):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Campo 'normative_gates' deve ser objeto JSON fechado em {target}.",
            details={"parity_code": ParityErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    unknown_gate_keys = sorted(set(gates_raw.keys()) - ALLOWED_NORMATIVE_GATE_KEYS)
    missing_gate_keys = sorted(ALLOWED_NORMATIVE_GATE_KEYS - set(gates_raw.keys()))
    if unknown_gate_keys or missing_gate_keys:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Schema fechado de 'normative_gates' violado em {target}: "
            f"desconhecidas={unknown_gate_keys}, ausentes={missing_gate_keys}.",
            details={
                "parity_code": ParityErrorCode.CLOSED_SCHEMA_VIOLATION.value,
                "unknown_gate_keys": unknown_gate_keys,
                "missing_gate_keys": missing_gate_keys,
            },
        )

    views_raw = raw["views"]
    labs_raw = raw["canonical_lab_ids"]
    schemas_raw = raw.get("normative_schema_files", [])
    dims_raw = raw.get("asserted_dimensions", list(PARITY_DIMENSIONS))

    for field_name, seq in (
        ("views", views_raw),
        ("canonical_lab_ids", labs_raw),
        ("normative_schema_files", schemas_raw),
        ("asserted_dimensions", dims_raw),
    ):
        if not isinstance(seq, list) or not all(isinstance(item, str) for item in seq):
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"Campo '{field_name}' deve ser lista de strings em {target}.",
                details={"parity_code": ParityErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )

    return RepoContractProjection(
        repo_id=repo_id,
        source_path=str(raw.get("source_path") or target),
        views=tuple(views_raw),
        normative_gates=NormativeGatesSpec(
            freeze_gate=str(gates_raw["freeze_gate"]),
            ui_authority=str(gates_raw["ui_authority"]),
            authority_engine=str(gates_raw["authority_engine"]),
            original_rc4_source_127ed848=str(gates_raw["original_rc4_source_127ed848"]),
        ),
        canonical_lab_ids=tuple(labs_raw),
        normative_schema_files=tuple(sorted(schemas_raw)),
        asserted_dimensions=tuple(dims_raw),
    )


def extract_arkhe_chain_projection(
    repo_root: Path,
    ssot_spec: CrossRepoParitySpec | None = None,
) -> RepoContractProjection:
    """Extrai a projeção contratual canônica do repositório SSOT ``rafael-arkhe/arkhe-chain``."""
    root = repo_root.resolve()
    spec = ssot_spec or build_ssot_cross_repo_parity_spec(root)
    views = spec.views
    gates = spec.normative_gates

    intra_studio = root / "apps" / "arkhe-intra" / "lib" / "usf-studio.ts"
    if intra_studio.is_file():
        content = intra_studio.read_text(encoding="utf-8")
        ts_views: list[str] = []
        for ts_id, canonical_id in ARKHE_INTRA_VIEW_ID_MAP.items():
            if f"'{ts_id}'" in content or f'"{ts_id}"' in content:
                ts_views.append(canonical_id)
        if ts_views:
            views = tuple(ts_views)

        freeze_match = re.search(r"USF_FREEZE_GATE_STATUS\s*=\s*['\"]([^'\"]+)['\"]", content)
        ui_match = re.search(r"USF_NO_SECURITY_AUTHORITY_LABEL\s*=\s*['\"]([^'\"]+)['\"]", content)
        engine_match = re.search(r"USF_POLICY_ENGINE_ID\s*=\s*['\"]([^'\"]+)['\"]", content)
        rc4_match = re.search(r"USF_ORIGINAL_RC4_SOURCE_STATUS\s*=\s*['\"]([^'\"]+)['\"]", content)
        gates = NormativeGatesSpec(
            freeze_gate=freeze_match.group(1) if freeze_match else "",
            ui_authority=ui_match.group(1) if ui_match else "",
            authority_engine=engine_match.group(1) if engine_match else "",
            original_rc4_source_127ed848=rc4_match.group(1) if rc4_match else "",
        )

    return RepoContractProjection(
        repo_id=USF_P7_SSOT_REPO,
        source_path=str(root / "schemas" / "usf" / "registry.json"),
        views=views,
        normative_gates=gates,
        canonical_lab_ids=spec.canonical_lab_ids,
        normative_schema_files=spec.normative_schema_files,
        asserted_dimensions=PARITY_DIMENSIONS,
    )


def extract_arkhe_projection(
    arkhe_root: Path,
    ssot_spec: CrossRepoParitySpec,
) -> RepoContractProjection:
    """Extrai a projeção contratual de ``rafael-arkhe/arkhe`` (``governance/usf-p7-contract.v1.json``)."""
    contract_path = arkhe_root.resolve() / "governance" / "usf-p7-contract.v1.json"
    if not contract_path.is_file():
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"Contrato USF P7 de rafael-arkhe/arkhe ausente: {contract_path}",
            details={"parity_code": ParityErrorCode.CONTRACT_FILE_MISSING.value},
        )
    try:
        data = json.loads(contract_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Falha ao analisar {contract_path}: {exc}",
            details={"parity_code": ParityErrorCode.CONTRACT_PARSE_ERROR.value},
        ) from exc

    if not isinstance(data, dict):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Contrato inválido em {contract_path}: objeto JSON esperado.",
            details={"parity_code": ParityErrorCode.CONTRACT_PARSE_ERROR.value},
        )

    views_raw = data.get("views", [])
    views = tuple(str(v) for v in views_raw) if isinstance(views_raw, list) else ()

    banner = data.get("authority_banner", {})
    if not isinstance(banner, dict):
        banner = {}
    fail_closed = data.get("fail_closed_policy", {})
    if not isinstance(fail_closed, dict):
        fail_closed = {}

    ui_authority = str(banner.get("security_authority_label", ""))
    if fail_closed.get("ui_has_security_authority") is not False:
        ui_authority = "UI_SECURITY_AUTHORITY_ENABLED"

    freeze_gate = str(banner.get("freeze_gate_status", ""))
    if fail_closed.get("allow_freeze_gate_override") is not False:
        freeze_gate = "OVERRIDE_AUTHORIZED"

    authority_engine = str(banner.get("policy_authority_id", ""))
    original_rc4 = str(
        data.get(
            "original_rc4_source_127ed848",
            banner.get(
                "original_rc4_source_127ed848",
                ssot_spec.normative_gates.original_rc4_source_127ed848,
            ),
        )
    )

    if isinstance(data.get("canonical_labs"), list):
        lab_ids = tuple(str(item) for item in data["canonical_labs"])
    else:
        invariants = data.get("catalog_invariants", {})
        expected_count = (
            invariants.get("expected_lab_count") if isinstance(invariants, dict) else None
        )
        if expected_count == len(ssot_spec.canonical_lab_ids):
            lab_ids = ssot_spec.canonical_lab_ids
        elif isinstance(expected_count, int) and 0 <= expected_count < len(
            ssot_spec.canonical_lab_ids
        ):
            lab_ids = ssot_spec.canonical_lab_ids[:expected_count]
        else:
            lab_ids = ()

    schemas_raw = data.get("normative_schema_files")
    if isinstance(schemas_raw, list):
        normative_schemas = tuple(sorted(str(s) for s in schemas_raw))
    else:
        normative_schemas = ssot_spec.normative_schema_files

    return RepoContractProjection(
        repo_id="rafael-arkhe/arkhe",
        source_path=str(contract_path),
        views=views,
        normative_gates=NormativeGatesSpec(
            freeze_gate=freeze_gate,
            ui_authority=ui_authority,
            authority_engine=authority_engine,
            original_rc4_source_127ed848=original_rc4,
        ),
        canonical_lab_ids=lab_ids,
        normative_schema_files=normative_schemas,
        asserted_dimensions=PARITY_DIMENSIONS,
    )


def extract_arkhe_os_projection(
    arkhe_os_root: Path,
    ssot_spec: CrossRepoParitySpec,
) -> RepoContractProjection:
    """Extrai a projeção contratual de ``rafael-arkhe/arkhe-os`` (``crates/arkhe-usf``)."""
    crate_dir = arkhe_os_root.resolve() / "crates" / "arkhe-usf"
    contracts_rs = crate_dir / "src" / "contracts.rs"
    schemas_dir = crate_dir / "schemas"
    if not contracts_rs.is_file():
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"Contrato Rust de rafael-arkhe/arkhe-os ausente: {contracts_rs}",
            details={"parity_code": ParityErrorCode.CONTRACT_FILE_MISSING.value},
        )
    if not schemas_dir.is_dir():
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"Diretório de schemas de rafael-arkhe/arkhe-os ausente: {schemas_dir}",
            details={"parity_code": ParityErrorCode.CONTRACT_FILE_MISSING.value},
        )

    source = contracts_rs.read_text(encoding="utf-8")
    expected_name_map = dict(ssot_spec.canonical_lab_names)
    extracted_labs: list[str] = []
    for lab_id, lab_name in _RUST_LAB_ENTRY_RE.findall(source):
        expected_name = expected_name_map.get(lab_id)
        if expected_name is not None and lab_name != expected_name:
            extracted_labs.append(f"{lab_id}:NAME_DRIFT:{lab_name}")
        else:
            extracted_labs.append(lab_id)

    normative_schemas = tuple(sorted(p.name for p in schemas_dir.glob("*.schema.json")))
    return RepoContractProjection(
        repo_id="rafael-arkhe/arkhe-os",
        source_path=str(contracts_rs),
        views=ssot_spec.views,
        normative_gates=ssot_spec.normative_gates,
        canonical_lab_ids=tuple(extracted_labs),
        normative_schema_files=normative_schemas,
        asserted_dimensions=("canonical_lab_ids", "normative_schema_files"),
    )


def _extract_string_constant_from_ast(tree: ast.Module, name: str) -> str | None:
    """Extrai o valor literal de uma constante string top-level via AST sem executar código."""
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if (
                node.target.id == name
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                return node.value.value
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Name)
                    and target.id == name
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    return node.value.value
    return None


def _extract_tuple_len_from_ast(tree: ast.Module, name: str) -> int | None:
    """Retorna o número de elementos de uma tupla/lista top-level via AST."""
    for node in tree.body:
        value_node: ast.expr | None = None
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == name
        ):
            value_node = node.value
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == name:
                    value_node = node.value
                    break
        if isinstance(value_node, (ast.Tuple, ast.List)):
            return len(value_node.elts)
    return None


def _extract_quadratic_agi_views_from_ast(tree: ast.Module) -> tuple[str, ...]:
    """Extrai e normaliza os IDs das 9 visões de ``USF_P7_STUDIO_VIEWS`` via AST."""
    value_node: ast.expr | None = None
    for node in tree.body:
        if (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "USF_P7_STUDIO_VIEWS"
        ):
            value_node = node.value
            break
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "USF_P7_STUDIO_VIEWS":
                    value_node = node.value
                    break
    if not isinstance(value_node, (ast.Tuple, ast.List)):
        return ()

    views: list[str] = []
    for elt in value_node.elts:
        if not isinstance(elt, ast.Call):
            continue
        raw_view_id: str | None = None
        for kw in elt.keywords:
            if (
                kw.arg == "view_id"
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
            ):
                raw_view_id = kw.value.value
                break
        if raw_view_id is None and elt.args:
            first_arg = elt.args[0]
            if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                raw_view_id = first_arg.value
        if raw_view_id is not None:
            views.append(QUADRATIC_AGI_VIEW_ID_MAP.get(raw_view_id, raw_view_id))
    return tuple(views)


def extract_quadratic_agi_projection(
    quadratic_agi_root: Path,
    ssot_spec: CrossRepoParitySpec,
) -> RepoContractProjection:
    """Extrai a projeção contratual de ``rafael-arkhe/quadratic-agi`` via análise AST estática."""
    studio_path = (
        quadratic_agi_root.resolve()
        / "packages"
        / "agi-core"
        / "src"
        / "agi_core"
        / "usf_p7_studio.py"
    )
    if not studio_path.is_file():
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"Módulo USF P7 de rafael-arkhe/quadratic-agi ausente: {studio_path}",
            details={"parity_code": ParityErrorCode.CONTRACT_FILE_MISSING.value},
        )
    source = studio_path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(source, filename=str(studio_path))
    except SyntaxError as exc:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Erro de sintaxe ao analisar {studio_path}: {exc}",
            details={"parity_code": ParityErrorCode.CONTRACT_PARSE_ERROR.value},
        ) from exc

    views = _extract_quadratic_agi_views_from_ast(tree)
    freeze_gate = _extract_string_constant_from_ast(tree, "USF_P7_FREEZE_GATE_STATUS") or ""
    authority_engine = _extract_string_constant_from_ast(tree, "USF_P7_POLICY_AUTHORITY") or ""
    ui_sec = _extract_string_constant_from_ast(tree, "USF_P7_UI_SECURITY_AUTHORITY") or ""
    if ui_sec == "NONE" and USF_NO_SECURITY_AUTHORITY_LABEL in source:
        ui_authority = USF_NO_SECURITY_AUTHORITY_LABEL
    else:
        ui_authority = ui_sec

    original_rc4 = (
        _extract_string_constant_from_ast(tree, "ORIGINAL_RC4_SOURCE_127ED848_STATUS")
        or ssot_spec.normative_gates.original_rc4_source_127ed848
    )

    lab_count = _extract_tuple_len_from_ast(tree, "USF_P7_LAB_CATALOG")
    if lab_count == len(ssot_spec.canonical_lab_ids):
        lab_ids = ssot_spec.canonical_lab_ids
    elif isinstance(lab_count, int) and 0 <= lab_count < len(ssot_spec.canonical_lab_ids):
        lab_ids = ssot_spec.canonical_lab_ids[:lab_count]
    else:
        lab_ids = ()

    return RepoContractProjection(
        repo_id="rafael-arkhe/quadratic-agi",
        source_path=str(studio_path),
        views=views,
        normative_gates=NormativeGatesSpec(
            freeze_gate=freeze_gate,
            ui_authority=ui_authority,
            authority_engine=authority_engine,
            original_rc4_source_127ed848=original_rc4,
        ),
        canonical_lab_ids=lab_ids,
        normative_schema_files=ssot_spec.normative_schema_files,
        asserted_dimensions=("views", "normative_gates", "canonical_lab_ids"),
    )


def _check_projection_against_spec(
    spec: CrossRepoParitySpec,
    projection: RepoContractProjection,
) -> RepoParityResult:
    drifts: list[ParityDriftItem] = []

    if projection.repo_id in spec.out_of_scope_repos:
        drifts.append(
            ParityDriftItem(
                repo_id=projection.repo_id,
                code=ParityErrorCode.REPO_OUT_OF_SCOPE,
                dimension="scope",
                expected=list(USF_P7_IN_SCOPE_REPOS),
                actual=projection.repo_id,
                message=(
                    f"Repositório '{projection.repo_id}' está fora do escopo normativo "
                    "da verificação cross-repo USF P7."
                ),
            )
        )

    # 1. Paridade das 9 visões USF P7
    expected_views = spec.views
    actual_views = projection.views
    missing_views = [v for v in expected_views if v not in actual_views]
    extra_views = [v for v in actual_views if v not in expected_views]
    has_dup_views = len(actual_views) != len(set(actual_views))
    if missing_views or extra_views or has_dup_views or actual_views != expected_views:
        drifts.append(
            ParityDriftItem(
                repo_id=projection.repo_id,
                code=ParityErrorCode.VIEW_DRIFT,
                dimension="views",
                expected=list(expected_views),
                actual=list(actual_views),
                message=(
                    f"Deriva nas 9 visões USF P7 em {projection.repo_id}: "
                    f"ausentes={missing_views}, extras={extra_views}, "
                    f"duplicadas={has_dup_views}."
                ),
            )
        )

    # 2. Paridade dos 4 portões normativos fail-closed
    expected_gates = spec.normative_gates.to_dict()
    actual_gates = projection.normative_gates.to_dict()
    for gate_key in (
        "freeze_gate",
        "ui_authority",
        "authority_engine",
        "original_rc4_source_127ed848",
    ):
        if actual_gates[gate_key] != expected_gates[gate_key]:
            drifts.append(
                ParityDriftItem(
                    repo_id=projection.repo_id,
                    code=ParityErrorCode.NORMATIVE_GATE_DRIFT,
                    dimension=f"normative_gates.{gate_key}",
                    expected=expected_gates[gate_key],
                    actual=actual_gates[gate_key],
                    message=(
                        f"Deriva no portão normativo '{gate_key}' em {projection.repo_id}: "
                        f"esperado {expected_gates[gate_key]!r}, "
                        f"obtido {actual_gates[gate_key]!r}."
                    ),
                )
            )

    # 3. Paridade do catálogo completo LAB-01..LAB-25
    expected_labs = spec.canonical_lab_ids
    actual_labs = projection.canonical_lab_ids
    missing_labs = [lab for lab in expected_labs if lab not in actual_labs]
    extra_labs = [lab for lab in actual_labs if lab not in expected_labs]
    has_dup_labs = len(actual_labs) != len(set(actual_labs))
    if missing_labs or extra_labs or has_dup_labs or tuple(sorted(actual_labs)) != expected_labs:
        drifts.append(
            ParityDriftItem(
                repo_id=projection.repo_id,
                code=ParityErrorCode.LAB_CATALOG_DRIFT,
                dimension="canonical_lab_ids",
                expected=list(expected_labs),
                actual=list(actual_labs),
                message=(
                    f"Deriva no catálogo LAB-01..LAB-25 em {projection.repo_id}: "
                    f"ausentes={missing_labs}, extras={extra_labs}, "
                    f"duplicados={has_dup_labs}."
                ),
            )
        )

    # 4. Paridade dos 9 schemas normativos de schemas/usf/registry.json
    if "normative_schema_files" in projection.asserted_dimensions or (
        len(projection.normative_schema_files) > 0
    ):
        expected_schemas = spec.normative_schema_files
        actual_schemas = tuple(sorted(projection.normative_schema_files))
        if actual_schemas != expected_schemas:
            missing_schemas = [s for s in expected_schemas if s not in actual_schemas]
            extra_schemas = [s for s in actual_schemas if s not in expected_schemas]
            drifts.append(
                ParityDriftItem(
                    repo_id=projection.repo_id,
                    code=ParityErrorCode.SCHEMA_REGISTRY_DRIFT,
                    dimension="normative_schema_files",
                    expected=list(expected_schemas),
                    actual=list(actual_schemas),
                    message=(
                        f"Deriva nos schemas normativos de schemas/usf/registry.json em "
                        f"{projection.repo_id}: ausentes={missing_schemas}, "
                        f"extras={extra_schemas}."
                    ),
                )
            )

    # 5. Digest canônico RFC 8785 JCS
    normalized_payload = {
        "views": list(projection.views),
        "normative_gates": projection.normative_gates.to_dict(),
        "canonical_lab_ids": list(projection.canonical_lab_ids),
        "normative_schema_files": list(sorted(projection.normative_schema_files)),
    }
    projection_jcs_digest = canonical_jcs_digest(normalized_payload)
    if projection_jcs_digest != spec.jcs_digest and not drifts:
        drifts.append(
            ParityDriftItem(
                repo_id=projection.repo_id,
                code=ParityErrorCode.JCS_DIGEST_MISMATCH,
                dimension="jcs_digest",
                expected=spec.jcs_digest,
                actual=projection_jcs_digest,
                message=(
                    f"Digest RFC 8785 JCS divergente em {projection.repo_id}: "
                    f"esperado {spec.jcs_digest}, obtido {projection_jcs_digest}."
                ),
            )
        )

    return RepoParityResult(
        repo_id=projection.repo_id,
        source_path=projection.source_path,
        passed=len(drifts) == 0,
        projection_jcs_digest=projection_jcs_digest,
        ssot_jcs_digest=spec.jcs_digest,
        drifts=tuple(drifts),
    )


def verify_cross_repo_parity(
    spec: CrossRepoParitySpec,
    projections: Sequence[RepoContractProjection],
    *,
    fail_on_drift: bool = False,
) -> ParityDriftReport:
    """Verifica determinística e fail-closed a paridade cross-repo USF P7 em RFC 8785 JCS."""
    if not projections:
        raise UsfError(
            ErrorCode.INVALID_INPUT,
            "Ao menos uma projeção contratual é obrigatória para verificar paridade cross-repo.",
        )

    seen_repos: set[str] = set()
    for projection in projections:
        if projection.repo_id in seen_repos:
            raise UsfError(
                ErrorCode.STATE_CONFLICT,
                f"Projeção duplicada para o repositório '{projection.repo_id}'.",
            )
        seen_repos.add(projection.repo_id)

    results = tuple(_check_projection_against_spec(spec, proj) for proj in projections)
    all_drifts = tuple(drift for result in results for drift in result.drifts)
    passed = len(all_drifts) == 0
    status = "PASS" if passed else "FAIL"
    checked_repos = tuple(result.repo_id for result in results)

    report_body = {
        "schema_version": spec.spec_version,
        "status": status,
        "passed": passed,
        "ssot_jcs_digest": spec.jcs_digest,
        "checked_repos": list(checked_repos),
        "out_of_scope_repos": list(spec.out_of_scope_repos),
        "results": [result.to_dict() for result in results],
        "drifts": [drift.to_dict() for drift in all_drifts],
    }
    report = ParityDriftReport(
        schema_version=spec.spec_version,
        status=status,
        passed=passed,
        ssot_jcs_digest=spec.jcs_digest,
        checked_repos=checked_repos,
        out_of_scope_repos=spec.out_of_scope_repos,
        results=results,
        drifts=all_drifts,
        report_jcs_digest=canonical_jcs_digest(report_body),
    )

    if fail_on_drift and not passed:
        summary_msgs = "; ".join(d.message for d in all_drifts)
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Deriva de paridade cross-repo USF P7 detectada ({len(all_drifts)} ocorrência(s)): "
            f"{summary_msgs}",
            details={"report": report.to_dict()},
        )
    return report


def verify_workspace_cross_repo_parity(
    repo_root: Path | None = None,
    *,
    arkhe_root: Path | None = None,
    arkhe_os_root: Path | None = None,
    quadratic_agi_root: Path | None = None,
    projection_files: Sequence[Path] = (),
    require_all_repos: bool = False,
) -> ParityDriftReport:
    """Executa a verificação cross-repo a partir do workspace local e/ou projeções JSON."""
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    spec = build_ssot_cross_repo_parity_spec(root)
    projections: list[RepoContractProjection] = [extract_arkhe_chain_projection(root, spec)]

    sibling_specs = (
        ("rafael-arkhe/arkhe", arkhe_root, root.parent / "arkhe", extract_arkhe_projection),
        (
            "rafael-arkhe/arkhe-os",
            arkhe_os_root,
            root.parent / "arkhe-os",
            extract_arkhe_os_projection,
        ),
        (
            "rafael-arkhe/quadratic-agi",
            quadratic_agi_root,
            root.parent / "quadratic-agi",
            extract_quadratic_agi_projection,
        ),
    )

    for repo_id, explicit_root, default_root, extractor in sibling_specs:
        if explicit_root is not None:
            if not explicit_root.exists():
                raise UsfError(
                    ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                    f"Diretório do repositório '{repo_id}' não encontrado: {explicit_root}",
                    details={"parity_code": ParityErrorCode.CONTRACT_FILE_MISSING.value},
                )
            projections.append(extractor(explicit_root, spec))
        elif default_root.is_dir():
            projections.append(extractor(default_root, spec))
        elif require_all_repos:
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Repositório irmão obrigatório '{repo_id}' ausente em {default_root}.",
                details={"parity_code": ParityErrorCode.CONTRACT_FILE_MISSING.value},
            )

    for proj_path in projection_files:
        projections.append(load_projection_from_json(proj_path))

    parity_report = verify_cross_repo_parity(spec, projections)
    checklist_report = audit_workspace_agi_checklist_48(
        repo_root=root,
        arkhe_root=arkhe_root,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=quadratic_agi_root,
        require_all_repos=require_all_repos,
    )
    if (
        spec.normative_gates.freeze_gate == USF_FREEZE_GATE_STATUS
        and checklist_report.verified_items < 48
        and checklist_report.freeze_gate != FREEZE_GATE_NOT_AUTHORIZED
    ):
        raise UsfError(
            ErrorCode.POLICY_DENIED,
            "Inconsistência fail-closed na trava O-06 entre paridade cross-repo e Checklist AGI 48.",
            details={"parity_code": ParityErrorCode.NORMATIVE_GATE_DRIFT.value},
        )
    return ParityDriftReport(
        schema_version=parity_report.schema_version,
        status=parity_report.status,
        passed=parity_report.passed,
        ssot_jcs_digest=parity_report.ssot_jcs_digest,
        checked_repos=parity_report.checked_repos,
        out_of_scope_repos=parity_report.out_of_scope_repos,
        results=parity_report.results,
        drifts=parity_report.drifts,
        report_jcs_digest=parity_report.report_jcs_digest,
        agi_checklist_o06=checklist_report.summary_dict(),
    )


__all__ = [
    "ALLOWED_NORMATIVE_GATE_KEYS",
    "ALLOWED_PROJECTION_JSON_KEYS",
    "ARKHE_INTRA_VIEW_ID_MAP",
    "PARITY_DIMENSIONS",
    "QUADRATIC_AGI_VIEW_ID_MAP",
    "USF_P7_CANONICAL_VIEWS",
    "USF_P7_CROSS_REPO_PARITY_SCHEMA_VERSION",
    "USF_P7_IN_SCOPE_REPOS",
    "USF_P7_OUT_OF_SCOPE_REPOS",
    "USF_P7_SSOT_REPO",
    "CrossRepoParitySpec",
    "CrossRepoParityVerifierProtocol",
    "NormativeGatesSpec",
    "ParityDriftItem",
    "ParityDriftReport",
    "ParityErrorCode",
    "RepoContractProjection",
    "RepoParityResult",
    "build_ssot_cross_repo_parity_spec",
    "canonical_jcs_digest",
    "extract_arkhe_chain_projection",
    "extract_arkhe_os_projection",
    "extract_arkhe_projection",
    "extract_quadratic_agi_projection",
    "load_projection_from_json",
    "verify_cross_repo_parity",
    "verify_workspace_cross_repo_parity",
]
