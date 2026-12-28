"""Contratos tipados e imutáveis de paridade cross-repo da USF P7.

Define o esquema fechado, os tipos de especificação/projeção e os códigos de erro
*fail-closed* que vinculam o SSOT `schemas/usf/registry.json` (`rafael-arkhe/arkhe-chain`)
às projeções contratuais de `rafael-arkhe/arkhe` (`governance/usf-p7-contract.v1.json`),
`rafael-arkhe/arkhe-os` (`crates/arkhe-usf`) e `rafael-arkhe/quadratic-agi`
(`packages/agi-core/src/agi_core/usf_p7_studio.py`).

`rafael-arkhe/rbb-arkhe` permanece estritamente fora do escopo.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from usf_mvp.contracts import (
    ORIGINAL_RC4_SOURCE_127ED848_STATUS,
    USF_FREEZE_GATE_STATUS,
    USF_NO_SECURITY_AUTHORITY_LABEL,
    USF_P7_CANONICAL_VIEWS,
    USF_POLICY_ENGINE_ID,
)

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

    def to_dict(self) -> dict[str, Any]:
        return {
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


__all__ = [
    "ALLOWED_NORMATIVE_GATE_KEYS",
    "ALLOWED_PROJECTION_JSON_KEYS",
    "PARITY_DIMENSIONS",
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
]
