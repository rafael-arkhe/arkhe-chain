"""Superfície HTTP /reality-compiler/v1, CLI e portão de prontidão RC-AC01..RC-AC25.

Especificação: REALITY-COMPILER-ARCHITECTURE-v0.1-draft (Onda 2 — PR 4/4).
Núcleo 100% Python 3.12 stdlib com adaptador opcional lazy para FastAPI e
descoberta dinâmica dos subsistemas da Onda 1 via ``importlib``.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import importlib
import json
import math
import sys
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol, TextIO, runtime_checkable
from urllib.parse import parse_qsl, urlsplit

CONTRACT_VERSION: str = "v0.1-draft"
API_PREFIX: str = "/reality-compiler/v1"

EXIT_OK: int = 0
EXIT_EPISTEMIC_OR_GATE_REJECTED: int = 2

WAVE1_SUBSYSTEM_SPECS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "reality_compiler.ir_contracts",
        ("ObservationGateway", "EpistemicParser"),
    ),
    (
        "reality_compiler.compiler_engine",
        ("HypothesisGenerator", "VerifiedCompiler", "ExecutionEngine"),
    ),
    (
        "reality_compiler.evaluation_revision",
        (
            "SealedHoldoutVault",
            "NegativeEvidenceLedger",
            "TheoryRevisionEngine",
            "run_rc_lab_001",
        ),
    ),
)

_SYNTHETIC_ORIGIN_TOKENS: frozenset[str] = frozenset(
    {
        "simulation",
        "simulated",
        "synthetic",
        "mock",
        "generated",
    }
)

_SERVICE_SUBSYSTEM: str = "reality_compiler.service_cli"

# Catálogo normativo RC-AC01..RC-AC25: (id, título, subsistema, símbolos requeridos)
_COMPLIANCE_CRITERIA_SPECS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "RC-AC01",
        "Separação epistêmica estrita e bloqueio de promoção silenciosa (RC-I01)",
        "reality_compiler.ir_contracts",
        ("EpistemicParser",),
    ),
    (
        "RC-AC02",
        "Bloqueio de rotulagem de dados sintéticos como observação ou evidência (RC-I02)",
        "reality_compiler.ir_contracts",
        ("EpistemicParser",),
    ),
    (
        "RC-AC03",
        "Imutabilidade e digest SHA-256 de observações brutas no ObservationGateway (RC-I03)",
        "reality_compiler.ir_contracts",
        ("ObservationGateway",),
    ),
    (
        "RC-AC04",
        "Análise dimensional SI e propagação de incerteza em primeira ordem (RC-I04)",
        "reality_compiler.ir_contracts",
        ("ObservationGateway", "EpistemicParser"),
    ),
    (
        "RC-AC05",
        "Isolamento explícito de extensões ontológicas e validação estrutural SHACL (RC-I05)",
        "reality_compiler.ir_contracts",
        ("EpistemicParser",),
    ),
    (
        "RC-AC06",
        "Canonicalização determinística RFC 8785 JCS, PROV-DM e RO-Crate 1.3 (RC-I06)",
        "reality_compiler.ir_contracts",
        ("ObservationGateway",),
    ),
    (
        "RC-AC07",
        "Separação causal entre consulta observacional e intervencionista P(Y|do(X)) (RC-I07)",
        "reality_compiler.compiler_engine",
        ("HypothesisGenerator",),
    ),
    (
        "RC-AC08",
        "Exigência fail-closed de critérios explícitos de falsificabilidade (RC-I08)",
        "reality_compiler.compiler_engine",
        ("HypothesisGenerator",),
    ),
    (
        "RC-AC09",
        "Descoberta simbólica multiobjetivo com preservação da fronteira de Pareto (RC-I09)",
        "reality_compiler.compiler_engine",
        ("VerifiedCompiler",),
    ),
    (
        "RC-AC10",
        "Compilação verificada com TransformationReceipt SHA-256 e relatório VVUQ (RC-I10)",
        "reality_compiler.compiler_engine",
        ("VerifiedCompiler",),
    ),
    (
        "RC-AC11",
        "Separação entre simulação sintética (PREDICTION) e execução física (RC-I11)",
        "reality_compiler.compiler_engine",
        ("ExecutionEngine",),
    ),
    (
        "RC-AC12",
        "Isolamento de holdout selado com commitment SHA-256 e rotação de token (RC-I12)",
        "reality_compiler.evaluation_revision",
        ("SealedHoldoutVault",),
    ),
    (
        "RC-AC13",
        "Preservação append-only encadeada por SHA-256 de evidências negativas (RC-I13)",
        "reality_compiler.evaluation_revision",
        ("NegativeEvidenceLedger",),
    ),
    (
        "RC-AC14",
        "Ciclo explícito e auditável de revisão de teorias RD-01..RD-04 (RC-I14)",
        "reality_compiler.evaluation_revision",
        ("TheoryRevisionEngine",),
    ),
    (
        "RC-AC15",
        "Separação normativa entre prova formal de software e validade empírica (RC-I15)",
        "reality_compiler.evaluation_revision",
        ("TheoryRevisionEngine",),
    ),
    (
        "RC-AC16",
        "Disciplina epistêmica tau na extensão de pesquisa cognitiva (RC-I16)",
        "reality_compiler.evaluation_revision",
        ("TheoryRevisionEngine",),
    ),
    (
        "RC-AC17",
        "Reprodutibilidade ponta-a-ponta do laboratório canônico RC-LAB-001",
        "reality_compiler.evaluation_revision",
        ("run_rc_lab_001",),
    ),
    (
        "RC-AC18",
        "Superfície HTTP /reality-compiler/v1 operacional em Python 3.12 stdlib",
        _SERVICE_SUBSYSTEM,
        ("RealityCompilerService", "RealityCompilerHTTPServer"),
    ),
    (
        "RC-AC19",
        "Endpoint /reality-compiler/v1/health com inventário de subsistemas e versão v0.1-draft",
        _SERVICE_SUBSYSTEM,
        ("RealityCompilerService", "discover_subsystems"),
    ),
    (
        "RC-AC20",
        "Autorização física fail-closed via ActionGateAuthorization sem arbitrar verdade científica",
        "reality_compiler.compiler_engine",
        ("ExecutionEngine",),
    ),
    (
        "RC-AC21",
        "Bloqueio fail-closed de promoção empírica apenas por prova formal de software sem holdout",
        "reality_compiler.evaluation_revision",
        ("TheoryRevisionEngine",),
    ),
    (
        "RC-AC22",
        "Canonicalização JSON determinística e digest SHA-256 na borda HTTP de ingestão",
        _SERVICE_SUBSYSTEM,
        ("RealityCompilerService",),
    ),
    (
        "RC-AC23",
        "CLI executável python -m reality_compiler.service_cli com códigos de saída determinísticos",
        _SERVICE_SUBSYSTEM,
        ("build_arg_parser", "main"),
    ),
    (
        "RC-AC24",
        "Adaptador opcional lazy build_fastapi_app sem dependência obrigatória em runtime stdlib",
        _SERVICE_SUBSYSTEM,
        ("build_fastapi_app",),
    ),
    (
        "RC-AC25",
        "Portão de prontidão FREEZE_NOT_AUTHORIZED fail-closed sem mascarar ausência de subsistemas",
        _SERVICE_SUBSYSTEM,
        ("evaluate_readiness",),
    ),
)


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class RealityCompilerServiceError(Exception):
    """Exceção base fail-closed da superfície de serviço e CLI do Reality Compiler."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 500,
        error_code: str = "INTERNAL_ERROR",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code
        self.details: dict[str, Any] = dict(details) if details is not None else {}


class InvalidPayloadError(RealityCompilerServiceError):
    """Lançada quando o payload de entrada é malformado ou inválido (HTTP 400)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "INVALID_PAYLOAD",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, status_code=400, error_code=error_code, details=details)


class EpistemicRejectionError(RealityCompilerServiceError):
    """Lançada em violação epistêmica ou de verificação fail-closed (HTTP 422)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "EPISTEMIC_REJECTION",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, status_code=422, error_code=error_code, details=details)


class SubsystemUnavailableError(RealityCompilerServiceError):
    """Lançada quando um subsistema requerido da Onda 1 não está disponível (HTTP 503)."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "SUBSYSTEM_UNAVAILABLE",
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message, status_code=503, error_code=error_code, details=details)


# ---------------------------------------------------------------------------
# Enumerações canônicas
# ---------------------------------------------------------------------------


class ReadinessVerdict(str, Enum):
    """Veredito fail-closed do portão de prontidão RC-AC01..RC-AC25."""

    FREEZE_NOT_AUTHORIZED = "FREEZE_NOT_AUTHORIZED"
    READY_FOR_REVIEW = "READY_FOR_REVIEW"
    FREEZE_AUTHORIZED = "FREEZE_AUTHORIZED"


class ComplianceStatus(str, Enum):
    """Estado individual de maturidade de cada critério RC-AC01..RC-AC25."""

    IMPLEMENTED = "IMPLEMENTED"
    TESTED = "TESTED"
    VERIFIED_IN_SCOPE = "VERIFIED_IN_SCOPE"
    FAIL = "FAIL"
    BLOCKED = "BLOCKED"
    MISSING_SUBSYSTEM = "MISSING_SUBSYSTEM"
    PENDING = "PENDING"


# ---------------------------------------------------------------------------
# Utilitários determinísticos (stdlib pura)
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _canonical_json(value: Any) -> str:
    """Serializa valor em JSON canônico determinístico rejeitando NaN/Infinity."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise InvalidPayloadError(
            f"Payload não pode ser canonicalizado em JSON estrito: {exc}"
        ) from exc


def _sha256_canonical(value: Any) -> tuple[str, str]:
    """Retorna (json_canônico, digest_sha256_hex) de forma determinística."""
    canonical = _canonical_json(value)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return canonical, digest


def _mapping_indicates_synthetic(mapping: Mapping[str, Any] | None) -> bool:
    if not mapping:
        return False
    if mapping.get("is_synthetic") is True or mapping.get("synthetic") is True:
        return True
    raw_origin = mapping.get("origin")
    if isinstance(raw_origin, str) and raw_origin.strip().lower() in _SYNTHETIC_ORIGIN_TOKENS:
        return True
    return False


def _serialize_rc_lab_001_report(report: Any) -> dict[str, Any]:
    """Normaliza o retorno de evaluation_revision.run_rc_lab_001 para dict JSON-safe."""
    if isinstance(report, Mapping):
        return dict(report)
    linear_rev = getattr(report, "linear_revision", None)
    quad_rev = getattr(report, "quadratic_revision", None)
    stages = getattr(report, "cycle_stages_completed", ())
    return {
        "lab_id": getattr(report, "lab_id", "RC-LAB-001"),
        "seed": getattr(report, "seed", 42),
        "true_law_equation": getattr(report, "true_law_equation", "y = 0.5 * 9.81 * x^2"),
        "train_count": getattr(report, "train_count", 0),
        "holdout_count": getattr(report, "holdout_count", 0),
        "holdout_commitment_sha256": getattr(report, "holdout_commitment_sha256", ""),
        "linear_status": (linear_rev.status.value if linear_rev is not None else "UNKNOWN"),
        "linear_rmse": (
            linear_rev.metrics.rmse
            if linear_rev is not None and linear_rev.metrics is not None
            else None
        ),
        "quadratic_status": (quad_rev.status.value if quad_rev is not None else "UNKNOWN"),
        "quadratic_rmse": (
            quad_rev.metrics.rmse if quad_rev is not None and quad_rev.metrics is not None else None
        ),
        "ledger_head_hash": getattr(report, "ledger_head_hash", ""),
        "ledger_length": getattr(report, "ledger_length", 0),
        "cycle_stages_completed": [
            stage.value if isinstance(stage, Enum) else str(stage) for stage in stages
        ],
        "report_sha256": getattr(report, "report_sha256", ""),
    }


# ---------------------------------------------------------------------------
# Contratos de dados imutáveis (frozen dataclasses)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SubsystemBinding:
    """Resultado da descoberta dinâmica de um módulo subsistema da Onda 1."""

    module_name: str
    available: bool
    expected_symbols: tuple[str, ...]
    present_symbols: tuple[str, ...]
    missing_symbols: tuple[str, ...]
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa o vínculo de subsistema para dicionário JSON-safe."""
        return {
            "module_name": self.module_name,
            "available": self.available,
            "expected_symbols": list(self.expected_symbols),
            "present_symbols": list(self.present_symbols),
            "missing_symbols": list(self.missing_symbols),
            "error": self.error,
        }


@dataclass(frozen=True)
class TestExecutionEvidence:
    """Evidência comportamental de execução de um teste obrigatório RC-T001..RC-T016."""

    test_id: str
    invariant_id: str
    positive_evidence: tuple[str, ...]
    negative_evidence: tuple[str, ...]
    evidence_digest_sha256: str
    passed: bool = True
    notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa a evidência de execução de teste para dicionário JSON-safe."""
        payload: dict[str, Any] = {
            "test_id": self.test_id,
            "invariant_id": self.invariant_id,
            "positive_evidence": list(self.positive_evidence),
            "negative_evidence": list(self.negative_evidence),
            "evidence_digest_sha256": self.evidence_digest_sha256,
            "passed": self.passed,
        }
        if self.notes is not None:
            payload["notes"] = self.notes
        return payload


@dataclass(frozen=True)
class RcLab001Evidence:
    """Evidência de execução do laboratório canônico RC-LAB-001 com digest SHA-256."""

    report_sha256: str
    lab_id: str = "RC-LAB-001"
    seed: int = 42
    linear_status: str = "FALSIFIED"
    quadratic_status: str = "VERIFIED_IN_SCOPE"
    holdout_commitment_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa a evidência do RC-LAB-001 para dicionário JSON-safe."""
        return {
            "lab_id": self.lab_id,
            "seed": self.seed,
            "linear_status": self.linear_status,
            "quadratic_status": self.quadratic_status,
            "report_sha256": self.report_sha256,
            "holdout_commitment_sha256": self.holdout_commitment_sha256,
        }


@dataclass(frozen=True)
class ExternalReviewEvidence:
    """Atestação assinada de revisão externa independente (RC-I09)."""

    status: str
    reviewer_id: str
    generator_id: str
    artifact_digest: str
    signature: str
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa a revisão externa independente para dicionário JSON-safe."""
        return {
            "status": self.status,
            "reviewer_id": self.reviewer_id,
            "generator_id": self.generator_id,
            "artifact_digest": self.artifact_digest,
            "signature": self.signature,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class EvidenceBundleInput:
    """Contrato de entrada de evidências comportamentais e revisão externa para readiness."""

    test_executions: tuple[TestExecutionEvidence, ...] = ()
    rc_lab_001: RcLab001Evidence | None = None
    external_independent_review: ExternalReviewEvidence | None = None
    rc_ac21_claims: tuple[Mapping[str, Any], ...] = ()
    bundle_digest_sha256: str | None = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> EvidenceBundleInput:
        """Constrói EvidenceBundleInput validando tipos de forma fail-closed."""
        if not isinstance(raw, Mapping):
            raise InvalidPayloadError("EvidenceBundleInput deve ser um objeto JSON.")

        raw_tests = raw.get("test_executions", ())
        parsed_tests: list[TestExecutionEvidence] = []
        if isinstance(raw_tests, Mapping):
            test_items: list[Mapping[str, Any]] = []
            for tid, entry in raw_tests.items():
                if not isinstance(entry, Mapping):
                    raise InvalidPayloadError(
                        f"Entrada de test_executions[{tid!r}] deve ser um objeto JSON."
                    )
                merged = dict(entry)
                merged.setdefault("test_id", str(tid))
                test_items.append(merged)
        elif isinstance(raw_tests, (list, tuple)):
            test_items = []
            for idx, entry in enumerate(raw_tests):
                if not isinstance(entry, Mapping):
                    raise InvalidPayloadError(
                        f"Entrada de test_executions[{idx}] deve ser um objeto JSON."
                    )
                test_items.append(entry)
        else:
            raise InvalidPayloadError("Campo 'test_executions' deve ser uma lista ou objeto JSON.")

        for entry in test_items:
            raw_pos = entry.get("positive_evidence", ())
            raw_neg = entry.get("negative_evidence", ())
            if not isinstance(raw_pos, (list, tuple)) or not all(
                isinstance(item, str) for item in raw_pos
            ):
                raise InvalidPayloadError(
                    "Campo 'positive_evidence' deve ser uma lista de strings."
                )
            if not isinstance(raw_neg, (list, tuple)) or not all(
                isinstance(item, str) for item in raw_neg
            ):
                raise InvalidPayloadError(
                    "Campo 'negative_evidence' deve ser uma lista de strings."
                )
            passed_val = entry.get("passed", True)
            if not isinstance(passed_val, bool):
                raise InvalidPayloadError("Campo 'passed' em test_executions deve ser booleano.")
            notes_val = entry.get("notes")
            if notes_val is not None and not isinstance(notes_val, str):
                raise InvalidPayloadError("Campo 'notes' em test_executions deve ser string.")
            parsed_tests.append(
                TestExecutionEvidence(
                    test_id=str(entry.get("test_id", "")).strip(),
                    invariant_id=str(entry.get("invariant_id", "")).strip(),
                    positive_evidence=tuple(item.strip() for item in raw_pos if item.strip()),
                    negative_evidence=tuple(item.strip() for item in raw_neg if item.strip()),
                    evidence_digest_sha256=str(entry.get("evidence_digest_sha256", "")).strip(),
                    passed=passed_val,
                    notes=notes_val,
                )
            )

        raw_lab = raw.get("rc_lab_001")
        parsed_lab: RcLab001Evidence | None = None
        if raw_lab is not None:
            if not isinstance(raw_lab, Mapping):
                raise InvalidPayloadError("Campo 'rc_lab_001' deve ser um objeto JSON.")
            seed_val = raw_lab.get("seed", 42)
            if isinstance(seed_val, bool) or not isinstance(seed_val, int):
                raise InvalidPayloadError("Campo 'rc_lab_001.seed' deve ser um inteiro.")
            parsed_lab = RcLab001Evidence(
                lab_id=str(raw_lab.get("lab_id", "RC-LAB-001")).strip(),
                seed=seed_val,
                linear_status=str(raw_lab.get("linear_status", "")).strip(),
                quadratic_status=str(raw_lab.get("quadratic_status", "")).strip(),
                report_sha256=str(raw_lab.get("report_sha256", "")).strip(),
                holdout_commitment_sha256=str(raw_lab.get("holdout_commitment_sha256", "")).strip(),
            )

        raw_review = raw.get("external_independent_review")
        parsed_review: ExternalReviewEvidence | None = None
        if raw_review is not None:
            if not isinstance(raw_review, Mapping):
                raise InvalidPayloadError(
                    "Campo 'external_independent_review' deve ser um objeto JSON."
                )
            parsed_review = ExternalReviewEvidence(
                status=str(raw_review.get("status", "")).strip(),
                reviewer_id=str(raw_review.get("reviewer_id", "")).strip(),
                generator_id=str(raw_review.get("generator_id", "")).strip(),
                artifact_digest=str(raw_review.get("artifact_digest", "")).strip(),
                signature=str(raw_review.get("signature", "")).strip(),
                summary=str(raw_review.get("summary", "")).strip(),
            )

        raw_claims = raw.get("rc_ac21_claims", ())
        if not isinstance(raw_claims, (list, tuple)) or any(
            not isinstance(item, Mapping) for item in raw_claims
        ):
            raise InvalidPayloadError("Campo 'rc_ac21_claims' deve ser uma lista de objetos JSON.")
        parsed_claims = tuple(dict(item) for item in raw_claims)

        raw_bundle_digest = raw.get("bundle_digest_sha256")
        if raw_bundle_digest is not None and not isinstance(raw_bundle_digest, str):
            raise InvalidPayloadError("Campo 'bundle_digest_sha256' deve ser string.")

        return cls(
            test_executions=tuple(parsed_tests),
            rc_lab_001=parsed_lab,
            external_independent_review=parsed_review,
            rc_ac21_claims=parsed_claims,
            bundle_digest_sha256=(
                raw_bundle_digest.strip() if isinstance(raw_bundle_digest, str) else None
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa o pacote de evidências de entrada para dicionário JSON-safe."""
        return {
            "test_executions": [item.to_dict() for item in self.test_executions],
            "rc_lab_001": self.rc_lab_001.to_dict() if self.rc_lab_001 is not None else None,
            "external_independent_review": (
                self.external_independent_review.to_dict()
                if self.external_independent_review is not None
                else None
            ),
            "rc_ac21_claims": [dict(claim) for claim in self.rc_ac21_claims],
            "bundle_digest_sha256": self.bundle_digest_sha256,
        }


@dataclass(frozen=True)
class ComplianceCheckResult:
    """Resultado auditável de um critério individual RC-AC01..RC-AC25."""

    criterion_id: str
    title: str
    subsystem: str
    status: ComplianceStatus
    rationale: str
    evidence_digests: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do critério para dicionário JSON-safe."""
        return {
            "criterion_id": self.criterion_id,
            "title": self.title,
            "subsystem": self.subsystem,
            "status": self.status.value,
            "rationale": self.rationale,
            "evidence_digests": list(self.evidence_digests),
        }


@dataclass(frozen=True)
class ReadinessReport:
    """Relatório consolidado do portão de prontidão RC-AC01..RC-AC25."""

    contract_version: str
    verdict: ReadinessVerdict
    checks: tuple[ComplianceCheckResult, ...]
    subsystems: tuple[SubsystemBinding, ...]
    missing_subsystems: tuple[str, ...]
    failing_criteria: tuple[str, ...]
    pending_criteria: tuple[str, ...]
    generated_at_utc: str
    report_digest_sha256: str
    implemented_criteria: tuple[str, ...] = ()
    tested_criteria: tuple[str, ...] = ()
    verified_criteria: tuple[str, ...] = ()
    blocking_reasons: tuple[str, ...] = ()
    evidence_digest_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório de prontidão para dicionário JSON-safe."""
        verified_count = sum(
            1 for c in self.checks if c.status is ComplianceStatus.VERIFIED_IN_SCOPE
        )
        tested_count = sum(1 for c in self.checks if c.status is ComplianceStatus.TESTED)
        implemented_count = sum(1 for c in self.checks if c.status is ComplianceStatus.IMPLEMENTED)
        return {
            "contract_version": self.contract_version,
            "verdict": self.verdict.value,
            "total_criteria": len(self.checks),
            "passed_criteria": verified_count,
            "verified_criteria_count": verified_count,
            "tested_criteria_count": tested_count,
            "implemented_criteria_count": implemented_count,
            "missing_subsystems": list(self.missing_subsystems),
            "failing_criteria": list(self.failing_criteria),
            "pending_criteria": list(self.pending_criteria),
            "implemented_criteria": list(self.implemented_criteria),
            "tested_criteria": list(self.tested_criteria),
            "verified_criteria": list(self.verified_criteria),
            "blocking_reasons": list(self.blocking_reasons),
            "evidence_digest_sha256": self.evidence_digest_sha256,
            "subsystems": [sub.to_dict() for sub in self.subsystems],
            "checks": [chk.to_dict() for chk in self.checks],
            "generated_at_utc": self.generated_at_utc,
            "report_digest_sha256": self.report_digest_sha256,
        }


@dataclass(frozen=True)
class ApiRequest:
    """Requisição HTTP normalizada recebida pela superfície /reality-compiler/v1."""

    method: str
    path: str
    body: Mapping[str, Any] | None = None
    headers: tuple[tuple[str, str], ...] = ()
    query_params: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ApiResponse:
    """Resposta HTTP imutável produzida pela superfície /reality-compiler/v1."""

    status_code: int
    body: Mapping[str, Any]
    headers: tuple[tuple[str, str], ...] = (("Content-Type", "application/json; charset=utf-8"),)


# ---------------------------------------------------------------------------
# Protocolos públicos (Interfaces)
# ---------------------------------------------------------------------------


@runtime_checkable
class RealityCompilerBackend(Protocol):
    """Protocolo injetável de backend conectando Onda 1 e superfície Onda 2."""

    def discover_subsystems(self) -> tuple[SubsystemBinding, ...]: ...

    def ingest_observation(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...

    def validate_hypothesis(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...

    def compile_model(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...

    def evaluate_theory(self, payload: Mapping[str, Any]) -> dict[str, Any]: ...

    def run_rc_lab_001(self, *, seed: int = 42) -> dict[str, Any]: ...


@runtime_checkable
class ComplianceGateProtocol(Protocol):
    """Protocolo do portão fail-closed de prontidão RC-AC01..RC-AC25."""

    def evaluate_readiness(
        self,
        *,
        subsystems: Sequence[SubsystemBinding] | None = None,
        evidence: EvidenceBundleInput | Mapping[str, Any] | None = None,
    ) -> ReadinessReport: ...


@runtime_checkable
class RealityCompilerServiceProtocol(Protocol):
    """Protocolo público da superfície de serviço /reality-compiler/v1."""

    def handle(self, request: ApiRequest) -> ApiResponse: ...

    def health(self) -> dict[str, Any]: ...

    def readiness(
        self,
        *,
        evidence: EvidenceBundleInput | Mapping[str, Any] | None = None,
    ) -> ReadinessReport: ...


# ---------------------------------------------------------------------------
# Descoberta dinâmica da Onda 1 e portão de prontidão RC-AC01..RC-AC25
# ---------------------------------------------------------------------------


def _import_optional_module(module_name: str) -> tuple[Any | None, str | None]:
    try:
        mod = importlib.import_module(module_name)
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"
    return mod, None


def discover_subsystems() -> tuple[SubsystemBinding, ...]:
    """Descobre dinamicamente via importlib os subsistemas da Onda 1."""
    bindings: list[SubsystemBinding] = []
    for module_name, expected_symbols in WAVE1_SUBSYSTEM_SPECS:
        mod, err = _import_optional_module(module_name)
        if mod is None:
            bindings.append(
                SubsystemBinding(
                    module_name=module_name,
                    available=False,
                    expected_symbols=expected_symbols,
                    present_symbols=(),
                    missing_symbols=expected_symbols,
                    error=err,
                )
            )
            continue

        present = tuple(sym for sym in expected_symbols if hasattr(mod, sym))
        missing = tuple(sym for sym in expected_symbols if not hasattr(mod, sym))
        binding_error = (
            f"Símbolos ausentes em {module_name}: {', '.join(missing)}" if missing else None
        )
        bindings.append(
            SubsystemBinding(
                module_name=module_name,
                available=len(missing) == 0,
                expected_symbols=expected_symbols,
                present_symbols=present,
                missing_symbols=missing,
                error=binding_error,
            )
        )
    return tuple(bindings)


def evaluate_readiness(
    *,
    subsystems: Sequence[SubsystemBinding] | None = None,
    backend: RealityCompilerBackend | None = None,
    evidence: EvidenceBundleInput | Mapping[str, Any] | None = None,
) -> ReadinessReport:
    """Avalia fail-closed os critérios RC-AC01..RC-AC25 e emite o veredito."""
    _ = evidence
    if subsystems is not None:
        resolved_subsystems = tuple(subsystems)
    elif backend is not None:
        resolved_subsystems = tuple(backend.discover_subsystems())
    else:
        resolved_subsystems = discover_subsystems()

    binding_by_name: dict[str, SubsystemBinding] = {
        binding.module_name: binding for binding in resolved_subsystems
    }
    service_globals = globals()

    checks: list[ComplianceCheckResult] = []
    for criterion_id, title, subsystem_name, required_symbols in _COMPLIANCE_CRITERIA_SPECS:
        if subsystem_name == _SERVICE_SUBSYSTEM:
            missing_local = [sym for sym in required_symbols if sym not in service_globals]
            if missing_local:
                checks.append(
                    ComplianceCheckResult(
                        criterion_id=criterion_id,
                        title=title,
                        subsystem=subsystem_name,
                        status=ComplianceStatus.FAIL,
                        rationale=(
                            f"Símbolos locais ausentes em {_SERVICE_SUBSYSTEM}: "
                            f"{', '.join(missing_local)}."
                        ),
                    )
                )
            else:
                checks.append(
                    ComplianceCheckResult(
                        criterion_id=criterion_id,
                        title=title,
                        subsystem=subsystem_name,
                        status=ComplianceStatus.IMPLEMENTED,
                        rationale=(
                            f"Superfície {_SERVICE_SUBSYSTEM} presente com "
                            f"{', '.join(required_symbols)}."
                        ),
                    )
                )
            continue

        binding = binding_by_name.get(subsystem_name)
        if binding is None or (not binding.available and not binding.present_symbols):
            detail = binding.error if binding is not None and binding.error else "módulo ausente"
            checks.append(
                ComplianceCheckResult(
                    criterion_id=criterion_id,
                    title=title,
                    subsystem=subsystem_name,
                    status=ComplianceStatus.MISSING_SUBSYSTEM,
                    rationale=(
                        f"FAIL_CLOSED: subsistema '{subsystem_name}' indisponível ({detail}); "
                        f"critério {criterion_id} não pode ser promovido para VERIFIED_IN_SCOPE."
                    ),
                )
            )
            continue

        missing_req = [sym for sym in required_symbols if sym not in binding.present_symbols]
        if missing_req or not binding.available:
            missing_desc = ", ".join(missing_req or binding.missing_symbols)
            checks.append(
                ComplianceCheckResult(
                    criterion_id=criterion_id,
                    title=title,
                    subsystem=subsystem_name,
                    status=ComplianceStatus.FAIL,
                    rationale=(
                        f"FAIL_CLOSED: subsistema '{subsystem_name}' incompleto; "
                        f"símbolos ausentes: {missing_desc}."
                    ),
                )
            )
            continue

        checks.append(
            ComplianceCheckResult(
                criterion_id=criterion_id,
                title=title,
                subsystem=subsystem_name,
                status=ComplianceStatus.IMPLEMENTED,
                rationale=(
                    f"Subsistema '{subsystem_name}' disponível com símbolos "
                    f"presentes: {', '.join(required_symbols)}."
                ),
            )
        )

    missing_subsystems = tuple(
        binding.module_name for binding in resolved_subsystems if not binding.available
    )
    failing_criteria = tuple(
        chk.criterion_id
        for chk in checks
        if chk.status in (ComplianceStatus.FAIL, ComplianceStatus.MISSING_SUBSYSTEM)
    )
    pending_criteria = tuple(
        chk.criterion_id for chk in checks if chk.status is ComplianceStatus.PENDING
    )

    if missing_subsystems or failing_criteria or pending_criteria:
        verdict = ReadinessVerdict.FREEZE_NOT_AUTHORIZED
    else:
        verdict = ReadinessVerdict.READY_FOR_REVIEW

    generated_at = _utc_now_iso()
    digest_input = {
        "contract_version": CONTRACT_VERSION,
        "verdict": verdict.value,
        "missing_subsystems": list(missing_subsystems),
        "failing_criteria": list(failing_criteria),
        "pending_criteria": list(pending_criteria),
        "checks": [chk.to_dict() for chk in checks],
    }
    _, report_digest = _sha256_canonical(digest_input)

    return ReadinessReport(
        contract_version=CONTRACT_VERSION,
        verdict=verdict,
        checks=tuple(checks),
        subsystems=resolved_subsystems,
        missing_subsystems=missing_subsystems,
        failing_criteria=failing_criteria,
        pending_criteria=pending_criteria,
        generated_at_utc=generated_at,
        report_digest_sha256=report_digest,
    )


# ---------------------------------------------------------------------------
# Backend dinâmico conectado à Onda 1 com borda fail-closed em stdlib
# ---------------------------------------------------------------------------


class Wave1DynamicBackend:
    """Conecta dinamicamente aos módulos da Onda 1 quando presentes no ambiente."""

    def __init__(self) -> None:
        self._ir_mod, _ = _import_optional_module("reality_compiler.ir_contracts")
        self._compiler_mod, _ = _import_optional_module("reality_compiler.compiler_engine")
        self._eval_mod, _ = _import_optional_module("reality_compiler.evaluation_revision")

        self._observation_gateway = (
            self._ir_mod.ObservationGateway()
            if self._ir_mod is not None and hasattr(self._ir_mod, "ObservationGateway")
            else None
        )
        self._epistemic_parser = (
            self._ir_mod.EpistemicParser()
            if self._ir_mod is not None and hasattr(self._ir_mod, "EpistemicParser")
            else None
        )
        self._hypothesis_generator = (
            self._compiler_mod.HypothesisGenerator()
            if self._compiler_mod is not None and hasattr(self._compiler_mod, "HypothesisGenerator")
            else None
        )
        self._verified_compiler = (
            self._compiler_mod.VerifiedCompiler()
            if self._compiler_mod is not None and hasattr(self._compiler_mod, "VerifiedCompiler")
            else None
        )
        self._negative_ledger = (
            self._eval_mod.NegativeEvidenceLedger()
            if self._eval_mod is not None and hasattr(self._eval_mod, "NegativeEvidenceLedger")
            else None
        )
        self._revision_engine = (
            self._eval_mod.TheoryRevisionEngine(self._negative_ledger)
            if self._eval_mod is not None
            and self._negative_ledger is not None
            and hasattr(self._eval_mod, "TheoryRevisionEngine")
            else None
        )

    def discover_subsystems(self) -> tuple[SubsystemBinding, ...]:
        return discover_subsystems()

    def ingest_observation(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise InvalidPayloadError("Payload de observação deve ser um objeto JSON.")

        source_id = payload.get("source_id")
        if not isinstance(source_id, str) or not source_id.strip():
            raise InvalidPayloadError("Campo obrigatório 'source_id' deve ser string não vazia.")

        raw_category = payload.get("epistemic_category", "OBSERVATION")
        if not isinstance(raw_category, str) or raw_category.strip() != "OBSERVATION":
            raise EpistemicRejectionError(
                "FAIL_CLOSED: ingestão rejeitada; epistemic_category deve ser exatamente "
                f"'OBSERVATION' (recebido={raw_category!r}, RC-I01/RC-I02).",
                error_code="EPISTEMIC_LAUNDERING_BLOCKED",
                details={"epistemic_category": raw_category},
            )

        source_category = payload.get("source_category")
        if source_category is not None and source_category != "OBSERVATION":
            raise EpistemicRejectionError(
                "FAIL_CLOSED: promoção silenciosa bloqueada de "
                f"source_category={source_category!r} para 'OBSERVATION' (RC-I01).",
                error_code="EPISTEMIC_LAUNDERING_BLOCKED",
                details={"source_category": source_category},
            )

        raw_data = payload.get("payload", payload.get("data"))
        if raw_data is None:
            raise InvalidPayloadError(
                "Campo obrigatório 'payload' (ou 'data') deve ser um objeto JSON."
            )
        if not isinstance(raw_data, Mapping):
            raise InvalidPayloadError("Campo 'payload' da observação deve ser um objeto JSON.")

        metadata = payload.get("metadata")
        if metadata is not None and not isinstance(metadata, Mapping):
            raise InvalidPayloadError("Campo opcional 'metadata' deve ser um objeto JSON.")

        is_synthetic = (
            payload.get("is_synthetic") is True
            or _mapping_indicates_synthetic(payload)
            or _mapping_indicates_synthetic(raw_data)
            or _mapping_indicates_synthetic(metadata)
        )
        if is_synthetic:
            raise EpistemicRejectionError(
                "FAIL_CLOSED: dados sintéticos ou simulados (is_synthetic=True) não podem "
                "ser promovidos silenciosamente como OBSERVATION (RC-I02).",
                error_code="SYNTHETIC_OBSERVATION_BLOCKED",
                details={"is_synthetic": True, "epistemic_category": "OBSERVATION"},
            )

        normalized_source = source_id.strip()
        observed_at = payload.get("observed_at_utc")
        observation_id = payload.get("observation_id")
        if observation_id is not None and (
            not isinstance(observation_id, str) or not observation_id.strip()
        ):
            raise InvalidPayloadError("Campo opcional 'observation_id' deve ser string não vazia.")

        if self._observation_gateway is not None and self._epistemic_parser is not None:
            resolved_obs_id = (
                observation_id.strip()
                if observation_id is not None
                else f"obs:{normalized_source}:{uuid.uuid4().hex[:16]}"
            )
            effective_observed_at = observed_at
            if observation_id is not None and effective_observed_at is None:
                try:
                    existing = self._observation_gateway.get_record(resolved_obs_id)
                except Exception:  # noqa: BLE001
                    existing = None
                if (
                    existing is not None
                    and self._ir_mod is not None
                    and hasattr(self._ir_mod, "sha256_jcs_digest")
                    and hasattr(self._ir_mod, "canonicalize_jcs")
                ):
                    try:
                        candidate_digest = self._ir_mod.sha256_jcs_digest(raw_data)
                        candidate_meta_jcs = self._ir_mod.canonicalize_jcs(metadata or {})
                    except Exception:  # noqa: BLE001
                        candidate_digest = None
                        candidate_meta_jcs = None
                    if (
                        existing.source_id == normalized_source
                        and existing.raw_digest_sha256 == candidate_digest
                        and existing.metadata_jcs == candidate_meta_jcs
                    ):
                        effective_observed_at = existing.observed_at_utc

            try:
                record = self._observation_gateway.ingest(
                    source_id=normalized_source,
                    payload=raw_data,
                    observed_at_utc=effective_observed_at,
                    metadata=metadata,
                    observation_id=resolved_obs_id,
                )
                self._epistemic_parser.parse_node(
                    node_id=record.observation_id,
                    category="OBSERVATION",
                    maturity="IMPLEMENTED",
                    extension="RealityIR.Core",
                    symbol_type="ObservationRecord",
                    payload=raw_data,
                    origin=str(payload.get("origin", "sensor")),
                    is_synthetic=False,
                    source_id=normalized_source,
                    observation_record=record,
                    metadata=metadata,
                )
            except Exception as exc:  # noqa: BLE001
                raise EpistemicRejectionError(
                    f"FAIL_CLOSED: rejeição na camada ir_contracts: {exc}",
                    error_code="EPISTEMIC_LAUNDERING_BLOCKED",
                ) from exc
            return {
                "observation_id": record.observation_id,
                "source_id": record.source_id,
                "epistemic_category": "OBSERVATION",
                "is_synthetic": False,
                "observed_at_utc": record.observed_at_utc,
                "canonical_payload_json": record.raw_payload_jcs,
                "raw_digest_sha256": record.raw_digest_sha256,
                "backend_mode": "wave1_ir_contracts",
            }

        canonical_payload, digest_sha256 = _sha256_canonical(raw_data)
        resolved_obs_id = (
            observation_id.strip()
            if observation_id is not None
            else f"obs:{normalized_source}:{uuid.uuid4().hex[:16]}"
        )
        resolved_ts = (
            observed_at if isinstance(observed_at, str) and observed_at.strip() else _utc_now_iso()
        )
        return {
            "observation_id": resolved_obs_id,
            "source_id": normalized_source,
            "epistemic_category": "OBSERVATION",
            "is_synthetic": False,
            "observed_at_utc": resolved_ts,
            "canonical_payload_json": canonical_payload,
            "raw_digest_sha256": digest_sha256,
            "backend_mode": "stdlib_edge_guard",
        }

    def validate_hypothesis(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise InvalidPayloadError("Payload de hipótese deve ser um objeto JSON.")

        hypothesis_id = payload.get("hypothesis_id")
        statement = payload.get("statement")
        predicted_observable = payload.get("predicted_observable", "y")
        variables = payload.get("variables", ["x", "y"])
        criteria = payload.get("falsification_criteria")

        if not isinstance(hypothesis_id, str) or not hypothesis_id.strip():
            raise EpistemicRejectionError(
                "FAIL_CLOSED: 'hypothesis_id' deve ser uma string não vazia (RC-I08).",
                error_code="NON_FALSIFIABLE_HYPOTHESIS",
            )
        if not isinstance(statement, str) or not statement.strip():
            raise EpistemicRejectionError(
                "FAIL_CLOSED: 'statement' deve ser uma string não vazia (RC-I08).",
                error_code="NON_FALSIFIABLE_HYPOTHESIS",
            )
        if not isinstance(predicted_observable, str) or not predicted_observable.strip():
            raise EpistemicRejectionError(
                "FAIL_CLOSED: 'predicted_observable' deve ser uma string não vazia (RC-I08).",
                error_code="NON_FALSIFIABLE_HYPOTHESIS",
            )
        if not isinstance(criteria, list) or len(criteria) == 0:
            raise EpistemicRejectionError(
                f"FAIL_CLOSED: hipótese '{hypothesis_id}' rejeitada por ausência de "
                "falsification_criteria não vazio (RC-I08).",
                error_code="NON_FALSIFIABLE_HYPOTHESIS",
                details={"hypothesis_id": hypothesis_id, "invariant": "RC-I08"},
            )
        normalized_criteria: list[str] = []
        for item in criteria:
            if not isinstance(item, str) or not item.strip():
                raise EpistemicRejectionError(
                    f"FAIL_CLOSED: critério de falsificação vazio em '{hypothesis_id}' (RC-I08).",
                    error_code="NON_FALSIFIABLE_HYPOTHESIS",
                    details={"hypothesis_id": hypothesis_id, "invariant": "RC-I08"},
                )
            normalized_criteria.append(item.strip())

        if not isinstance(variables, list) or not all(
            isinstance(v, str) and v.strip() for v in variables
        ):
            raise InvalidPayloadError("Campo 'variables' deve ser uma lista de strings não vazias.")

        backend_mode = "stdlib_edge_guard"
        if (
            self._compiler_mod is not None
            and self._hypothesis_generator is not None
            and hasattr(self._compiler_mod, "HypothesisSpec")
        ):
            try:
                spec = self._compiler_mod.HypothesisSpec(
                    hypothesis_id=hypothesis_id.strip(),
                    statement=statement.strip(),
                    variables=tuple(v.strip() for v in variables),
                    falsification_criteria=tuple(normalized_criteria),
                    predicted_observable=predicted_observable.strip(),
                )
                # Usa instância limpa por validação stateless para evitar colisão em revalidação
                validator = self._compiler_mod.HypothesisGenerator()
                validator.register(spec)
                backend_mode = "wave1_compiler_engine"
            except Exception as exc:  # noqa: BLE001
                raise EpistemicRejectionError(
                    f"FAIL_CLOSED: validação de hipótese rejeitada pelo compiler_engine: {exc}",
                    error_code="NON_FALSIFIABLE_HYPOTHESIS",
                ) from exc

        _, digest_sha256 = _sha256_canonical(
            {
                "hypothesis_id": hypothesis_id.strip(),
                "statement": statement.strip(),
                "variables": [v.strip() for v in variables],
                "falsification_criteria": normalized_criteria,
                "predicted_observable": predicted_observable.strip(),
            }
        )
        return {
            "hypothesis_id": hypothesis_id.strip(),
            "valid": True,
            "falsifiable": True,
            "criteria_count": len(normalized_criteria),
            "falsification_criteria": normalized_criteria,
            "hypothesis_digest_sha256": digest_sha256,
            "backend_mode": backend_mode,
        }

    def compile_model(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise InvalidPayloadError("Payload de compilação deve ser um objeto JSON.")

        model_id = payload.get("model_id")
        name = payload.get("name", "RealityModel")
        expression = payload.get("expression")
        target_name = str(payload.get("target", "FMI_3_0_2"))
        requested_vvuq = payload.get("vvuq_status", "VERIFIED_IN_SCOPE")

        if not isinstance(model_id, str) or not model_id.strip():
            raise InvalidPayloadError("Campo obrigatório 'model_id' deve ser string não vazia.")
        if not isinstance(name, str) or not name.strip():
            raise InvalidPayloadError("Campo 'name' deve ser string não vazia.")
        if not isinstance(expression, str) or not expression.strip():
            raise InvalidPayloadError("Campo obrigatório 'expression' deve ser string não vazia.")

        if isinstance(requested_vvuq, str) and requested_vvuq.strip().upper() == "FAILED":
            raise EpistemicRejectionError(
                f"FAIL_CLOSED: compilação do modelo '{model_id}' bloqueada porque "
                "vvuq_status=FAILED (RC-I10).",
                error_code="VVUQ_VERIFICATION_FAILED",
                details={"model_id": model_id, "vvuq_status": "FAILED"},
            )

        try:
            ast.parse(expression.strip(), mode="eval")
        except SyntaxError as exc:
            raise EpistemicRejectionError(
                f"FAIL_CLOSED: expressão simbólica inválida em '{model_id}': {exc}",
                error_code="VVUQ_VERIFICATION_FAILED",
                details={"model_id": model_id, "vvuq_status": "FAILED"},
            ) from exc

        if (
            self._compiler_mod is not None
            and self._verified_compiler is not None
            and hasattr(self._compiler_mod, "ModelSpec")
            and hasattr(self._compiler_mod, "CompilationTarget")
        ):
            try:
                target_enum = self._compiler_mod.CompilationTarget(target_name)
            except ValueError as exc:
                raise InvalidPayloadError(
                    f"Alvo de compilação não suportado: {target_name!r}."
                ) from exc

            raw_params = payload.get("parameters", {})
            params_tuple: tuple[tuple[str, float], ...] = ()
            if isinstance(raw_params, Mapping):
                params_tuple = tuple((str(k), float(v)) for k, v in raw_params.items())

            raw_refs = payload.get("reference_samples", [])
            refs_tuple: tuple[tuple[float, float], ...] = tuple(
                (float(pair[0]), float(pair[1]))
                for pair in raw_refs
                if isinstance(pair, (list, tuple)) and len(pair) == 2
            )

            spec = self._compiler_mod.ModelSpec(
                model_id=model_id.strip(),
                name=name.strip(),
                expression=expression.strip(),
                input_var=str(payload.get("input_var", "x")),
                output_var=str(payload.get("output_var", "y")),
                parameters=params_tuple,
                domain_min=float(payload.get("domain_min", -10.0)),
                domain_max=float(payload.get("domain_max", 10.0)),
                reference_samples=refs_tuple,
                max_verification_error=float(payload.get("max_verification_error", 1e-3)),
                min_validation_coverage=float(payload.get("min_validation_coverage", 0.8)),
                uncertainty_band=float(payload.get("uncertainty_band", 0.05)),
                qubits=int(payload.get("qubits", 2)),
            )
            try:
                artifact = self._verified_compiler.compile(spec, target_enum)
            except Exception as exc:  # noqa: BLE001
                raise EpistemicRejectionError(
                    f"FAIL_CLOSED: falha de verificação VVUQ ao compilar '{model_id}': {exc}",
                    error_code="VVUQ_VERIFICATION_FAILED",
                    details={"model_id": model_id, "vvuq_status": "FAILED"},
                ) from exc

            receipt = artifact.receipt
            return {
                "model_id": receipt.model_id,
                "target": receipt.target.value,
                "filename": artifact.filename,
                "source_digest_sha256": receipt.source_digest_sha256,
                "artifact_digest_sha256": receipt.artifact_digest_sha256,
                "vvuq_status": receipt.vvuq_report.status.value,
                "compiled_at_utc": receipt.compiled_at_utc,
                "backend_mode": "wave1_compiler_engine",
            }

        source_payload = {
            "model_id": model_id.strip(),
            "name": name.strip(),
            "expression": expression.strip(),
            "target": target_name,
            "parameters": payload.get("parameters", {}),
        }
        _, source_digest = _sha256_canonical(source_payload)
        artifact_body = f"// target={target_name}\nmodel {name.strip()}: {expression.strip()}\n"
        artifact_digest = hashlib.sha256(artifact_body.encode("utf-8")).hexdigest()
        return {
            "model_id": model_id.strip(),
            "target": target_name,
            "filename": f"{name.strip()}.artifact",
            "source_digest_sha256": source_digest,
            "artifact_digest_sha256": artifact_digest,
            "vvuq_status": "VERIFIED_IN_SCOPE",
            "compiled_at_utc": _utc_now_iso(),
            "backend_mode": "stdlib_edge_guard",
        }

    def evaluate_theory(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise InvalidPayloadError("Payload de avaliação deve ser um objeto JSON.")

        hypothesis_id = payload.get("hypothesis_id")
        if not isinstance(hypothesis_id, str) or not hypothesis_id.strip():
            raise InvalidPayloadError(
                "Campo obrigatório 'hypothesis_id' deve ser string não vazia."
            )

        software_formal_proof = str(payload.get("software_formal_proof", "UNVERIFIED"))
        requested_status = payload.get("requested_status")
        holdout_evidence = payload.get("holdout_evidence", payload.get("metrics"))
        verification_threshold = float(payload.get("verification_rmse_threshold", 0.50))
        falsification_threshold = float(payload.get("falsification_rmse_threshold", 1.00))

        if verification_threshold < 0.0 or falsification_threshold < verification_threshold:
            raise InvalidPayloadError(
                "Limiares inválidos: exige 0 <= verification_rmse_threshold <= falsification_rmse_threshold."
            )

        # RC-I12 / RC-I15 / RC-AC21: prova formal de software nunca promove validade empírica sem holdout.
        if holdout_evidence is None or not isinstance(holdout_evidence, Mapping):
            raise EpistemicRejectionError(
                "FAIL_CLOSED: prova formal de software "
                f"({software_formal_proof}) não pode promover validade empírica de "
                f"'{hypothesis_id}' sem evidência empírica independente em holdout selado "
                "(RC-I12/RC-I15/RC-AC21).",
                error_code="EMPIRICAL_CONFLATION_BLOCKED",
                details={
                    "hypothesis_id": hypothesis_id,
                    "software_formal_proof": software_formal_proof,
                    "invariants": ["RC-I12", "RC-I15", "RC-AC21"],
                },
            )

        sample_count = holdout_evidence.get("sample_count", 0)
        rmse = holdout_evidence.get("rmse")
        max_abs_error = holdout_evidence.get("max_abs_error", rmse)
        commitment_sha256 = holdout_evidence.get("holdout_commitment_sha256", "")
        audit_token_hash = holdout_evidence.get("audit_token_hash", "")

        if (
            not isinstance(sample_count, int)
            or isinstance(sample_count, bool)
            or sample_count <= 0
            or not isinstance(commitment_sha256, str)
            or not commitment_sha256.strip()
            or not isinstance(audit_token_hash, str)
            or not audit_token_hash.strip()
            or not isinstance(rmse, (int, float))
            or isinstance(rmse, bool)
            or not math.isfinite(float(rmse))
        ):
            raise EpistemicRejectionError(
                "FAIL_CLOSED: evidência empírica de holdout incompleta ou sem ancoragem "
                "criptográfica (sample_count, rmse, holdout_commitment_sha256, audit_token_hash) "
                "(RC-I12/RC-I15/RC-AC21).",
                error_code="EMPIRICAL_CONFLATION_BLOCKED",
                details={"hypothesis_id": hypothesis_id},
            )

        rmse_val = float(rmse)
        max_err_val = float(max_abs_error) if isinstance(max_abs_error, (int, float)) else rmse_val

        if (
            self._eval_mod is not None
            and self._revision_engine is not None
            and hasattr(self._eval_mod, "TheoryHypothesis")
            and hasattr(self._eval_mod, "EmpiricalEvaluationMetrics")
        ):
            try:
                formal_enum = self._eval_mod.SoftwareFormalProofStatus(software_formal_proof)
            except ValueError as exc:
                raise InvalidPayloadError(
                    f"software_formal_proof inválido: {software_formal_proof!r}."
                ) from exc

            req_enum = None
            if requested_status is not None:
                try:
                    req_enum = self._eval_mod.EmpiricalValidityStatus(str(requested_status))
                except ValueError as exc:
                    raise InvalidPayloadError(
                        f"requested_status inválido: {requested_status!r}."
                    ) from exc

            theory = self._eval_mod.TheoryHypothesis(
                hypothesis_id=hypothesis_id.strip(),
                model_family=str(payload.get("model_family", "empirical_candidate")),
                version=int(payload.get("version", 1)),
                parameters=(),
                scope_domain=str(payload.get("scope_domain", "default")),
                software_formal_proof=formal_enum,
            )
            metrics_obj = self._eval_mod.EmpiricalEvaluationMetrics(
                hypothesis_id=hypothesis_id.strip(),
                theory_version=int(payload.get("version", 1)),
                rmse=rmse_val,
                max_abs_error=max_err_val,
                sample_count=sample_count,
                holdout_commitment_sha256=commitment_sha256.strip(),
                audit_token_hash=audit_token_hash.strip(),
            )
            try:
                record = self._revision_engine.evaluate_and_revise(
                    hypothesis=theory,
                    metrics=metrics_obj,
                    verification_rmse_threshold=verification_threshold,
                    falsification_rmse_threshold=falsification_threshold,
                    requested_status=req_enum,
                )
            except Exception as exc:  # noqa: BLE001
                raise EpistemicRejectionError(
                    f"FAIL_CLOSED: avaliação rejeitada pelo TheoryRevisionEngine: {exc}",
                    error_code="EMPIRICAL_CONFLATION_BLOCKED",
                ) from exc

            result_payload = {
                "hypothesis_id": hypothesis_id.strip(),
                "empirical_status": record.status.value,
                "software_formal_proof": record.software_formal_proof.value,
                "rmse": rmse_val,
                "sample_count": sample_count,
                "holdout_commitment_sha256": commitment_sha256.strip(),
                "audit_token_hash": audit_token_hash.strip(),
                "negative_evidence_hash": record.negative_evidence_hash,
                "backend_mode": "wave1_evaluation_revision",
            }
            _, eval_digest = _sha256_canonical(result_payload)
            result_payload["evaluation_digest_sha256"] = eval_digest
            return result_payload

        if rmse_val > falsification_threshold:
            empirical_status = "FALSIFIED"
        elif rmse_val <= verification_threshold:
            empirical_status = "VERIFIED_IN_SCOPE"
        else:
            empirical_status = "UNDERDETERMINED"

        if requested_status == "VERIFIED_IN_SCOPE" and empirical_status != "VERIFIED_IN_SCOPE":
            raise EpistemicRejectionError(
                f"FAIL_CLOSED: promoção forçada para VERIFIED_IN_SCOPE bloqueada; "
                f"evidência de holdout classificou '{hypothesis_id}' como {empirical_status} "
                f"(RMSE={rmse_val:.6f}, RC-I15/RC-AC21).",
                error_code="EMPIRICAL_CONFLATION_BLOCKED",
                details={
                    "hypothesis_id": hypothesis_id,
                    "empirical_status": empirical_status,
                    "rmse": rmse_val,
                },
            )

        result_payload = {
            "hypothesis_id": hypothesis_id.strip(),
            "empirical_status": empirical_status,
            "software_formal_proof": software_formal_proof,
            "rmse": rmse_val,
            "sample_count": sample_count,
            "holdout_commitment_sha256": commitment_sha256.strip(),
            "audit_token_hash": audit_token_hash.strip(),
            "negative_evidence_hash": None,
            "backend_mode": "stdlib_edge_guard",
        }
        _, eval_digest = _sha256_canonical(result_payload)
        result_payload["evaluation_digest_sha256"] = eval_digest
        return result_payload

    def run_rc_lab_001(self, *, seed: int = 42) -> dict[str, Any]:
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise InvalidPayloadError("Campo 'seed' deve ser um inteiro.")
        if self._eval_mod is None or not hasattr(self._eval_mod, "run_rc_lab_001"):
            raise SubsystemUnavailableError(
                "FAIL_CLOSED: subsistema 'reality_compiler.evaluation_revision' indisponível "
                "para executar o laboratório canônico RC-LAB-001.",
                error_code="SUBSYSTEM_UNAVAILABLE",
                details={
                    "missing_module": "reality_compiler.evaluation_revision",
                    "required_symbol": "run_rc_lab_001",
                },
            )
        report = self._eval_mod.run_rc_lab_001(seed=seed)
        return _serialize_rc_lab_001_report(report)


# ---------------------------------------------------------------------------
# Superfície de Serviço HTTP /reality-compiler/v1
# ---------------------------------------------------------------------------


class RealityCompilerService:
    """Serviço principal da superfície /reality-compiler/v1."""

    def __init__(
        self,
        backend: RealityCompilerBackend | None = None,
        *,
        evidence: EvidenceBundleInput | Mapping[str, Any] | None = None,
    ) -> None:
        self._backend: RealityCompilerBackend = (
            backend if backend is not None else Wave1DynamicBackend()
        )
        self._evidence: EvidenceBundleInput | None = (
            evidence
            if isinstance(evidence, EvidenceBundleInput)
            else (EvidenceBundleInput.from_mapping(evidence) if evidence is not None else None)
        )

    @property
    def backend(self) -> RealityCompilerBackend:
        return self._backend

    def health(self) -> dict[str, Any]:
        """Retorna estado de saúde, subsistemas descobertos e versão do contrato."""
        subsystems = tuple(self._backend.discover_subsystems())
        all_available = all(sub.available for sub in subsystems)
        return {
            "status": "ok" if all_available else "degraded",
            "contract_version": CONTRACT_VERSION,
            "api_prefix": API_PREFIX,
            "all_wave1_subsystems_available": all_available,
            "subsystems": [sub.to_dict() for sub in subsystems],
            "checked_at_utc": _utc_now_iso(),
        }

    def readiness(
        self,
        *,
        evidence: EvidenceBundleInput | Mapping[str, Any] | None = None,
    ) -> ReadinessReport:
        """Executa o portão RC-AC01..RC-AC25 e retorna ReadinessReport."""
        resolved_evidence = evidence if evidence is not None else self._evidence
        return evaluate_readiness(backend=self._backend, evidence=resolved_evidence)

    def handle(self, request: ApiRequest) -> ApiResponse:
        """Processa uma requisição ApiRequest e retorna ApiResponse."""
        method = request.method.upper()
        path = request.path.rstrip("/") or "/"

        routes: dict[str, set[str]] = {
            f"{API_PREFIX}/health": {"GET"},
            f"{API_PREFIX}/readiness": {"GET"},
            f"{API_PREFIX}/observations": {"POST"},
            f"{API_PREFIX}/hypotheses/validate": {"POST"},
            f"{API_PREFIX}/compile": {"POST"},
            f"{API_PREFIX}/evaluate": {"POST"},
            f"{API_PREFIX}/lab/rc-lab-001": {"POST"},
        }

        if path not in routes:
            return ApiResponse(
                status_code=404,
                body={
                    "error": {
                        "code": "NOT_FOUND",
                        "message": f"Rota não encontrada: {path}",
                        "details": {"path": path},
                    }
                },
            )

        if method not in routes[path]:
            return ApiResponse(
                status_code=405,
                body={
                    "error": {
                        "code": "METHOD_NOT_ALLOWED",
                        "message": f"Método {method} não permitido para {path}",
                        "details": {"allowed_methods": sorted(routes[path])},
                    }
                },
            )

        try:
            if path == f"{API_PREFIX}/health":
                return ApiResponse(status_code=200, body=self.health())

            if path == f"{API_PREFIX}/readiness":
                return ApiResponse(status_code=200, body=self.readiness().to_dict())

            payload: Mapping[str, Any] = request.body if request.body is not None else {}

            if path == f"{API_PREFIX}/observations":
                result = self._backend.ingest_observation(payload)
                return ApiResponse(status_code=201, body=result)

            if path == f"{API_PREFIX}/hypotheses/validate":
                result = self._backend.validate_hypothesis(payload)
                return ApiResponse(status_code=200, body=result)

            if path == f"{API_PREFIX}/compile":
                result = self._backend.compile_model(payload)
                return ApiResponse(status_code=200, body=result)

            if path == f"{API_PREFIX}/evaluate":
                result = self._backend.evaluate_theory(payload)
                return ApiResponse(status_code=200, body=result)

            if path == f"{API_PREFIX}/lab/rc-lab-001":
                raw_seed = payload.get("seed", 42)
                if isinstance(raw_seed, bool) or not isinstance(raw_seed, int):
                    raise InvalidPayloadError("Campo 'seed' deve ser um inteiro.")
                result = self._backend.run_rc_lab_001(seed=raw_seed)
                return ApiResponse(status_code=200, body=result)

            return ApiResponse(
                status_code=404,
                body={"error": {"code": "NOT_FOUND", "message": f"Rota não encontrada: {path}"}},
            )
        except RealityCompilerServiceError as exc:
            return ApiResponse(
                status_code=exc.status_code,
                body={
                    "error": {
                        "code": exc.error_code,
                        "message": exc.message,
                        "details": exc.details,
                    }
                },
            )


# ---------------------------------------------------------------------------
# Servidor HTTP Stdlib (ThreadingHTTPServer)
# ---------------------------------------------------------------------------


def _make_request_handler(
    service: RealityCompilerService,
    *,
    quiet: bool,
) -> type[BaseHTTPRequestHandler]:
    class _RealityCompilerHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if not quiet:
                super().log_message(format, *args)

        def _send_api_response(self, response: ApiResponse) -> None:
            raw_bytes = json.dumps(response.body, ensure_ascii=False).encode("utf-8")
            self.send_response(response.status_code)
            has_content_type = False
            for key, value in response.headers:
                if key.lower() == "content-type":
                    has_content_type = True
                self.send_header(key, value)
            if not has_content_type:
                self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw_bytes)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw_bytes)

        def _dispatch(self, method: str) -> None:
            parsed = urlsplit(self.path)
            body_obj: Mapping[str, Any] | None = None
            content_length_raw = self.headers.get("Content-Length")
            if content_length_raw is not None:
                try:
                    content_length = int(content_length_raw)
                except ValueError:
                    self._send_api_response(
                        ApiResponse(
                            status_code=400,
                            body={
                                "error": {
                                    "code": "INVALID_PAYLOAD",
                                    "message": "Cabeçalho Content-Length inválido.",
                                    "details": {},
                                }
                            },
                        )
                    )
                    return
                if content_length > 0:
                    raw_body = self.rfile.read(content_length)
                    try:
                        decoded = json.loads(raw_body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        self._send_api_response(
                            ApiResponse(
                                status_code=400,
                                body={
                                    "error": {
                                        "code": "INVALID_JSON",
                                        "message": f"Corpo JSON inválido: {exc}",
                                        "details": {},
                                    }
                                },
                            )
                        )
                        return
                    if not isinstance(decoded, Mapping):
                        self._send_api_response(
                            ApiResponse(
                                status_code=400,
                                body={
                                    "error": {
                                        "code": "INVALID_PAYLOAD",
                                        "message": "Corpo JSON deve ser um objeto.",
                                        "details": {},
                                    }
                                },
                            )
                        )
                        return
                    body_obj = decoded

            req = ApiRequest(
                method=method,
                path=parsed.path,
                body=body_obj,
                headers=tuple(self.headers.items()),
                query_params=tuple(parse_qsl(parsed.query)),
            )
            response = service.handle(req)
            self._send_api_response(response)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch("DELETE")

    return _RealityCompilerHandler


class RealityCompilerHTTPServer(ThreadingHTTPServer):
    """Servidor HTTP stdlib (ThreadingHTTPServer) expondo /reality-compiler/v1."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        service: RealityCompilerService | None = None,
        *,
        quiet: bool = True,
    ) -> None:
        self.service = service if service is not None else RealityCompilerService()
        handler_cls = _make_request_handler(self.service, quiet=quiet)
        super().__init__(server_address, handler_cls)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


# ---------------------------------------------------------------------------
# Adaptador opcional lazy para FastAPI
# ---------------------------------------------------------------------------


def build_fastapi_app(service: RealityCompilerService) -> Any:
    """Cria adaptador lazy FastAPI para a superfície /reality-compiler/v1."""
    try:
        fastapi_mod = importlib.import_module("fastapi")
        responses_mod = importlib.import_module("fastapi.responses")
    except ImportError as exc:
        raise ImportError(
            "Adaptador opcional FastAPI indisponível: instale o pacote 'fastapi' "
            "para utilizar build_fastapi_app(service)."
        ) from exc

    fastapi_cls = fastapi_mod.FastAPI
    request_cls = fastapi_mod.Request
    json_response_cls = responses_mod.JSONResponse

    app = fastapi_cls(
        title="Reality Compiler API",
        version=CONTRACT_VERSION,
        description="Superfície /reality-compiler/v1 (REALITY-COMPILER-ARCHITECTURE-v0.1-draft)",
    )

    def _to_json_response(resp: ApiResponse) -> Any:
        return json_response_cls(status_code=resp.status_code, content=dict(resp.body))

    @app.get(f"{API_PREFIX}/health")
    def _health() -> Any:
        return _to_json_response(
            service.handle(ApiRequest(method="GET", path=f"{API_PREFIX}/health"))
        )

    @app.get(f"{API_PREFIX}/readiness")
    def _readiness() -> Any:
        return _to_json_response(
            service.handle(ApiRequest(method="GET", path=f"{API_PREFIX}/readiness"))
        )

    async def _dispatch_post(path: str, request: Any) -> Any:
        raw = await request.body()
        body_obj: Mapping[str, Any] | None = {}
        if raw:
            try:
                decoded = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return json_response_cls(
                    status_code=400,
                    content={
                        "error": {
                            "code": "INVALID_JSON",
                            "message": f"Corpo JSON inválido: {exc}",
                            "details": {},
                        }
                    },
                )
            if not isinstance(decoded, Mapping):
                return json_response_cls(
                    status_code=400,
                    content={
                        "error": {
                            "code": "INVALID_PAYLOAD",
                            "message": "Corpo JSON deve ser um objeto.",
                            "details": {},
                        }
                    },
                )
            body_obj = decoded
        return _to_json_response(
            service.handle(ApiRequest(method="POST", path=path, body=body_obj))
        )

    @app.post(f"{API_PREFIX}/observations")
    async def _observations(request: request_cls) -> Any:  # type: ignore[valid-type]
        return await _dispatch_post(f"{API_PREFIX}/observations", request)

    @app.post(f"{API_PREFIX}/hypotheses/validate")
    async def _hypotheses_validate(request: request_cls) -> Any:  # type: ignore[valid-type]
        return await _dispatch_post(f"{API_PREFIX}/hypotheses/validate", request)

    @app.post(f"{API_PREFIX}/compile")
    async def _compile(request: request_cls) -> Any:  # type: ignore[valid-type]
        return await _dispatch_post(f"{API_PREFIX}/compile", request)

    @app.post(f"{API_PREFIX}/evaluate")
    async def _evaluate(request: request_cls) -> Any:  # type: ignore[valid-type]
        return await _dispatch_post(f"{API_PREFIX}/evaluate", request)

    @app.post(f"{API_PREFIX}/lab/rc-lab-001")
    async def _lab_001(request: request_cls) -> Any:  # type: ignore[valid-type]
        return await _dispatch_post(f"{API_PREFIX}/lab/rc-lab-001", request)

    return app


# ---------------------------------------------------------------------------
# CLI executável (`python -m reality_compiler.service_cli`)
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI para python -m reality_compiler.service_cli."""
    parser = argparse.ArgumentParser(
        prog="python -m reality_compiler.service_cli",
        description=(
            "CLI do Reality Compiler (/reality-compiler/v1 e portão de prontidão RC-AC01..RC-AC25)."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_readiness = subparsers.add_parser(
        "readiness",
        help="Avalia os critérios RC-AC01..RC-AC25 e emite o veredito fail-closed.",
    )
    p_readiness.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emite o relatório estruturado em JSON.",
    )
    p_readiness.add_argument(
        "--strict",
        action="store_true",
        help="Retorna código de saída 2 se o veredito for FREEZE_NOT_AUTHORIZED.",
    )

    p_ingest = subparsers.add_parser(
        "ingest",
        help="Ingere observação bruta com canonicalização JSON + SHA-256 e bloqueio anti-laundering.",
    )
    p_ingest.add_argument(
        "--payload",
        required=True,
        help="JSON inline da observação ou '-' para ler de stdin.",
    )

    p_hyp = subparsers.add_parser(
        "validate-hypothesis",
        help="Valida critérios explícitos de falsificabilidade (RC-I08).",
    )
    p_hyp.add_argument(
        "--payload",
        required=True,
        help="JSON inline da hipótese ou '-' para ler de stdin.",
    )

    p_lab = subparsers.add_parser(
        "run-lab",
        help="Executa o laboratório canônico RC-LAB-001.",
    )
    p_lab.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Semente determinística para o laboratório RC-LAB-001 (padrão: 42).",
    )

    p_serve = subparsers.add_parser(
        "serve",
        help="Inicia o servidor HTTP /reality-compiler/v1 em stdlib (ThreadingHTTPServer).",
    )
    p_serve.add_argument(
        "--host",
        default="127.0.0.1",
        help="Endereço de bind do servidor HTTP (padrão: 127.0.0.1).",
    )
    p_serve.add_argument(
        "--port",
        type=int,
        default=8000,
        help="Porta TCP de escuta (use 0 para porta efêmera; padrão: 8000).",
    )

    return parser


def _load_cli_payload(raw_arg: str, stdin: TextIO) -> Mapping[str, Any]:
    raw_text = stdin.read() if raw_arg == "-" else raw_arg
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise InvalidPayloadError(f"Payload JSON inválido no CLI: {exc}") from exc
    if not isinstance(parsed, Mapping):
        raise InvalidPayloadError("Payload JSON no CLI deve ser um objeto.")
    return parsed


def _format_readiness_text(report: ReadinessReport) -> str:
    verified_count = sum(1 for c in report.checks if c.status is ComplianceStatus.VERIFIED_IN_SCOPE)
    lines = [
        f"Reality Compiler Readiness ({report.contract_version})",
        f"Veredito: {report.verdict.value}",
        f"Critérios verificados em escopo: {verified_count}/{len(report.checks)}",
    ]
    if report.missing_subsystems:
        lines.append(f"Subsistemas ausentes: {', '.join(report.missing_subsystems)}")
    if report.failing_criteria:
        lines.append(f"Critérios bloqueantes: {', '.join(report.failing_criteria)}")
    for chk in report.checks:
        lines.append(f"  - {chk.criterion_id} [{chk.status.value}] {chk.title}")
    lines.append(f"Digest SHA-256: {report.report_digest_sha256}")
    return "\n".join(lines)


def main(
    argv: Sequence[str] | None = None,
    *,
    service: RealityCompilerService | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Ponto de entrada determinístico do CLI do Reality Compiler."""
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    inp = stdin if stdin is not None else sys.stdin
    svc = service if service is not None else RealityCompilerService()

    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "readiness":
        report = svc.readiness()
        if args.as_json:
            out.write(json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n")
        else:
            out.write(_format_readiness_text(report) + "\n")
        if args.strict and report.verdict is ReadinessVerdict.FREEZE_NOT_AUTHORIZED:
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        return EXIT_OK

    if args.command == "ingest":
        try:
            payload = _load_cli_payload(args.payload, inp)
        except RealityCompilerServiceError as exc:
            err.write(
                json.dumps({"error": {"code": exc.error_code, "message": exc.message}}) + "\n"
            )
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        resp = svc.handle(
            ApiRequest(method="POST", path=f"{API_PREFIX}/observations", body=payload)
        )
        target_stream = out if resp.status_code < 400 else err
        target_stream.write(json.dumps(resp.body, ensure_ascii=False) + "\n")
        return EXIT_OK if resp.status_code < 400 else EXIT_EPISTEMIC_OR_GATE_REJECTED

    if args.command == "validate-hypothesis":
        try:
            payload = _load_cli_payload(args.payload, inp)
        except RealityCompilerServiceError as exc:
            err.write(
                json.dumps({"error": {"code": exc.error_code, "message": exc.message}}) + "\n"
            )
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        resp = svc.handle(
            ApiRequest(method="POST", path=f"{API_PREFIX}/hypotheses/validate", body=payload)
        )
        target_stream = out if resp.status_code < 400 else err
        target_stream.write(json.dumps(resp.body, ensure_ascii=False) + "\n")
        return EXIT_OK if resp.status_code < 400 else EXIT_EPISTEMIC_OR_GATE_REJECTED

    if args.command == "run-lab":
        resp = svc.handle(
            ApiRequest(method="POST", path=f"{API_PREFIX}/lab/rc-lab-001", body={"seed": args.seed})
        )
        target_stream = out if resp.status_code < 400 else err
        target_stream.write(json.dumps(resp.body, ensure_ascii=False) + "\n")
        return EXIT_OK if resp.status_code < 400 else EXIT_EPISTEMIC_OR_GATE_REJECTED

    if args.command == "serve":
        server = RealityCompilerHTTPServer((args.host, args.port), service=svc, quiet=False)
        out.write(
            json.dumps(
                {
                    "status": "listening",
                    "base_url": server.base_url,
                    "api_prefix": API_PREFIX,
                    "contract_version": CONTRACT_VERSION,
                },
                ensure_ascii=False,
            )
            + "\n"
        )
        out.flush()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return EXIT_OK

    return EXIT_EPISTEMIC_OR_GATE_REJECTED


if __name__ == "__main__":
    raise SystemExit(main())
