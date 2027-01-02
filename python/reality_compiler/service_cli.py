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
import re
import sys
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol, TextIO, runtime_checkable
from urllib.parse import parse_qsl, urlsplit

from reality_compiler.canonical_ids import (
    ACCEPTANCE_CRITERIA_IDS,
    ACCEPTANCE_CRITERIA_MANIFEST,
    CANONICAL_SPEC_DOCUMENT_ID,
    INVARIANT_IDS,
    TEST_IDS,
    canonical_test_ids_for_criterion,
    loads_strict_json_object,
)
from reality_compiler.ir_contracts import require_strict_non_zero_sha256

CONTRACT_VERSION: str = "v0.1-draft"
API_PREFIX: str = "/reality-compiler/v1"
GATE_EVIDENCE_SCHEMA_VERSION: str = "arkhe-reality-compiler-gate/v1"
DEFAULT_MAX_BODY_BYTES: int = 1 * 1024 * 1024
DEFAULT_MAX_REQUEST_BODY_BYTES: int = DEFAULT_MAX_BODY_BYTES

EXIT_OK: int = 0
EXIT_EPISTEMIC_OR_GATE_REJECTED: int = 2

_HEX64_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z", flags=re.ASCII)
_DIGEST_PREFIXES: tuple[str, ...] = ("sha256:", "blake3:", "0x")
_ALLOWED_RC_AC21_CLAIM_KEYS: frozenset[str] = frozenset(
    {
        "claim_id",
        "proof_kind",
        "claimed_validity",
        "provenance",
        "tau_status",
        "attestation_digest",
        "lesion_mode",
    }
)
_ALLOWED_EVIDENCE_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "test_executions",
        "rc_lab_001",
        "external_independent_review",
        "rc_ac21_claims",
        "bundle_digest_sha256",
    }
)
_ALLOWED_TEST_EXECUTION_KEYS: frozenset[str] = frozenset(
    {
        "test_id",
        "invariant_id",
        "positive_evidence",
        "negative_evidence",
        "evidence_digest_sha256",
        "passed",
        "notes",
    }
)
_ALLOWED_RC_LAB_001_KEYS: frozenset[str] = frozenset(
    {
        "lab_id",
        "seed",
        "linear_status",
        "quadratic_status",
        "report_sha256",
        "holdout_commitment_sha256",
    }
)
_ALLOWED_EXTERNAL_REVIEW_KEYS: frozenset[str] = frozenset(
    {
        "status",
        "reviewer_id",
        "generator_id",
        "artifact_digest",
        "signature",
        "summary",
    }
)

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

# Mapeamento de subsistema e símbolos requeridos para cada critério canônico RC-AC01..RC-AC25
# alinhado 1:1 com `ir_contracts.CANONICAL_ACCEPTANCE_CRITERIA_MANIFEST`
_CRITERION_SUBSYSTEM_BINDINGS: dict[str, tuple[str, tuple[str, ...]]] = {
    "RC-AC01": ("reality_compiler.ir_contracts", ("EpistemicParser",)),
    "RC-AC02": ("reality_compiler.ir_contracts", ("EpistemicParser",)),
    "RC-AC03": ("reality_compiler.ir_contracts", ("ObservationGateway",)),
    "RC-AC04": ("reality_compiler.ir_contracts", ("ObservationGateway", "EpistemicParser")),
    "RC-AC05": ("reality_compiler.ir_contracts", ("EpistemicParser",)),
    "RC-AC06": ("reality_compiler.ir_contracts", ("ObservationGateway",)),
    "RC-AC07": ("reality_compiler.compiler_engine", ("HypothesisGenerator",)),
    "RC-AC08": ("reality_compiler.compiler_engine", ("HypothesisGenerator",)),
    "RC-AC09": ("reality_compiler.compiler_engine", ("VerifiedCompiler",)),
    "RC-AC10": ("reality_compiler.compiler_engine", ("VerifiedCompiler",)),
    "RC-AC11": ("reality_compiler.compiler_engine", ("VerifiedCompiler",)),
    "RC-AC12": ("reality_compiler.compiler_engine", ("ExecutionEngine",)),
    "RC-AC13": (_SERVICE_SUBSYSTEM, ("RealityCompilerService", "discover_subsystems")),
    "RC-AC14": ("reality_compiler.evaluation_revision", ("TheoryRevisionEngine",)),
    "RC-AC15": ("reality_compiler.evaluation_revision", ("SealedHoldoutVault",)),
    "RC-AC16": ("reality_compiler.evaluation_revision", ("NegativeEvidenceLedger",)),
    "RC-AC17": ("reality_compiler.evaluation_revision", ("run_rc_lab_001",)),
    "RC-AC18": (_SERVICE_SUBSYSTEM, ("RealityCompilerService", "RealityCompilerHTTPServer")),
    "RC-AC19": ("reality_compiler.evaluation_revision", ("TheoryRevisionEngine",)),
    "RC-AC20": ("reality_compiler.compiler_engine", ("ExecutionEngine",)),
    "RC-AC21": ("reality_compiler.evaluation_revision", ("TheoryRevisionEngine",)),
    "RC-AC22": ("reality_compiler.ir_contracts", ("EpistemicParser",)),
    "RC-AC23": ("reality_compiler.evaluation_revision", ("TheoryRevisionEngine",)),
    "RC-AC24": ("reality_compiler.evaluation_revision", ("TheoryRevisionEngine",)),
    "RC-AC25": (
        "reality_compiler.evaluation_revision",
        ("NegativeEvidenceLedger", "TheoryRevisionEngine"),
    ),
}

# Catálogo normativo RC-AC01..RC-AC25 sincronizado 1:1 com canonical_ids.ACCEPTANCE_CRITERIA_MANIFEST
# e ir_contracts.CANONICAL_ACCEPTANCE_CRITERIA_MANIFEST: (id, título, subsistema, símbolos)
_COMPLIANCE_CRITERIA_SPECS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = tuple(
    (
        spec.criterion_id,
        spec.statement,
        _CRITERION_SUBSYSTEM_BINDINGS[spec.criterion_id][0],
        _CRITERION_SUBSYSTEM_BINDINGS[spec.criterion_id][1],
    )
    for spec in ACCEPTANCE_CRITERIA_MANIFEST
)

# Alinhamento 1:1 com rafael-arkhe/arkhe/scripts/check_reality_compiler_gate.py
_SUBSYSTEM_TO_WAVE1_MODULE: dict[str, str] = {
    "RC-M01": "reality_compiler.ir_contracts",
    "RC-M02": "reality_compiler.ir_contracts",
    "RC-M03": "reality_compiler.ir_contracts",
    "RC-M04": "reality_compiler.ir_contracts",
    "RC-M05": "reality_compiler.compiler_engine",
    "RC-M06": "reality_compiler.ir_contracts",
    "RC-M07": "reality_compiler.compiler_engine",
    "RC-M08": "reality_compiler.compiler_engine",
    "RC-M09": "reality_compiler.compiler_engine",
    "RC-M10": "reality_compiler.compiler_engine",
    "RC-M11": "reality_compiler.evaluation_revision",
    "RC-M12": "reality_compiler.evaluation_revision",
}

_INVARIANT_SPECS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("RC-I01", "RC-T001", ("RC-M01", "RC-M03", "RC-M06")),
    ("RC-I02", "RC-T002", ("RC-M04", "RC-M06", "RC-M10")),
    ("RC-I03", "RC-T003", ("RC-M07", "RC-M09", "RC-M11")),
    ("RC-I04", "RC-T004", ("RC-M01", "RC-M05", "RC-M12")),
    ("RC-I05", "RC-T005", ("RC-M02", "RC-M06", "RC-M11")),
    ("RC-I06", "RC-T006", ("RC-M08", "RC-M09")),
    ("RC-I07", "RC-T007", ("RC-M05", "RC-M11")),
    ("RC-I08", "RC-T008", ("RC-M05", "RC-M11")),
    ("RC-I09", "RC-T009", ("RC-M05", "RC-M11")),
    ("RC-I10", "RC-T010", ("RC-M11", "RC-M12")),
    ("RC-I11", "RC-T011", ("RC-M10",)),
    ("RC-I12", "RC-T012", ("RC-M12",)),
    ("RC-I13", "RC-T013", ("RC-M04", "RC-M06")),
    ("RC-I14", "RC-T014", ("RC-M08", "RC-M09")),
    ("RC-I15", "RC-T015", ("RC-M07", "RC-M11")),
    ("RC-I16", "RC-T016", ("RC-M09", "RC-M10")),
)

_INVARIANT_TO_TEST_ID: dict[str, str] = {inv_id: test_id for inv_id, test_id, _ in _INVARIANT_SPECS}

_CRITERION_TO_INVARIANTS: dict[str, tuple[str, ...]] = {
    "RC-AC01": ("RC-I01",),
    "RC-AC02": ("RC-I02", "RC-I15"),
    "RC-AC03": ("RC-I04",),
    "RC-AC04": ("RC-I05",),
    "RC-AC05": ("RC-I13",),
    "RC-AC06": ("RC-I03", "RC-I06"),
    "RC-AC07": ("RC-I01", "RC-I15"),
    "RC-AC08": ("RC-I07",),
    "RC-AC09": ("RC-I06",),
    "RC-AC10": ("RC-I06", "RC-I09"),
    "RC-AC11": ("RC-I14",),
    "RC-AC12": ("RC-I02", "RC-I11"),
    "RC-AC13": ("RC-I15", "RC-I16"),
    "RC-AC14": ("RC-I09",),
    "RC-AC15": ("RC-I08",),
    "RC-AC16": ("RC-I10",),
    "RC-AC17": ("RC-I04", "RC-I16"),
    "RC-AC18": ("RC-I16",),
    "RC-AC19": ("RC-I12",),
    "RC-AC20": ("RC-I11",),
    "RC-AC21": ("RC-I03", "RC-I15"),
    "RC-AC22": ("RC-I02", "RC-I13"),
    "RC-AC23": ("RC-I07", "RC-I15"),
    "RC-AC24": ("RC-I09", "RC-I12"),
    "RC-AC25": ("RC-I04", "RC-I10"),
}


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

    __test__ = False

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


def _validate_allowed_keys(
    obj: Mapping[str, Any],
    allowed_keys: frozenset[str],
    context: str,
) -> None:
    """Enforça schema fechado (`additionalProperties: false`) em modo fail-closed."""
    unknown_keys = sorted(str(key) for key in obj if key not in allowed_keys)
    if unknown_keys:
        raise InvalidPayloadError(
            f"FAIL_CLOSED: chaves desconhecidas proibidas em {context} (AACA/F0.1): "
            + ", ".join(unknown_keys)
        )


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
        """Constrói EvidenceBundleInput validando tipos e schema fechado de forma fail-closed."""
        if not isinstance(raw, Mapping):
            raise InvalidPayloadError("EvidenceBundleInput deve ser um objeto JSON.")
        _validate_allowed_keys(raw, _ALLOWED_EVIDENCE_BUNDLE_KEYS, "EvidenceBundleInput")

        raw_tests = raw.get("test_executions", ())
        parsed_tests: list[TestExecutionEvidence] = []
        if isinstance(raw_tests, Mapping):
            test_items: list[Mapping[str, Any]] = []
            for tid, entry in raw_tests.items():
                if not isinstance(entry, Mapping):
                    raise InvalidPayloadError(
                        f"Entrada de test_executions[{tid!r}] deve ser um objeto JSON."
                    )
                _validate_allowed_keys(
                    entry, _ALLOWED_TEST_EXECUTION_KEYS, f"test_executions[{tid!r}]"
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
                _validate_allowed_keys(
                    entry, _ALLOWED_TEST_EXECUTION_KEYS, f"test_executions[{idx}]"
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
            raw_ev_digest = entry.get("evidence_digest_sha256", "")
            if not isinstance(raw_ev_digest, str):
                raise InvalidPayloadError(
                    "Campo 'evidence_digest_sha256' em test_executions deve ser string."
                )
            parsed_tests.append(
                TestExecutionEvidence(
                    test_id=str(entry.get("test_id", "")).strip(),
                    invariant_id=str(entry.get("invariant_id", "")).strip(),
                    positive_evidence=tuple(item.strip() for item in raw_pos if item.strip()),
                    negative_evidence=tuple(item.strip() for item in raw_neg if item.strip()),
                    evidence_digest_sha256=raw_ev_digest,
                    passed=passed_val,
                    notes=notes_val,
                )
            )

        raw_lab = raw.get("rc_lab_001")
        parsed_lab: RcLab001Evidence | None = None
        if raw_lab is not None:
            if not isinstance(raw_lab, Mapping):
                raise InvalidPayloadError("Campo 'rc_lab_001' deve ser um objeto JSON.")
            _validate_allowed_keys(raw_lab, _ALLOWED_RC_LAB_001_KEYS, "rc_lab_001")
            seed_val = raw_lab.get("seed", 42)
            if isinstance(seed_val, bool) or not isinstance(seed_val, int):
                raise InvalidPayloadError("Campo 'rc_lab_001.seed' deve ser um inteiro.")
            raw_report_sha = raw_lab.get("report_sha256", "")
            if not isinstance(raw_report_sha, str):
                raise InvalidPayloadError("Campo 'rc_lab_001.report_sha256' deve ser string.")
            raw_holdout_sha = raw_lab.get("holdout_commitment_sha256", "")
            if not isinstance(raw_holdout_sha, str):
                raise InvalidPayloadError(
                    "Campo 'rc_lab_001.holdout_commitment_sha256' deve ser string."
                )
            parsed_lab = RcLab001Evidence(
                lab_id=str(raw_lab.get("lab_id", "RC-LAB-001")).strip(),
                seed=seed_val,
                linear_status=str(raw_lab.get("linear_status", "")).strip(),
                quadratic_status=str(raw_lab.get("quadratic_status", "")).strip(),
                report_sha256=raw_report_sha,
                holdout_commitment_sha256=raw_holdout_sha,
            )

        raw_review = raw.get("external_independent_review")
        parsed_review: ExternalReviewEvidence | None = None
        if raw_review is not None:
            if not isinstance(raw_review, Mapping):
                raise InvalidPayloadError(
                    "Campo 'external_independent_review' deve ser um objeto JSON."
                )
            _validate_allowed_keys(
                raw_review, _ALLOWED_EXTERNAL_REVIEW_KEYS, "external_independent_review"
            )
            raw_artifact_digest = raw_review.get("artifact_digest", "")
            if not isinstance(raw_artifact_digest, str):
                raise InvalidPayloadError(
                    "Campo 'external_independent_review.artifact_digest' deve ser string."
                )
            parsed_review = ExternalReviewEvidence(
                status=str(raw_review.get("status", "")).strip(),
                reviewer_id=str(raw_review.get("reviewer_id", "")).strip(),
                generator_id=str(raw_review.get("generator_id", "")).strip(),
                artifact_digest=raw_artifact_digest,
                signature=str(raw_review.get("signature", "")).strip(),
                summary=str(raw_review.get("summary", "")).strip(),
            )

        raw_claims = raw.get("rc_ac21_claims", ())
        if not isinstance(raw_claims, (list, tuple)) or any(
            not isinstance(item, Mapping) for item in raw_claims
        ):
            raise InvalidPayloadError("Campo 'rc_ac21_claims' deve ser uma lista de objetos JSON.")
        for idx, item in enumerate(raw_claims):
            _validate_allowed_keys(item, _ALLOWED_RC_AC21_CLAIM_KEYS, f"rc_ac21_claims[{idx}]")
        parsed_claims = tuple(dict(item) for item in raw_claims)

        raw_bundle_digest = raw.get("bundle_digest_sha256")
        if raw_bundle_digest is not None and not isinstance(raw_bundle_digest, str):
            raise InvalidPayloadError("Campo 'bundle_digest_sha256' deve ser string.")

        return cls(
            test_executions=tuple(parsed_tests),
            rc_lab_001=parsed_lab,
            external_independent_review=parsed_review,
            rc_ac21_claims=parsed_claims,
            bundle_digest_sha256=raw_bundle_digest,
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
    invariant_ids: tuple[str, ...] = ()
    test_ids: tuple[str, ...] = ()
    evidence_digests: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do critério para dicionário JSON-safe."""
        return {
            "criterion_id": self.criterion_id,
            "title": self.title,
            "subsystem": self.subsystem,
            "invariant_ids": list(self.invariant_ids),
            "test_ids": list(self.test_ids),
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
            "canonical_spec_document_id": CANONICAL_SPEC_DOCUMENT_ID,
            "canonical_invariant_ids": list(INVARIANT_IDS),
            "canonical_test_ids": list(TEST_IDS),
            "canonical_criteria_ids": list(ACCEPTANCE_CRITERIA_IDS),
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

    def run_rc_lab_002(self, *, seed: int = 42, dimensions: int = 2) -> dict[str, Any]: ...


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


@runtime_checkable
class BehavioralEvidenceCollectorProtocol(Protocol):
    """Protocolo público do coletor executável de evidências comportamentais RC-T001..RC-T016."""

    def collect(self, *, seed: int = 42) -> EvidenceBundleInput: ...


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


def _is_valid_sha256_digest(digest: str | None) -> bool:
    """Valida digest hexadecimal de 32 bytes (64 hex) não-zero (paridade gate Arkhe)."""
    if not isinstance(digest, str) or digest != digest.strip():
        return False
    raw = digest
    for prefix in _DIGEST_PREFIXES:
        if raw.startswith(prefix):
            raw = raw[len(prefix) :]
            break
    if not _HEX64_RE.fullmatch(raw):
        return False
    return any(ch != "0" for ch in raw)


def _normalize_evidence_bundle(
    evidence: EvidenceBundleInput | Mapping[str, Any] | None,
) -> EvidenceBundleInput | None:
    if evidence is None:
        return None
    if isinstance(evidence, EvidenceBundleInput):
        return evidence
    return EvidenceBundleInput.from_mapping(evidence)


def _validate_test_execution_evidence(
    test_id: str,
    invariant_id: str,
    entry: TestExecutionEvidence | None,
) -> tuple[bool, bool, str | None, str | None]:
    """Retorna (valido_para_tested, falhou_explicitamente, motivo_bloqueio, digest)."""
    if entry is None:
        return (
            False,
            False,
            f"Evidência comportamental ausente para {test_id} ({invariant_id}).",
            None,
        )
    if entry.test_id != test_id or entry.invariant_id != invariant_id:
        return (
            False,
            True,
            f"Mapeamento inconsistente em evidência de teste {test_id}/{invariant_id}.",
            None,
        )
    if not entry.passed:
        return (
            False,
            True,
            f"Teste obrigatório {test_id} ({invariant_id}) reprovado (passed=False).",
            None,
        )
    if not entry.positive_evidence:
        return (
            False,
            False,
            f"Teste {test_id} ({invariant_id}) sem evidência positiva obrigatória.",
            None,
        )
    if not entry.negative_evidence:
        return (
            False,
            False,
            f"Teste {test_id} ({invariant_id}) sem evidência negativa/adversarial obrigatória.",
            None,
        )
    if not _is_valid_sha256_digest(entry.evidence_digest_sha256):
        return (
            False,
            False,
            f"Teste {test_id} ({invariant_id}) sem digest SHA-256 hexadecimal válido de 64 caracteres.",
            None,
        )
    return True, False, None, entry.evidence_digest_sha256


def _validate_rc_lab_001_evidence(
    lab: RcLab001Evidence | None,
) -> tuple[bool, str | None, str | None]:
    """Valida evidência de execução do laboratório canônico RC-LAB-001 com digest SHA-256."""
    if lab is None:
        return False, "Evidência de execução do laboratório RC-LAB-001 ausente.", None
    if lab.lab_id != "RC-LAB-001":
        return False, f"Identificador inválido em RC-LAB-001: {lab.lab_id!r}.", None
    if lab.linear_status != "FALSIFIED" or lab.quadratic_status != "VERIFIED_IN_SCOPE":
        return (
            False,
            "Evidência RC-LAB-001 não confirma linear_status='FALSIFIED' e "
            "quadratic_status='VERIFIED_IN_SCOPE'.",
            None,
        )
    if not _is_valid_sha256_digest(lab.report_sha256):
        return (
            False,
            "Evidência RC-LAB-001 sem report_sha256 hexadecimal válido de 64 caracteres.",
            None,
        )
    return True, None, lab.report_sha256


def _validate_external_review_evidence(
    review: ExternalReviewEvidence | None,
) -> tuple[bool, str | None, str | None]:
    """Valida revisão externa independente assinada (RC-I09)."""
    if review is None:
        return (
            False,
            "Revisão externa independente assinada ausente (obrigatória para VERIFIED_IN_SCOPE).",
            None,
        )
    if review.status != "VERIFIED_IN_SCOPE":
        return (
            False,
            f"Revisão externa independente em estado {review.status!r} (exige VERIFIED_IN_SCOPE).",
            None,
        )
    if not review.reviewer_id.strip():
        return False, "Revisão externa independente sem reviewer_id identificado.", None
    if not review.generator_id.strip():
        return False, "Revisão externa independente sem generator_id identificado.", None
    if review.reviewer_id.strip() == review.generator_id.strip():
        return (
            False,
            "Revisão externa circular rejeitada (RC-I09): reviewer_id não pode coincidir com generator_id.",
            None,
        )
    if not _is_valid_sha256_digest(review.artifact_digest):
        return (
            False,
            "Revisão externa independente sem artifact_digest SHA-256 válido de 64 caracteres.",
            None,
        )
    if not review.signature.strip():
        return (
            False,
            "Revisão externa independente sem assinatura obrigatória (signature ausente).",
            None,
        )
    return True, None, review.artifact_digest


def evaluate_readiness(
    *,
    subsystems: Sequence[SubsystemBinding] | None = None,
    backend: RealityCompilerBackend | None = None,
    evidence: EvidenceBundleInput | Mapping[str, Any] | None = None,
) -> ReadinessReport:
    """Avalia fail-closed RC-AC01..RC-AC25 separando IMPLEMENTED, TESTED e VERIFIED_IN_SCOPE.

    Nunca promove critérios para TESTED, VERIFIED_IN_SCOPE ou READY_FOR_REVIEW apenas por
    presença de módulos/símbolos via importlib + hasattr(). Mantém FREEZE_NOT_AUTHORIZED
    sempre que faltar evidência comportamental (RC-T001..RC-T016 + RC-LAB-001 com digest
    SHA-256) ou revisão externa independente assinada.
    """
    bundle = _normalize_evidence_bundle(evidence)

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

    test_by_id: dict[str, TestExecutionEvidence] = {}
    if bundle is not None:
        for item in bundle.test_executions:
            test_by_id[item.test_id] = item

    blocking_reasons: list[str] = []
    test_validation_by_inv: dict[str, tuple[bool, bool, str | None, str | None]] = {}
    for inv_id, test_id, _ in _INVARIANT_SPECS:
        t_valid, t_failed, t_reason, t_digest = _validate_test_execution_evidence(
            test_id,
            inv_id,
            test_by_id.get(test_id),
        )
        test_validation_by_inv[inv_id] = (t_valid, t_failed, t_reason, t_digest)
        if not t_valid and t_reason is not None:
            blocking_reasons.append(t_reason)

    lab_valid, lab_reason, lab_digest = _validate_rc_lab_001_evidence(
        bundle.rc_lab_001 if bundle is not None else None
    )
    if not lab_valid and lab_reason is not None:
        blocking_reasons.append(lab_reason)

    review_valid, review_reason, review_digest = _validate_external_review_evidence(
        bundle.external_independent_review if bundle is not None else None
    )
    if not review_valid and review_reason is not None:
        blocking_reasons.append(review_reason)

    checks: list[ComplianceCheckResult] = []
    for criterion_id, title, subsystem_name, required_symbols in _COMPLIANCE_CRITERIA_SPECS:
        invariant_ids = _CRITERION_TO_INVARIANTS[criterion_id]
        test_ids = canonical_test_ids_for_criterion(criterion_id)
        symbols_ok = False
        if subsystem_name == _SERVICE_SUBSYSTEM:
            missing_local = [sym for sym in required_symbols if sym not in service_globals]
            if missing_local:
                checks.append(
                    ComplianceCheckResult(
                        criterion_id=criterion_id,
                        title=title,
                        subsystem=subsystem_name,
                        invariant_ids=invariant_ids,
                        test_ids=test_ids,
                        status=ComplianceStatus.FAIL,
                        rationale=(
                            f"FAIL_CLOSED: símbolos locais ausentes em {_SERVICE_SUBSYSTEM}: "
                            f"{', '.join(missing_local)}."
                        ),
                    )
                )
                continue
            symbols_ok = True
        else:
            binding = binding_by_name.get(subsystem_name)
            if binding is None or (not binding.available and not binding.present_symbols):
                detail = (
                    binding.error if binding is not None and binding.error else "módulo ausente"
                )
                checks.append(
                    ComplianceCheckResult(
                        criterion_id=criterion_id,
                        title=title,
                        subsystem=subsystem_name,
                        invariant_ids=invariant_ids,
                        test_ids=test_ids,
                        status=ComplianceStatus.MISSING_SUBSYSTEM,
                        rationale=(
                            f"FAIL_CLOSED: subsistema '{subsystem_name}' indisponível ({detail}); "
                            f"critério {criterion_id} não pode ser promovido."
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
                        invariant_ids=invariant_ids,
                        test_ids=test_ids,
                        status=ComplianceStatus.FAIL,
                        rationale=(
                            f"FAIL_CLOSED: subsistema '{subsystem_name}' incompleto; "
                            f"símbolos ausentes: {missing_desc}."
                        ),
                    )
                )
                continue
            symbols_ok = True

        # Símbolos presentes -> no máximo IMPLEMENTED sem evidência comportamental verificável.
        mapped_invariants = invariant_ids
        inv_results = [test_validation_by_inv[inv_id] for inv_id in mapped_invariants]
        any_test_failed = any(res[1] for res in inv_results)
        all_mapped_tests_valid = all(res[0] for res in inv_results)
        collected_digests: list[str] = [res[3] for res in inv_results if res[3] is not None]
        if lab_digest is not None:
            collected_digests.append(lab_digest)

        if any_test_failed:
            fail_details = "; ".join(res[2] for res in inv_results if res[1] and res[2])
            checks.append(
                ComplianceCheckResult(
                    criterion_id=criterion_id,
                    title=title,
                    subsystem=subsystem_name,
                    invariant_ids=invariant_ids,
                    test_ids=test_ids,
                    status=ComplianceStatus.FAIL,
                    rationale=f"FAIL_CLOSED: falha comportamental detectada ({fail_details}).",
                    evidence_digests=tuple(collected_digests),
                )
            )
            continue

        if symbols_ok and all_mapped_tests_valid and lab_valid:
            if review_valid and review_digest is not None:
                checks.append(
                    ComplianceCheckResult(
                        criterion_id=criterion_id,
                        title=title,
                        subsystem=subsystem_name,
                        invariant_ids=invariant_ids,
                        test_ids=test_ids,
                        status=ComplianceStatus.VERIFIED_IN_SCOPE,
                        rationale=(
                            f"VERIFIED_IN_SCOPE: subsistema '{subsystem_name}' implementado, "
                            f"evidência comportamental pos/neg ({', '.join(_INVARIANT_TO_TEST_ID[i] for i in mapped_invariants)} "
                            f"+ RC-LAB-001) e revisão externa independente assinada validadas."
                        ),
                        evidence_digests=tuple([*collected_digests, review_digest]),
                    )
                )
            else:
                checks.append(
                    ComplianceCheckResult(
                        criterion_id=criterion_id,
                        title=title,
                        subsystem=subsystem_name,
                        invariant_ids=invariant_ids,
                        test_ids=test_ids,
                        status=ComplianceStatus.TESTED,
                        rationale=(
                            f"TESTED (!= VERIFIED_IN_SCOPE): evidência comportamental pos/neg "
                            f"({', '.join(_INVARIANT_TO_TEST_ID[i] for i in mapped_invariants)} + RC-LAB-001) "
                            f"validada com SHA-256; promoção bloqueada até revisão externa independente assinada "
                            f"({review_reason})."
                        ),
                        evidence_digests=tuple(collected_digests),
                    )
                )
            continue

        missing_parts: list[str] = [res[2] for res in inv_results if not res[0] and res[2]]
        if not lab_valid and lab_reason is not None:
            missing_parts.append(lab_reason)
        checks.append(
            ComplianceCheckResult(
                criterion_id=criterion_id,
                title=title,
                subsystem=subsystem_name,
                invariant_ids=invariant_ids,
                test_ids=test_ids,
                status=ComplianceStatus.IMPLEMENTED,
                rationale=(
                    f"IMPLEMENTED (!= TESTED): símbolos presentes em '{subsystem_name}' "
                    f"({', '.join(required_symbols)}), mas evidência comportamental incompleta: "
                    f"{' '.join(missing_parts)}"
                ),
                evidence_digests=tuple(collected_digests),
            )
        )

    missing_subsystems = tuple(
        binding.module_name for binding in resolved_subsystems if not binding.available
    )
    failing_criteria = tuple(
        chk.criterion_id
        for chk in checks
        if chk.status
        in (ComplianceStatus.FAIL, ComplianceStatus.BLOCKED, ComplianceStatus.MISSING_SUBSYSTEM)
    )
    pending_criteria = tuple(
        chk.criterion_id for chk in checks if chk.status is ComplianceStatus.PENDING
    )
    implemented_criteria = tuple(
        chk.criterion_id for chk in checks if chk.status is ComplianceStatus.IMPLEMENTED
    )
    tested_criteria = tuple(
        chk.criterion_id for chk in checks if chk.status is ComplianceStatus.TESTED
    )
    verified_criteria = tuple(
        chk.criterion_id for chk in checks if chk.status is ComplianceStatus.VERIFIED_IN_SCOPE
    )

    if missing_subsystems:
        blocking_reasons.insert(
            0,
            f"Subsistemas Onda 1 indisponíveis: {', '.join(missing_subsystems)}.",
        )

    all_tests_valid = all(res[0] for res in test_validation_by_inv.values())
    all_criteria_verified = len(verified_criteria) == len(_COMPLIANCE_CRITERIA_SPECS)

    if (
        not missing_subsystems
        and not failing_criteria
        and not pending_criteria
        and not implemented_criteria
        and not tested_criteria
        and all_criteria_verified
        and all_tests_valid
        and lab_valid
        and review_valid
        and not blocking_reasons
    ):
        verdict = ReadinessVerdict.READY_FOR_REVIEW
    else:
        verdict = ReadinessVerdict.FREEZE_NOT_AUTHORIZED

    evidence_digest: str | None = None
    if bundle is not None:
        _, evidence_digest = _sha256_canonical(bundle.to_dict())

    generated_at = _utc_now_iso()
    digest_input = {
        "contract_version": CONTRACT_VERSION,
        "verdict": verdict.value,
        "missing_subsystems": list(missing_subsystems),
        "failing_criteria": list(failing_criteria),
        "pending_criteria": list(pending_criteria),
        "implemented_criteria": list(implemented_criteria),
        "tested_criteria": list(tested_criteria),
        "verified_criteria": list(verified_criteria),
        "evidence_digest_sha256": evidence_digest,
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
        implemented_criteria=implemented_criteria,
        tested_criteria=tested_criteria,
        verified_criteria=verified_criteria,
        blocking_reasons=tuple(blocking_reasons),
        evidence_digest_sha256=evidence_digest,
    )


def _compliance_to_gate_maturity(status: ComplianceStatus) -> str:
    if status is ComplianceStatus.VERIFIED_IN_SCOPE:
        return "VERIFIED_IN_SCOPE"
    if status is ComplianceStatus.TESTED:
        return "TESTED"
    if status is ComplianceStatus.IMPLEMENTED:
        return "IMPLEMENTED"
    if status in (ComplianceStatus.FAIL, ComplianceStatus.BLOCKED):
        return "BLOCKED"
    return "SPECIFICATION_READY"


def export_gate_evidence(
    *,
    subsystems: Sequence[SubsystemBinding] | None = None,
    backend: RealityCompilerBackend | None = None,
    evidence: EvidenceBundleInput | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Emite JSON compatível com rafael-arkhe/arkhe/scripts/check_reality_compiler_gate.py --evidence."""
    bundle = _normalize_evidence_bundle(evidence)
    report = evaluate_readiness(subsystems=subsystems, backend=backend, evidence=bundle)

    binding_by_name = {binding.module_name: binding for binding in report.subsystems}
    test_by_id: dict[str, TestExecutionEvidence] = (
        {item.test_id: item for item in bundle.test_executions} if bundle is not None else {}
    )
    lab_valid, _, lab_digest = _validate_rc_lab_001_evidence(
        bundle.rc_lab_001 if bundle is not None else None
    )
    review_valid, _, _ = _validate_external_review_evidence(
        bundle.external_independent_review if bundle is not None else None
    )

    invariants_payload: dict[str, dict[str, Any]] = {}
    tests_payload: dict[str, str] = {}
    inv_status_map: dict[str, str] = {}

    for inv_id, test_id, sub_ids in _INVARIANT_SPECS:
        entry = test_by_id.get(test_id)
        t_valid, t_failed, _, t_digest = _validate_test_execution_evidence(test_id, inv_id, entry)
        modules_ready = all(
            (binding_by_name.get(_SUBSYSTEM_TO_WAVE1_MODULE[sid]) is not None)
            and binding_by_name[_SUBSYSTEM_TO_WAVE1_MODULE[sid]].available
            for sid in sub_ids
        )
        if t_failed:
            maturity = "BLOCKED"
        elif not modules_ready:
            maturity = "SPECIFICATION_READY"
        elif t_valid and lab_valid and review_valid:
            maturity = "VERIFIED_IN_SCOPE"
        elif t_valid and lab_valid:
            maturity = "TESTED"
        else:
            maturity = "IMPLEMENTED"

        inv_status_map[inv_id] = maturity
        tests_payload[test_id] = maturity

        inv_record: dict[str, Any] = {
            "status": maturity,
            "positive_evidence": list(entry.positive_evidence) if entry is not None else [],
            "negative_evidence": list(entry.negative_evidence) if entry is not None else [],
        }
        note_parts: list[str] = []
        if t_digest is not None:
            note_parts.append(f"test_digest={t_digest}")
        if lab_digest is not None:
            note_parts.append(f"rc_lab_001_digest={lab_digest}")
        if entry is not None and entry.notes:
            note_parts.append(entry.notes)
        if note_parts:
            inv_record["notes"] = "; ".join(note_parts)
        invariants_payload[inv_id] = inv_record

    subsystems_payload: dict[str, str] = {}
    for sub_id, mod_name in _SUBSYSTEM_TO_WAVE1_MODULE.items():
        binding = binding_by_name.get(mod_name)
        if binding is None or not binding.available:
            subsystems_payload[sub_id] = "SPECIFICATION_READY"
            continue
        related_invs = [inv_id for inv_id, _, sids in _INVARIANT_SPECS if sub_id in sids]
        related_statuses = {inv_status_map[inv_id] for inv_id in related_invs}
        if "BLOCKED" in related_statuses:
            subsystems_payload[sub_id] = "BLOCKED"
        elif related_invs and related_statuses == {"VERIFIED_IN_SCOPE"}:
            subsystems_payload[sub_id] = "VERIFIED_IN_SCOPE"
        elif related_invs and related_statuses.issubset({"TESTED", "VERIFIED_IN_SCOPE"}):
            subsystems_payload[sub_id] = "TESTED"
        else:
            subsystems_payload[sub_id] = "IMPLEMENTED"

    criteria_payload: dict[str, str] = {
        chk.criterion_id: _compliance_to_gate_maturity(chk.status) for chk in report.checks
    }

    rc_ac21_claims_payload: list[dict[str, Any]] = []
    if bundle is not None:
        for idx, claim in enumerate(bundle.rc_ac21_claims):
            unknown_keys = sorted(set(claim.keys()) - _ALLOWED_RC_AC21_CLAIM_KEYS)
            if unknown_keys:
                raise InvalidPayloadError(
                    f"FAIL_CLOSED: chaves desconhecidas em rc_ac21_claims[{idx}]: "
                    + ", ".join(unknown_keys)
                )
            rc_ac21_claims_payload.append(dict(claim))

    exported: dict[str, Any] = {
        "schema_version": GATE_EVIDENCE_SCHEMA_VERSION,
        "subsystems": subsystems_payload,
        "invariants": invariants_payload,
        "tests": tests_payload,
        "acceptance_criteria": criteria_payload,
        "rc_ac21_claims": rc_ac21_claims_payload,
    }

    if bundle is not None and bundle.external_independent_review is not None:
        rev = bundle.external_independent_review
        effective_review_status = rev.status if review_valid else "BLOCKED"
        exported["external_independent_review"] = {
            "status": effective_review_status,
            "reviewer_id": rev.reviewer_id,
            "generator_id": rev.generator_id,
            "artifact_digest": rev.artifact_digest,
            "summary": rev.summary
            or (
                "Revisão externa independente assinada validada."
                if review_valid
                else "Revisão externa bloqueada por falha de assinatura/independência/digest."
            ),
        }

    return exported


def _assert_probe_rejects(
    expected_exc: type[BaseException] | tuple[type[BaseException], ...],
    fn: Any,
    probe_label: str,
) -> str:
    """Executa probe negativo e exige rejeição fail-closed com a exceção esperada."""
    try:
        fn()
    except expected_exc as exc:
        return f"{probe_label}:blocked({type(exc).__name__})"
    raise EpistemicRejectionError(
        f"FAIL_CLOSED: probe negativo '{probe_label}' não lançou rejeição esperada "
        f"({expected_exc!r}).",
        error_code="NEGATIVE_PROBE_FAILED",
    )


class CanonicalBehavioralEvidenceCollector:
    """Coletor executável determinístico (stdlib-only) para RC-T001..RC-T016 + RC-LAB-001."""

    def collect(self, *, seed: int = 42) -> EvidenceBundleInput:
        """Executa os 16 pares positivo+negativo RC-T001..RC-T016 e RC-LAB-001 com SHA-256 real."""
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise InvalidPayloadError("Campo 'seed' deve ser um inteiro.")

        ir_mod, ir_err = _import_optional_module("reality_compiler.ir_contracts")
        comp_mod, comp_err = _import_optional_module("reality_compiler.compiler_engine")
        eval_mod, eval_err = _import_optional_module("reality_compiler.evaluation_revision")
        missing = [
            name
            for name, mod in (
                ("reality_compiler.ir_contracts", ir_mod),
                ("reality_compiler.compiler_engine", comp_mod),
                ("reality_compiler.evaluation_revision", eval_mod),
            )
            if mod is None
        ]
        if missing:
            raise SubsystemUnavailableError(
                "FAIL_CLOSED: subsistemas da Onda 1 indisponíveis para coleta comportamental: "
                f"{', '.join(missing)}.",
                details={"missing_modules": missing, "errors": [ir_err, comp_err, eval_err]},
            )

        fixed_ts = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
        fixed_ts_iso = "2026-12-29T12:00:00Z"
        lab_report = eval_mod.run_rc_lab_001(seed=seed)
        lab_dict = _serialize_rc_lab_001_report(lab_report)
        lab_evidence = RcLab001Evidence(
            lab_id=str(lab_dict["lab_id"]),
            seed=int(lab_dict["seed"]),
            linear_status=str(lab_dict["linear_status"]),
            quadratic_status=str(lab_dict["quadratic_status"]),
            report_sha256=str(lab_dict["report_sha256"]),
            holdout_commitment_sha256=str(lab_dict["holdout_commitment_sha256"]),
        )

        test_executions: list[TestExecutionEvidence] = []

        def _record(
            test_id: str,
            invariant_id: str,
            pos: Sequence[str],
            neg: Sequence[str],
            probe_data: Mapping[str, Any],
        ) -> None:
            _, digest = _sha256_canonical(
                {
                    "seed": seed,
                    "test_id": test_id,
                    "invariant_id": invariant_id,
                    "positive_evidence": list(pos),
                    "negative_evidence": list(neg),
                    "probe_data": dict(probe_data),
                }
            )
            test_executions.append(
                TestExecutionEvidence(
                    test_id=test_id,
                    invariant_id=invariant_id,
                    positive_evidence=tuple(pos),
                    negative_evidence=tuple(neg),
                    evidence_digest_sha256=digest,
                    passed=True,
                    notes=f"seed={seed};probe={test_id}",
                )
            )

        # RC-T001 / RC-I01: Epistemic Separation
        gw_t001 = ir_mod.ObservationGateway()
        raw_t001 = gw_t001.ingest(
            source_id=f"sensor-t001-{seed}",
            payload={"value": 298.15, "uncertainty": 0.05, "unit": "K"},
            observed_at_utc=fixed_ts,
            observation_id=f"obs-t001-{seed}",
        )
        parser_t001 = ir_mod.EpistemicParser()
        obs_node_t001 = parser_t001.parse_node(
            node_id=f"node-obs-t001-{seed}",
            category=ir_mod.EpistemicCategory.OBSERVATION,
            maturity=ir_mod.EpistemicMaturity.IMPLEMENTED,
            extension=ir_mod.RealityExtension.PHYSICAL,
            symbol_type="PhysicalMeasurement",
            payload={"value": 298.15, "uncertainty": 0.05, "unit": "K"},
            origin=ir_mod.DataOrigin.SENSOR,
            observation_record=raw_t001,
        )
        ev_node_t001 = parser_t001.promote_node(
            obs_node_t001,
            ir_mod.EpistemicCategory.EVIDENCE,
            target_maturity=ir_mod.EpistemicMaturity.TESTED,
        )
        neg_t001 = _assert_probe_rejects(
            ir_mod.EpistemicLaunderingError,
            lambda: parser_t001.parse_node(
                node_id="launder-t001",
                category=ir_mod.EpistemicCategory.OBSERVATION,
                maturity=ir_mod.EpistemicMaturity.VERIFIED_IN_SCOPE,
                extension=ir_mod.RealityExtension.CORE,
                symbol_type="GenericEntity",
                payload={"label": "hipotese promovida"},
                origin=ir_mod.DataOrigin.DERIVED,
                source_category=ir_mod.EpistemicCategory.HYPOTHESIS,
            ),
            "RC-T001:hypothesis_to_observation",
        )
        _record(
            "RC-T001",
            "RC-I01",
            (
                f"RC-T001:positive:OBSERVATION->EVIDENCE:{ev_node_t001.observation_digest_sha256[:16]}",
            ),
            (neg_t001,),
            {"obs_digest": raw_t001.raw_digest_sha256, "promoted": ev_node_t001.category.value},
        )

        # RC-T002 / RC-I02: Model Reality Separation
        sim_spec_t002 = comp_mod.ModelSpec(
            model_id=f"mdl-t002-{seed}",
            name="SimSeparationModel",
            expression="2.0 * x**2 + 1.0",
            domain_min=-5.0,
            domain_max=5.0,
        )
        sim_res_t002 = comp_mod.ExecutionEngine().execute(
            sim_spec_t002,
            [1.0, 2.0],
            comp_mod.ExecutionMode.CLASSICAL_SIMULATION,
        )
        if not sim_res_t002.is_synthetic or sim_res_t002.epistemic_category != "PREDICTION":
            raise EpistemicRejectionError(
                "FAIL_CLOSED: RC-T002 simulação não marcada como sintética."
            )
        neg_t002 = _assert_probe_rejects(
            ir_mod.EpistemicLaunderingError,
            lambda: parser_t001.parse_node(
                node_id="synth-obs-t002",
                category=ir_mod.EpistemicCategory.OBSERVATION,
                maturity=ir_mod.EpistemicMaturity.TESTED,
                extension=ir_mod.RealityExtension.PHYSICAL,
                symbol_type="PhysicalMeasurement",
                payload={"value": 9.81, "uncertainty": 0.01, "unit": "m/s^2"},
                origin="simulation",
                is_synthetic=True,
            ),
            "RC-T002:synthetic_as_observation",
        )
        _record(
            "RC-T002",
            "RC-I02",
            (f"RC-T002:positive:simulation_is_synthetic=True:{sim_res_t002.execution_id}",),
            (neg_t002,),
            {
                "execution_id": sim_res_t002.execution_id,
                "category": sim_res_t002.epistemic_category,
            },
        )

        # RC-T003 / RC-I03: Validation Separation (RC-AC21)
        ledger_t003 = eval_mod.NegativeEvidenceLedger()
        rev_engine_t003 = eval_mod.TheoryRevisionEngine(ledger_t003)
        formal_hyp_t003 = eval_mod.TheoryHypothesis(
            hypothesis_id=f"hyp-t003-{seed}",
            model_family="verified_solver_code",
            version=1,
            parameters=(("a", 1.0),),
            scope_domain="free_fall_t_in_[0.5,5.0]",
            software_formal_proof=eval_mod.SoftwareFormalProofStatus.LEAN_OR_WASM_PROVED,
        )
        bad_metrics_t003 = eval_mod.EmpiricalEvaluationMetrics(
            hypothesis_id=formal_hyp_t003.hypothesis_id,
            theory_version=1,
            rmse=3.5,
            max_abs_error=5.0,
            sample_count=12,
            holdout_commitment_sha256=lab_evidence.holdout_commitment_sha256,
            audit_token_hash=hashlib.sha256(f"tok-t003-{seed}".encode()).hexdigest(),
        )
        rev_rec_t003 = rev_engine_t003.evaluate_and_revise(
            hypothesis=formal_hyp_t003,
            metrics=bad_metrics_t003,
            verification_rmse_threshold=0.5,
            falsification_rmse_threshold=1.0,
        )
        neg_t003 = _assert_probe_rejects(
            eval_mod.EmpiricalConflationError,
            lambda: rev_engine_t003.promote_from_software_proof_only(formal_hyp_t003),
            "RC-T003:formal_proof_as_empirical",
        )
        rc_ac21_claim_t003: dict[str, Any] = {
            "claim_id": f"rc-t003-formal-software-proof-only-seed-{seed}",
            "proof_kind": "FORMAL_SOFTWARE_PROOF_ONLY",
            "claimed_validity": "FORMAL_SOFTWARE_PROOF_ONLY",
            "provenance": "in_memory_simulation",
            "tau_status": "DERIVADO",
            "attestation_digest": None,
            "lesion_mode": "none",
        }
        _record(
            "RC-T003",
            "RC-I03",
            (
                f"RC-T003:positive:formal={rev_rec_t003.software_formal_proof.value},"
                f"empirical={rev_rec_t003.status.value}",
            ),
            (neg_t003,),
            {
                "formal_status": rev_rec_t003.software_formal_proof.value,
                "empirical_status": rev_rec_t003.status.value,
                "rc_ac21_claim_id": rc_ac21_claim_t003["claim_id"],
            },
        )

        # RC-T004 / RC-I04: Provenance Completeness
        graph_t004 = ir_mod.RealityIRGraph(
            graph_id=f"graph-t004-{seed}",
            active_extensions=frozenset(
                {ir_mod.RealityExtension.CORE, ir_mod.RealityExtension.PHYSICAL}
            ),
            nodes=(obs_node_t001,),
            edges=(),
            agents=(ir_mod.ProvenanceAgent(agent_id="rc-collector", name="Reality Compiler"),),
            activities=(
                ir_mod.ProvenanceActivity(
                    activity_id=f"act-t004-{seed}",
                    label="Collect Provenance Probe",
                    started_at_utc=fixed_ts_iso,
                    ended_at_utc=fixed_ts_iso,
                    agent_id="rc-collector",
                ),
            ),
            created_at_utc=fixed_ts_iso,
            title="Provenance Probe",
        )
        prov_t004 = graph_t004.to_prov_dm()
        neg_t004 = _assert_probe_rejects(
            ir_mod.ObservationIntegrityError,
            lambda: gw_t001.verify_integrity(
                raw_t001,
                candidate_payload={"value": 999.9, "uncertainty": 0.05, "unit": "K"},
            ),
            "RC-T004:tampered_observation_provenance",
        )
        _record(
            "RC-T004",
            "RC-I04",
            (
                f"RC-T004:positive:prov_entities={len(prov_t004['entity'])},"
                f"digest={graph_t004.canonical_digest_sha256[:16]}",
            ),
            (neg_t004,),
            {"graph_digest": graph_t004.canonical_digest_sha256},
        )

        # RC-T005 / RC-I05: Uncertainty Preservation
        meas_engine = ir_mod.MeasurementEngine()
        dist_q = ir_mod.MeasurementQuantity(
            value=10.0, uncertainty=0.2, dimension=ir_mod.DIM_LENGTH, unit_label="m"
        )
        time_q = ir_mod.MeasurementQuantity(
            value=2.0, uncertainty=0.1, dimension=ir_mod.DIM_TIME, unit_label="s"
        )
        vel_q = meas_engine.div(dist_q, time_q)
        neg_t005_dim = _assert_probe_rejects(
            ir_mod.DimensionalMismatchError,
            lambda: meas_engine.add(dist_q, time_q),
            "RC-T005:dimensional_mismatch",
        )
        neg_t005_unc = _assert_probe_rejects(
            ValueError,
            lambda: ir_mod.MeasurementQuantity(
                value=1.0, uncertainty=-0.01, dimension=ir_mod.DIMENSIONLESS
            ),
            "RC-T005:negative_uncertainty",
        )
        _record(
            "RC-T005",
            "RC-I05",
            (f"RC-T005:positive:velocity={vel_q.value:.4f}+/-{vel_q.uncertainty:.6f}",),
            (neg_t005_dim, neg_t005_unc),
            {"velocity": round(vel_q.value, 6), "uncertainty": round(vel_q.uncertainty, 6)},
        )

        # RC-T006 / RC-I06: Semantic Preservation
        compiler_t006 = comp_mod.VerifiedCompiler()
        valid_spec_t006 = comp_mod.ModelSpec(
            model_id=f"mdl-t006-{seed}",
            name="SemanticPreservedModel",
            expression="a * x**2 + c",
            parameters=(("a", 2.0), ("c", 1.0)),
            domain_min=-5.0,
            domain_max=5.0,
            reference_samples=((-2.0, 9.0), (0.0, 1.0), (2.0, 9.0)),
            max_verification_error=1e-3,
            min_validation_coverage=1.0,
        )
        fmi_t006 = compiler_t006.compile(valid_spec_t006, comp_mod.CompilationTarget.FMI_3_0_2)
        divergent_spec_t006 = comp_mod.ModelSpec(
            model_id=f"mdl-t006-bad-{seed}",
            name="DivergentModel",
            expression="x + 1.0",
            domain_min=-5.0,
            domain_max=5.0,
            reference_samples=((1.0, 100.0), (2.0, 200.0)),
            max_verification_error=1e-3,
            min_validation_coverage=0.9,
        )
        neg_t006 = _assert_probe_rejects(
            comp_mod.CompilationVerificationError,
            lambda: compiler_t006.compile(
                divergent_spec_t006, comp_mod.CompilationTarget.FMI_3_0_2
            ),
            "RC-T006:divergent_vvuq_compilation",
        )
        _record(
            "RC-T006",
            "RC-I06",
            (f"RC-T006:positive:FMI_3_0_2:{fmi_t006.receipt.artifact_digest_sha256[:16]}",),
            (neg_t006,),
            {"artifact_digest": fmi_t006.receipt.artifact_digest_sha256},
        )

        # RC-T007 / RC-I07: Hypothesis Competition
        hyp_gen_t007 = comp_mod.HypothesisGenerator()
        h1_t007 = comp_mod.HypothesisSpec(
            hypothesis_id=f"h-lin-{seed}",
            statement="y = 2*x + 1",
            variables=("x", "y"),
            falsification_criteria=("RMSE > 0.05 no holdout",),
            predicted_observable="y",
        )
        h2_t007 = comp_mod.HypothesisSpec(
            hypothesis_id=f"h-quad-{seed}",
            statement="y = 2*x**2 + 1",
            variables=("x", "y"),
            falsification_criteria=("RMSE > 0.05 no holdout",),
            predicted_observable="y",
        )
        hyp_gen_t007.generate_competing([h1_t007, h2_t007])
        evals_t007 = hyp_gen_t007.evaluate_competing(
            [(1.0, 3.0), (2.0, 9.0), (3.0, 19.0)],
            {
                h1_t007.hypothesis_id: lambda x: 2.0 * x + 1.0,
                h2_t007.hypothesis_id: lambda x: 2.0 * (x**2) + 1.0,
            },
            tolerance=0.05,
        )
        neg_t007 = _assert_probe_rejects(
            comp_mod.NonFalsifiableHypothesisError,
            lambda: comp_mod.HypothesisSpec(
                hypothesis_id="h-non-falsifiable",
                statement="Sem critérios",
                variables=("x", "y"),
                falsification_criteria=(),
                predicted_observable="y",
            ),
            "RC-T007:non_falsifiable_hypothesis",
        )
        diff_engine_t007 = comp_mod.DifferentiablePhysicsDiscoveryEngine()
        bio_probe_t007 = comp_mod.CounterfactualInterventionProbe(
            probe_id=f"probe-t007-{seed}",
            intervention_variable="size",
            frozen_value=0.01,
            duration_s=10.0,
            steps=10,
        )
        bio_mech_model_t007 = comp_mod.DifferentiablePhysicsModelSpec(
            model_id=f"physarum-t007-{seed}",
            model_class=comp_mod.MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE,
            specimen_type="physarum_polycephalum",
            differentiable_parameters=(
                ("mass", 2.0e-4),
                ("stiffness", 0.35),
                ("size", 0.01),
                ("connectivity", 0.90),
            ),
            growth_rate_m_s=0.002,
            motility_velocity_m_s=0.0,
            parameter_uncertainties=(("size", 1.0e-4),),
            falsification_criteria=("do(size=const) reduz deslocamento em > 75%",),
        )
        bio_attr_t007 = diff_engine_t007.freeze_size_intervention(
            bio_mech_model_t007, bio_probe_t007
        )
        pixel_only_model_t007 = comp_mod.DifferentiablePhysicsModelSpec(
            model_id=f"pixel-only-t007-{seed}",
            model_class=comp_mod.MODEL_CLASS_PIXEL_ONLY_PREDICTOR,
            specimen_type="physarum_polycephalum",
            differentiable_parameters=(
                ("mass", 2.0e-4),
                ("stiffness", 0.35),
                ("size", 0.01),
                ("connectivity", 0.90),
            ),
            growth_rate_m_s=0.002,
            falsification_criteria=("MSE em pixels < 0.01",),
        )
        neg_t007_pixel = _assert_probe_rejects(
            comp_mod.PixelOnlyMechanismAmbiguityError,
            lambda: diff_engine_t007.promote_causal_hypothesis(
                pixel_only_model_t007, bio_probe_t007
            ),
            "RC-T007:pixel_only_mechanism_ambiguity",
        )
        _record(
            "RC-T007",
            "RC-I07",
            (
                f"RC-T007:positive:competing_preserved={len(hyp_gen_t007.list_hypotheses())}",
                f"RC-T007:positive:differentiable_physics={bio_attr_t007.attributed_mechanism}",
            ),
            (neg_t007, neg_t007_pixel),
            {
                "competing_count": len(hyp_gen_t007.list_hypotheses()),
                "evaluated": len(evals_t007),
                "differentiable_physics_receipt": bio_attr_t007.receipt_sha256,
            },
        )

        # RC-T008 / RC-I08: Holdout Isolation
        holdout_recs_t008 = (
            eval_mod.ObservationRecord(record_id="h1", x=1.0, y=4.905),
            eval_mod.ObservationRecord(record_id="h2", x=2.0, y=19.62),
        )
        vault_t008 = eval_mod.SealedHoldoutVault(
            holdout_recs_t008,
            audit_token=f"tok-t008-{seed}",
            vault_id=f"vault-t008-{seed}",
        )
        neg_t008_leak = _assert_probe_rejects(
            eval_mod.HoldoutLeakageError,
            lambda: vault_t008.open_for_evaluation(f"tok-t008-{seed}"),
            "RC-T008:training_phase_leakage",
        )
        vault_t008.enter_independent_evaluation()
        _, receipt_t008 = vault_t008.open_for_evaluation(f"tok-t008-{seed}")
        neg_t008_reuse = _assert_probe_rejects(
            eval_mod.HoldoutLeakageError,
            lambda: vault_t008.open_for_evaluation(f"tok-t008-{seed}"),
            "RC-T008:token_reuse_blocked",
        )
        _record(
            "RC-T008",
            "RC-I08",
            (f"RC-T008:positive:holdout_round={receipt_t008.evaluation_round}",),
            (neg_t008_leak, neg_t008_reuse),
            {"commitment": receipt_t008.commitment_sha256},
        )

        # RC-T009 / RC-I09: Independent Verification
        indep_t009 = eval_mod.verify_independent_evaluator(
            reviewer_id="independent-auditor-v1",
            generator_id="symbolic-generator-v1",
            reviewer_dependencies=("independent-checker-core",),
            generator_dependencies=("symbolic-search-engine",),
        )
        neg_t009_self = _assert_probe_rejects(
            eval_mod.CircularVerificationError,
            lambda: eval_mod.verify_independent_evaluator(
                reviewer_id="symbolic-generator-v1",
                generator_id="symbolic-generator-v1",
            ),
            "RC-T009:circular_self_review",
        )
        neg_t009_dep = _assert_probe_rejects(
            eval_mod.CircularVerificationError,
            lambda: eval_mod.verify_independent_evaluator(
                reviewer_id="reviewer-b",
                generator_id="generator-a",
                reviewer_dependencies=("shared-model-weights",),
                generator_dependencies=("shared-model-weights",),
            ),
            "RC-T009:shared_generator_dependency",
        )
        _record(
            "RC-T009",
            "RC-I09",
            (f"RC-T009:positive:independent={indep_t009['verification_digest_sha256'][:16]}",),
            (neg_t009_self, neg_t009_dep),
            {"verification_digest": indep_t009["verification_digest_sha256"]},
        )

        # RC-T010 / RC-I10: Negative Evidence Preservation
        ledger_t010 = eval_mod.NegativeEvidenceLedger()
        entry_t010 = ledger_t010.append_falsification(
            hypothesis_id=f"hyp-f-t010-{seed}",
            theory_version=1,
            reason="RMSE residual acima do limiar.",
            residual_rmse=6.25,
            holdout_commitment_sha256=lab_evidence.holdout_commitment_sha256,
        )
        head_t010 = ledger_t010.verify_integrity()
        neg_t010_del = _assert_probe_rejects(
            eval_mod.NegativeEvidenceTamperError,
            lambda: ledger_t010.delete(0),
            "RC-T010:delete_negative_evidence",
        )
        neg_t010_clr = _assert_probe_rejects(
            eval_mod.NegativeEvidenceTamperError,
            lambda: ledger_t010.clear(),
            "RC-T010:clear_negative_evidence",
        )
        _record(
            "RC-T010",
            "RC-I10",
            (f"RC-T010:positive:ledger_head={head_t010[:16]}",),
            (neg_t010_del, neg_t010_clr),
            {"entry_hash": entry_t010.entry_hash},
        )

        # RC-T011 / RC-I11: Authorized Execution
        secret_t011 = f"rc-t011-secret-{seed}"
        exec_engine_t011 = comp_mod.ExecutionEngine(signing_secret=secret_t011)
        valid_exp_t011 = "2026-12-29T13:00:00Z"
        valid_auth_t011 = comp_mod.ActionGateAuthorization(
            token_id=f"tok-phys-{seed}",
            scope="lab:optics:bench-1",
            expires_at_utc=valid_exp_t011,
            signature_sha256=comp_mod.ExecutionEngine.compute_authorization_signature(
                token_id=f"tok-phys-{seed}",
                scope="lab:optics:bench-1",
                expires_at_utc=valid_exp_t011,
                approved_by="operator-rc",
                signing_secret=secret_t011,
            ),
            approved_by="operator-rc",
        )
        phys_res_t011 = exec_engine_t011.execute(
            sim_spec_t002,
            [1.0],
            comp_mod.ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
            authorization=valid_auth_t011,
            required_scope="lab:optics:bench-1",
            now_utc=fixed_ts,
        )
        neg_t011 = _assert_probe_rejects(
            comp_mod.UnauthorizedPhysicalExecutionError,
            lambda: exec_engine_t011.execute(
                sim_spec_t002,
                [1.0],
                comp_mod.ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
                required_scope="lab:optics:bench-1",
                now_utc=fixed_ts,
            ),
            "RC-T011:unauthorized_physical_execution",
        )
        _record(
            "RC-T011",
            "RC-I11",
            (f"RC-T011:positive:authorized_phys={phys_res_t011.execution_id}",),
            (neg_t011,),
            {
                "execution_id": phys_res_t011.execution_id,
                "is_synthetic": phys_res_t011.is_synthetic,
            },
        )

        # RC-T012 / RC-I12: Historical Reconstruction
        lab_replay = eval_mod.run_rc_lab_001(seed=seed)
        if lab_replay.report_sha256 != lab_evidence.report_sha256:
            raise EpistemicRejectionError(
                "FAIL_CLOSED: RC-T012 reconstrução histórica não determinística."
            )
        tampered_ledger = eval_mod.NegativeEvidenceLedger()
        te0 = tampered_ledger.append_falsification(
            hypothesis_id="h-hist-1",
            theory_version=1,
            reason="Falha histórica registrada.",
            residual_rmse=2.5,
            holdout_commitment_sha256=lab_evidence.holdout_commitment_sha256,
        )
        tampered_ledger._entries[0] = eval_mod.NegativeEvidenceEntry(  # noqa: SLF001
            sequence=te0.sequence,
            hypothesis_id=te0.hypothesis_id,
            theory_version=te0.theory_version,
            reason="Histórico reescrito silenciosamente.",
            residual_rmse=0.01,
            holdout_commitment_sha256=te0.holdout_commitment_sha256,
            prev_hash=te0.prev_hash,
            entry_hash=te0.entry_hash,
        )
        neg_t012 = _assert_probe_rejects(
            eval_mod.NegativeEvidenceTamperError,
            lambda: tampered_ledger.verify_integrity(),
            "RC-T012:history_tamper_detected",
        )
        _record(
            "RC-T012",
            "RC-I12",
            (f"RC-T012:positive:rd01_rd04_reconstructed={lab_evidence.report_sha256[:16]}",),
            (neg_t012,),
            {"report_sha256": lab_evidence.report_sha256},
        )

        # RC-T013 / RC-I13: Domain Isolation
        ont_reg = ir_mod.OntologyRegistry(load_defaults=True)
        shacl_val = ir_mod.ShaclShapeValidator(ont_reg)
        active_phys = frozenset({ir_mod.RealityExtension.CORE, ir_mod.RealityExtension.PHYSICAL})
        shacl_ok = shacl_val.validate_node(obs_node_t001, active_phys)
        leaked_node_t013 = parser_t001.parse_node(
            node_id="leak-t013",
            category=ir_mod.EpistemicCategory.MODEL,
            maturity=ir_mod.EpistemicMaturity.IMPLEMENTED,
            extension=ir_mod.RealityExtension.PHYSICAL,
            symbol_type="QuantumState",
            payload={"hilbert_dim": 2, "purity": 0.99},
            origin=ir_mod.DataOrigin.THEORETICAL,
        )
        neg_t013 = _assert_probe_rejects(
            ir_mod.OntologyValidationError,
            lambda: shacl_val.validate_node(leaked_node_t013, active_phys),
            "RC-T013:cross_extension_symbol_leak",
        )
        active_bio = frozenset({ir_mod.RealityExtension.CORE, ir_mod.RealityExtension.BIOLOGICAL})
        bio_state_t013 = ir_mod.MorphologicalPlasticityState(
            mass_kg=1.2e-4,
            stiffness_n_m=0.45,
            size_m=0.015,
            connectivity_index=0.82,
            mechanism_mode="GROWTH",
            mass_uncertainty_kg=1.0e-6,
            stiffness_uncertainty_n_m=0.02,
            size_uncertainty_m=2.0e-4,
            connectivity_uncertainty=0.01,
        )
        bio_node_t013 = parser_t001.parse_node(
            node_id="bio-plasticity-t013",
            category=ir_mod.EpistemicCategory.MODEL,
            maturity=ir_mod.EpistemicMaturity.IMPLEMENTED,
            extension=ir_mod.RealityExtension.BIOLOGICAL,
            symbol_type="MorphologicalPlasticityState",
            payload=bio_state_t013.to_payload(),
            origin=ir_mod.DataOrigin.THEORETICAL,
        )
        shacl_bio_ok = shacl_val.validate_node(bio_node_t013, active_bio)
        leaked_bio_node_t013 = parser_t001.parse_node(
            node_id="bio-leak-t013",
            category=ir_mod.EpistemicCategory.MODEL,
            maturity=ir_mod.EpistemicMaturity.IMPLEMENTED,
            extension=ir_mod.RealityExtension.PHYSICAL,
            symbol_type="MorphologicalPlasticityState",
            payload=bio_state_t013.to_payload(),
            origin=ir_mod.DataOrigin.THEORETICAL,
        )
        neg_t013_bio_leak = _assert_probe_rejects(
            ir_mod.OntologyValidationError,
            lambda: shacl_val.validate_node(leaked_bio_node_t013, active_phys),
            "RC-T013:biological_plasticity_cross_extension_leak",
        )
        _record(
            "RC-T013",
            "RC-I13",
            (
                f"RC-T013:positive:shacl_conforms={shacl_ok.conforms}",
                f"RC-T013:positive:biological_plasticity_conforms={shacl_bio_ok.conforms}",
            ),
            (neg_t013, neg_t013_bio_leak),
            {
                "conforms": shacl_ok.conforms,
                "biological_plasticity_conforms": shacl_bio_ok.conforms,
            },
        )

        # RC-T014 / RC-I14: Explicit Approximation
        approx_declared = comp_mod.ModelSpec(
            model_id=f"mdl-t014-ok-{seed}",
            name="DeclaredApproxModel",
            expression="x - (x**3) / 6.0",
            domain_min=-0.5,
            domain_max=0.5,
            uses_approximation=True,
            declared_approximations=("taylor_sin_order_3_bound_1e-3",),
        )
        approx_compiled = compiler_t006.compile(
            approx_declared, comp_mod.CompilationTarget.MODELICA
        )
        approx_undeclared = comp_mod.ModelSpec(
            model_id=f"mdl-t014-bad-{seed}",
            name="UndeclaredApproxModel",
            expression="x - (x**3) / 6.0",
            domain_min=-0.5,
            domain_max=0.5,
            uses_approximation=True,
            declared_approximations=(),
        )
        neg_t014 = _assert_probe_rejects(
            comp_mod.UndeclaredApproximationError,
            lambda: compiler_t006.compile(approx_undeclared, comp_mod.CompilationTarget.MODELICA),
            "RC-T014:undeclared_approximation_blocked",
        )
        _record(
            "RC-T014",
            "RC-I14",
            (
                f"RC-T014:positive:declared_approximations="
                f"{','.join(approx_compiled.receipt.declared_approximations)}",
            ),
            (neg_t014,),
            {"artifact_digest": approx_compiled.receipt.artifact_digest_sha256},
        )

        # RC-T015 / RC-I15: Scope-Bounded Claims
        in_scope_res = exec_engine_t011.execute(
            sim_spec_t002,
            [-2.0, 2.0],
            comp_mod.ExecutionMode.CLASSICAL_SIMULATION,
        )
        neg_t015_exec = _assert_probe_rejects(
            comp_mod.ScopeViolationError,
            lambda: exec_engine_t011.execute(
                sim_spec_t002,
                [99.0],
                comp_mod.ExecutionMode.CLASSICAL_SIMULATION,
            ),
            "RC-T015:out_of_domain_prediction",
        )
        neg_t015_rev = _assert_probe_rejects(
            eval_mod.ScopeBoundaryError,
            lambda: rev_engine_t003.evaluate_and_revise(
                hypothesis=formal_hyp_t003,
                metrics=bad_metrics_t003,
                verification_rmse_threshold=0.5,
                falsification_rmse_threshold=1.0,
                evaluated_scope_domain="relativistic_regime_v_gt_0.9c",
            ),
            "RC-T015:out_of_scope_claim",
        )
        _record(
            "RC-T015",
            "RC-I15",
            (f"RC-T015:positive:in_scope_exec={in_scope_res.execution_id}",),
            (neg_t015_exec, neg_t015_rev),
            {"execution_id": in_scope_res.execution_id},
        )

        # RC-T016 / RC-I16: Reproducibility Metadata
        input_digest_t016 = hashlib.sha256(f"inputs-t016-{seed}".encode()).hexdigest()
        repro_meta_t016 = comp_mod.ReproducibilityMetadata(
            seed=seed,
            model_version="0.1.0-draft",
            parameters=(("a", 2.0), ("c", 1.0)),
            input_digest_sha256=input_digest_t016,
        )
        repro_res_t016 = exec_engine_t011.execute(
            sim_spec_t002,
            [1.0],
            comp_mod.ExecutionMode.CLASSICAL_SIMULATION,
            reproducibility_metadata=repro_meta_t016,
            require_reproducibility_metadata=True,
        )
        neg_t016_missing = _assert_probe_rejects(
            comp_mod.MissingReproducibilityMetadataError,
            lambda: exec_engine_t011.execute(
                sim_spec_t002,
                [1.0],
                comp_mod.ExecutionMode.CLASSICAL_SIMULATION,
                require_reproducibility_metadata=True,
            ),
            "RC-T016:missing_reproducibility_metadata",
        )
        neg_t016_bad_hash = _assert_probe_rejects(
            comp_mod.MissingReproducibilityMetadataError,
            lambda: comp_mod.ReproducibilityMetadata(
                seed=seed,
                model_version="0.1.0-draft",
                parameters=(("a", 2.0),),
                input_digest_sha256="0" * 64,
            ),
            "RC-T016:zero_digest_reproducibility_metadata",
        )
        _record(
            "RC-T016",
            "RC-I16",
            (f"RC-T016:positive:repro_seed={seed},digest={input_digest_t016[:16]}",),
            (neg_t016_missing, neg_t016_bad_hash),
            {
                "execution_id": repro_res_t016.execution_id,
                "input_digest_sha256": input_digest_t016,
            },
        )

        rc_ac21_claims: tuple[Mapping[str, Any], ...] = (rc_ac21_claim_t003,)
        _, bundle_digest = _sha256_canonical(
            {
                "seed": seed,
                "test_executions": [item.to_dict() for item in test_executions],
                "rc_lab_001": lab_evidence.to_dict(),
                "rc_ac21_claims": [dict(claim) for claim in rc_ac21_claims],
            }
        )
        return EvidenceBundleInput(
            test_executions=tuple(test_executions),
            rc_lab_001=lab_evidence,
            external_independent_review=None,
            rc_ac21_claims=rc_ac21_claims,
            bundle_digest_sha256=bundle_digest,
        )


def collect_behavioral_evidence(seed: int = 42) -> EvidenceBundleInput:
    """Executa deterministicamente os 16 pares RC-T001..RC-T016 + RC-LAB-001 com SHA-256 real."""
    return CanonicalBehavioralEvidenceCollector().collect(seed=seed)


# ---------------------------------------------------------------------------
# Backend dinâmico conectado à Onda 1 com borda fail-closed em stdlib
# ---------------------------------------------------------------------------


class Wave1DynamicBackend:
    """Conecta dinamicamente aos módulos da Onda 1 quando presentes no ambiente."""

    def __init__(self) -> None:
        self._ir_mod, _ = _import_optional_module("reality_compiler.ir_contracts")
        self._compiler_mod, _ = _import_optional_module("reality_compiler.compiler_engine")
        self._eval_mod, _ = _import_optional_module("reality_compiler.evaluation_revision")
        self._lab002_mod, _ = _import_optional_module("reality_compiler.lab_002_mechanics_2d")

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
                "FAIL_CLOSED: 'hypothesis_id' deve ser uma string não vazia (RC-I07).",
                error_code="NON_FALSIFIABLE_HYPOTHESIS",
            )
        if not isinstance(statement, str) or not statement.strip():
            raise EpistemicRejectionError(
                "FAIL_CLOSED: 'statement' deve ser uma string não vazia (RC-I07).",
                error_code="NON_FALSIFIABLE_HYPOTHESIS",
            )
        if not isinstance(predicted_observable, str) or not predicted_observable.strip():
            raise EpistemicRejectionError(
                "FAIL_CLOSED: 'predicted_observable' deve ser uma string não vazia (RC-I07).",
                error_code="NON_FALSIFIABLE_HYPOTHESIS",
            )
        if not isinstance(criteria, list) or len(criteria) == 0:
            raise EpistemicRejectionError(
                f"FAIL_CLOSED: hipótese '{hypothesis_id}' rejeitada por ausência de "
                "falsification_criteria não vazio (RC-I07).",
                error_code="NON_FALSIFIABLE_HYPOTHESIS",
                details={"hypothesis_id": hypothesis_id, "invariant": "RC-I07"},
            )
        normalized_criteria: list[str] = []
        for item in criteria:
            if not isinstance(item, str) or not item.strip():
                raise EpistemicRejectionError(
                    f"FAIL_CLOSED: critério de falsificação vazio em '{hypothesis_id}' (RC-I07).",
                    error_code="NON_FALSIFIABLE_HYPOTHESIS",
                    details={"hypothesis_id": hypothesis_id, "invariant": "RC-I07"},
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
                "vvuq_status=FAILED (RC-I06).",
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
        raw_verification_threshold = payload.get("verification_rmse_threshold", 0.50)
        raw_falsification_threshold = payload.get("falsification_rmse_threshold", 1.00)
        if (
            isinstance(raw_verification_threshold, bool)
            or not isinstance(raw_verification_threshold, (int, float))
            or isinstance(raw_falsification_threshold, bool)
            or not isinstance(raw_falsification_threshold, (int, float))
        ):
            raise InvalidPayloadError(
                "Limiares inválidos: verification_rmse_threshold e falsification_rmse_threshold "
                "devem ser números finitos não negativos (rejeita bool/não-numérico)."
            )
        verification_threshold = float(raw_verification_threshold)
        falsification_threshold = float(raw_falsification_threshold)

        if (
            not math.isfinite(verification_threshold)
            or not math.isfinite(falsification_threshold)
            or verification_threshold < 0.0
            or falsification_threshold < 0.0
            or falsification_threshold < verification_threshold
        ):
            raise InvalidPayloadError(
                "Limiares inválidos: exige 0 <= verification_rmse_threshold <= falsification_rmse_threshold "
                "(finitos, sem NaN/Inf)."
            )

        # RC-I03 / RC-I08 / RC-I15 / RC-AC21: prova formal de software nunca promove validade empírica sem holdout.
        if holdout_evidence is None or not isinstance(holdout_evidence, Mapping):
            raise EpistemicRejectionError(
                "FAIL_CLOSED: prova formal de software "
                f"({software_formal_proof}) não pode promover validade empírica de "
                f"'{hypothesis_id}' sem evidência empírica independente em holdout selado "
                "(RC-I03/RC-I08/RC-I15/RC-AC21).",
                error_code="EMPIRICAL_CONFLATION_BLOCKED",
                details={
                    "hypothesis_id": hypothesis_id,
                    "software_formal_proof": software_formal_proof,
                    "invariants": ["RC-I03", "RC-I08", "RC-I15", "RC-AC21"],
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
            or not isinstance(rmse, (int, float))
            or isinstance(rmse, bool)
            or not math.isfinite(float(rmse))
            or float(rmse) < 0.0
            or not isinstance(max_abs_error, (int, float))
            or isinstance(max_abs_error, bool)
            or not math.isfinite(float(max_abs_error))
            or float(max_abs_error) < 0.0
        ):
            raise EpistemicRejectionError(
                "FAIL_CLOSED: evidência empírica de holdout inválida "
                "(sample_count > 0; rmse e max_abs_error finitos >= 0 sem bool/NaN/Inf) "
                "(RC-I03/RC-I08/RC-I15/RC-AC21).",
                error_code="EMPIRICAL_CONFLATION_BLOCKED",
                details={"hypothesis_id": hypothesis_id},
            )

        try:
            commitment_sha256 = require_strict_non_zero_sha256(
                commitment_sha256,
                "holdout_commitment_sha256",
                exc_cls=ValueError,
            )
            audit_token_hash = require_strict_non_zero_sha256(
                audit_token_hash,
                "audit_token_hash",
                exc_cls=ValueError,
            )
        except ValueError as exc:
            raise EpistemicRejectionError(
                "FAIL_CLOSED: evidência empírica de holdout sem ancoragem criptográfica SHA-256 "
                f"estrita (holdout_commitment_sha256, audit_token_hash) "
                f"(RC-I03/RC-I08/RC-I15/RC-AC21): {exc}",
                error_code="EMPIRICAL_CONFLATION_BLOCKED",
                details={"hypothesis_id": hypothesis_id},
            ) from exc

        rmse_val = float(rmse)
        max_err_val = float(max_abs_error)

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
                holdout_commitment_sha256=commitment_sha256,
                audit_token_hash=audit_token_hash,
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
                "holdout_commitment_sha256": commitment_sha256,
                "audit_token_hash": audit_token_hash,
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
            "holdout_commitment_sha256": commitment_sha256,
            "audit_token_hash": audit_token_hash,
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

    def run_rc_lab_002(self, *, seed: int = 42, dimensions: int = 2) -> dict[str, Any]:
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise InvalidPayloadError("Campo 'seed' deve ser um inteiro.")
        if isinstance(dimensions, bool) or not isinstance(dimensions, int):
            raise InvalidPayloadError("Campo 'dimensions' deve ser um inteiro.")
        if self._lab002_mod is None or not hasattr(self._lab002_mod, "run_rc_lab_002"):
            raise SubsystemUnavailableError(
                "FAIL_CLOSED: subsistema 'reality_compiler.lab_002_mechanics_2d' indisponível "
                "para executar o laboratório canônico RC-LAB-002.",
                error_code="SUBSYSTEM_UNAVAILABLE",
                details={
                    "missing_module": "reality_compiler.lab_002_mechanics_2d",
                    "required_symbol": "run_rc_lab_002",
                },
            )
        scope_err_cls = getattr(self._eval_mod, "ScopeBoundaryError", None)
        try:
            report = self._lab002_mod.run_rc_lab_002(seed=seed, dimensions=dimensions)
        except Exception as exc:
            if (scope_err_cls is not None and isinstance(exc, scope_err_cls)) or (
                type(exc).__name__ == "ScopeBoundaryError"
            ):
                raise EpistemicRejectionError(
                    str(exc),
                    error_code="DIMENSIONAL_SCOPE_REJECTED",
                    details={
                        "lab_id": "RC-LAB-002",
                        "dimensions": dimensions,
                        "allowed_dimensions": 2,
                    },
                ) from exc
            raise
        if hasattr(report, "to_dict"):
            return dict(report.to_dict())
        if isinstance(report, Mapping):
            return dict(report)
        raise InvalidPayloadError("Retorno inesperado de run_rc_lab_002.")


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

    def export_evidence(
        self,
        *,
        evidence: EvidenceBundleInput | Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Exporta JSON compatível com check_reality_compiler_gate.py --evidence."""
        resolved_evidence = evidence if evidence is not None else self._evidence
        return export_gate_evidence(backend=self._backend, evidence=resolved_evidence)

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
            f"{API_PREFIX}/lab/rc-lab-002": {"POST"},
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

            if path == f"{API_PREFIX}/lab/rc-lab-002":
                raw_seed = payload.get("seed", 42)
                if isinstance(raw_seed, bool) or not isinstance(raw_seed, int):
                    raise InvalidPayloadError("Campo 'seed' deve ser um inteiro.")
                raw_dimensions = payload.get("dimensions", 2)
                if isinstance(raw_dimensions, bool) or not isinstance(raw_dimensions, int):
                    raise InvalidPayloadError("Campo 'dimensions' deve ser um inteiro.")
                result = self._backend.run_rc_lab_002(seed=raw_seed, dimensions=raw_dimensions)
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


def _validate_max_body_bytes(max_body_bytes: int) -> int:
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or max_body_bytes <= 0
    ):
        raise ValueError("max_body_bytes deve ser um inteiro positivo.")
    return max_body_bytes


def _payload_too_large_response(*, received_bytes: int, max_body_bytes: int) -> ApiResponse:
    return ApiResponse(
        status_code=413,
        body={
            "error": {
                "code": "PAYLOAD_TOO_LARGE",
                "message": (
                    f"Corpo da requisição excede o limite máximo de {max_body_bytes} bytes."
                ),
                "details": {
                    "content_length": received_bytes,
                    "max_body_bytes": max_body_bytes,
                },
            }
        },
    )


_STRICT_CONTENT_LENGTH_RE = re.compile(r"\A[0-9]+\Z", flags=re.ASCII)
_STRICT_CHUNK_SIZE_HEX_RE = re.compile(rb"\A[0-9a-fA-F]+\Z")
_MAX_CHUNK_LINE_BYTES: int = 64
_MAX_CHUNK_COUNT: int = 1024
_MAX_CHUNK_WIRE_OVERHEAD_BYTES: int = 64


def _invalid_framing_response(
    message: str,
    *,
    details: Mapping[str, Any] | None = None,
) -> ApiResponse:
    return ApiResponse(
        status_code=400,
        body={
            "error": {
                "code": "INVALID_PAYLOAD",
                "message": message,
                "details": dict(details) if details is not None else {},
            }
        },
    )


def _decode_header_part(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode("latin-1")
    return value


def _extract_header_values(headers: Any, header_name: str) -> list[str]:
    if headers is None:
        return []
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        raw_values = get_all(header_name)
        return [str(_decode_header_part(val)) for val in raw_values] if raw_values else []
    getlist = getattr(headers, "getlist", None)
    if callable(getlist):
        raw_values = getlist(header_name)
        return [str(_decode_header_part(val)) for val in raw_values] if raw_values else []
    target = header_name.lower()
    if isinstance(headers, Mapping):
        extracted_map: list[str] = []
        for key, val in headers.items():
            decoded_key = _decode_header_part(key)
            if isinstance(decoded_key, str) and decoded_key.lower() == target:
                extracted_map.append(str(_decode_header_part(val)))
        return extracted_map
    if isinstance(headers, Iterable) and not isinstance(headers, (str, bytes, bytearray)):
        extracted: list[str] = []
        for item in headers:
            if (
                isinstance(item, Sequence)
                and not isinstance(item, (str, bytes, bytearray))
                and len(item) == 2
            ):
                decoded_key = _decode_header_part(item[0])
                if isinstance(decoded_key, str) and decoded_key.lower() == target:
                    extracted.append(str(_decode_header_part(item[1])))
        return extracted
    return []


def _validate_content_length_header(
    content_length_raw: str | None,
    *,
    max_body_bytes: int,
) -> tuple[int | None, ApiResponse | None]:
    if content_length_raw is None:
        return None, None
    validated_max = _validate_max_body_bytes(max_body_bytes)
    if not isinstance(content_length_raw, str):
        return None, _invalid_framing_response("Cabeçalho Content-Length inválido.")
    normalized = content_length_raw.strip(" \t")
    if not _STRICT_CONTENT_LENGTH_RE.fullmatch(normalized):
        return None, _invalid_framing_response("Cabeçalho Content-Length inválido.")
    content_length = int(normalized)
    if content_length > validated_max:
        return None, _payload_too_large_response(
            received_bytes=content_length,
            max_body_bytes=validated_max,
        )
    return content_length, None


def _validate_http_framing_headers(
    headers: Any,
    *,
    max_body_bytes: int,
) -> tuple[int | None, bool, ApiResponse | None]:
    """Valida enquadramento HTTP/1.1 (RFC 9112) para Content-Length e Transfer-Encoding.

    Retorna ``(content_length, is_chunked, error_response)``.
    """
    cl_values = _extract_header_values(headers, "Content-Length")
    te_values = _extract_header_values(headers, "Transfer-Encoding")

    if cl_values and te_values:
        return (
            None,
            False,
            _invalid_framing_response(
                "Cabeçalhos Content-Length e Transfer-Encoding não podem coexistir (RFC 9112)."
            ),
        )

    if len(cl_values) > 1:
        return (
            None,
            False,
            _invalid_framing_response(
                "Múltiplos cabeçalhos Content-Length não são permitidos (RFC 9112)."
            ),
        )

    if te_values:
        tokens: list[str] = []
        for raw_te in te_values:
            parts = raw_te.split(",")
            for part in parts:
                token = part.strip(" \t").lower()
                if not token:
                    return (
                        None,
                        False,
                        _invalid_framing_response("Cabeçalho Transfer-Encoding inválido."),
                    )
                tokens.append(token)
        if tokens != ["chunked"]:
            return (
                None,
                False,
                _invalid_framing_response(
                    "Cabeçalho Transfer-Encoding suportado apenas como 'chunked' único (RFC 9112)."
                ),
            )
        return None, True, None

    if len(cl_values) == 1:
        content_length, cl_error = _validate_content_length_header(
            cl_values[0],
            max_body_bytes=max_body_bytes,
        )
        return content_length, False, cl_error

    return None, False, None


def _read_chunked_body(
    rfile: Any,
    max_body_bytes: int,
    max_wire_bytes: int | None = None,
) -> tuple[bytes | None, ApiResponse | None]:
    """Lê corpo HTTP com Transfer-Encoding: chunked sob limites estritos fail-closed.

    Rejeita ``chunk-ext`` (``;...``), trailers não vazios após ``0\\r\\n`` e excessos
    de ``wire_bytes`` ou ``_MAX_CHUNK_COUNT`` com ``400 INVALID_PAYLOAD``.
    """
    validated_limit = _validate_max_body_bytes(max_body_bytes)
    if max_wire_bytes is None:
        validated_wire_limit = validated_limit * 2 + _MAX_CHUNK_WIRE_OVERHEAD_BYTES
    else:
        if (
            isinstance(max_wire_bytes, bool)
            or not isinstance(max_wire_bytes, int)
            or max_wire_bytes <= 0
        ):
            raise ValueError("max_wire_bytes deve ser um inteiro positivo.")
        validated_wire_limit = max_wire_bytes
    chunks: list[bytes] = []
    total_bytes = 0
    wire_bytes = 0
    chunk_count = 0

    while True:
        size_line = rfile.readline(_MAX_CHUNK_LINE_BYTES + 1)
        if not size_line:
            return None, _invalid_framing_response(
                "Corpo chunked truncado antes do terminador (RFC 9112)."
            )
        if len(size_line) > _MAX_CHUNK_LINE_BYTES or not size_line.endswith(b"\r\n"):
            return None, _invalid_framing_response(
                "Linha de tamanho chunked inválida ou sem CRLF (RFC 9112)."
            )
        wire_bytes += len(size_line)
        if wire_bytes > validated_wire_limit:
            return None, _invalid_framing_response(
                "Limite máximo de bytes de enquadramento chunked excedido (RFC 9112).",
                details={
                    "wire_bytes": wire_bytes,
                    "max_wire_bytes": validated_wire_limit,
                },
            )

        raw_line = size_line[:-2]
        if b"\r" in raw_line or b"\n" in raw_line:
            return None, _invalid_framing_response(
                "Linha de tamanho chunked malformada (RFC 9112)."
            )
        if b";" in raw_line:
            return None, _invalid_framing_response(
                "Extensões de chunk (chunk-ext) não são permitidas (RFC 9112)."
            )
        if not _STRICT_CHUNK_SIZE_HEX_RE.fullmatch(raw_line):
            return None, _invalid_framing_response(
                "Tamanho de chunk hexadecimal inválido (RFC 9112)."
            )

        chunk_size = int(raw_line.decode("ascii"), 16)
        if chunk_size == 0:
            trailer_end = rfile.read(2)
            wire_bytes += len(trailer_end)
            if len(trailer_end) != 2:
                return None, _invalid_framing_response(
                    "Corpo chunked truncado após o terminador 0\\r\\n (RFC 9112)."
                )
            if trailer_end != b"\r\n":
                return None, _invalid_framing_response(
                    "Trailers chunked não são permitidos após o terminador 0\\r\\n (RFC 9112)."
                )
            if wire_bytes > validated_wire_limit:
                return None, _invalid_framing_response(
                    "Limite máximo de bytes de enquadramento chunked excedido (RFC 9112).",
                    details={
                        "wire_bytes": wire_bytes,
                        "max_wire_bytes": validated_wire_limit,
                    },
                )
            return b"".join(chunks), None

        chunk_count += 1
        if chunk_count > _MAX_CHUNK_COUNT:
            return None, _invalid_framing_response(
                "Número máximo de chunks excedido (RFC 9112).",
                details={
                    "chunk_count": chunk_count,
                    "max_chunk_count": _MAX_CHUNK_COUNT,
                },
            )

        next_total = total_bytes + chunk_size
        if next_total > validated_limit:
            return None, _payload_too_large_response(
                received_bytes=next_total,
                max_body_bytes=validated_limit,
            )

        next_wire = wire_bytes + chunk_size + 2
        if next_wire > validated_wire_limit:
            return None, _invalid_framing_response(
                "Limite máximo de bytes de enquadramento chunked excedido (RFC 9112).",
                details={
                    "wire_bytes": next_wire,
                    "max_wire_bytes": validated_wire_limit,
                },
            )

        chunk_data = rfile.read(chunk_size)
        if len(chunk_data) != chunk_size:
            return None, _invalid_framing_response(
                "Corpo chunked truncado durante leitura de dados (RFC 9112)."
            )
        trailing_crlf = rfile.read(2)
        if trailing_crlf != b"\r\n":
            return None, _invalid_framing_response(
                "Terminador CRLF ausente após dados do chunk (RFC 9112)."
            )
        wire_bytes = next_wire
        chunks.append(chunk_data)
        total_bytes = next_total


def _make_request_handler(
    service: RealityCompilerService,
    *,
    quiet: bool,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> type[BaseHTTPRequestHandler]:
    validated_max_body_bytes = _validate_max_body_bytes(max_body_bytes)

    class _RealityCompilerHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if not quiet:
                super().log_message(format, *args)

        def _send_api_response(self, response: ApiResponse) -> None:
            raw_bytes = json.dumps(response.body, ensure_ascii=False, allow_nan=False).encode(
                "utf-8"
            )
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
            content_length, is_chunked, framing_error = _validate_http_framing_headers(
                self.headers,
                max_body_bytes=validated_max_body_bytes,
            )
            if framing_error is not None:
                self._send_api_response(framing_error)
                return
            raw_body: bytes | None = None
            if is_chunked:
                raw_body, chunked_error = _read_chunked_body(
                    self.rfile,
                    validated_max_body_bytes,
                )
                if chunked_error is not None:
                    self._send_api_response(chunked_error)
                    return
            elif content_length is not None and content_length > 0:
                raw_body = self.rfile.read(content_length)
                if len(raw_body) != content_length:
                    self._send_api_response(
                        _invalid_framing_response(
                            "Corpo da requisição truncado em relação ao cabeçalho Content-Length.",
                            details={
                                "content_length": content_length,
                                "received_bytes": len(raw_body),
                            },
                        )
                    )
                    return
            if raw_body:
                try:
                    decoded = loads_strict_json_object(
                        raw_body.decode("utf-8"), context="Corpo JSON"
                    )
                except (UnicodeDecodeError, ValueError) as exc:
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
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        self.service = service if service is not None else RealityCompilerService()
        self.max_body_bytes = _validate_max_body_bytes(max_body_bytes)
        handler_cls = _make_request_handler(
            self.service,
            quiet=quiet,
            max_body_bytes=self.max_body_bytes,
        )
        super().__init__(server_address, handler_cls)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


# ---------------------------------------------------------------------------
# Adaptador opcional lazy para FastAPI
# ---------------------------------------------------------------------------


def build_fastapi_app(
    service: RealityCompilerService,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> Any:
    """Cria adaptador lazy FastAPI para a superfície /reality-compiler/v1."""
    validated_max_body_bytes = _validate_max_body_bytes(max_body_bytes)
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

    async def _dispatch_post(subpath: str, request: Any) -> Any:
        headers = getattr(request, "headers", None)
        content_length, _, framing_error = _validate_http_framing_headers(
            headers,
            max_body_bytes=validated_max_body_bytes,
        )
        if framing_error is not None:
            return _to_json_response(framing_error)

        if hasattr(request, "stream"):
            chunks: list[bytes] = []
            total_bytes = 0
            async for chunk in request.stream():
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > validated_max_body_bytes:
                    return _to_json_response(
                        _payload_too_large_response(
                            received_bytes=total_bytes,
                            max_body_bytes=validated_max_body_bytes,
                        )
                    )
                chunks.append(chunk)
            raw = b"".join(chunks)
        else:
            raw = await request.body()
            if len(raw) > validated_max_body_bytes:
                return _to_json_response(
                    _payload_too_large_response(
                        received_bytes=len(raw),
                        max_body_bytes=validated_max_body_bytes,
                    )
                )

        if content_length is not None and len(raw) != content_length:
            return _to_json_response(
                _invalid_framing_response(
                    "Corpo da requisição truncado em relação ao cabeçalho Content-Length.",
                    details={
                        "content_length": content_length,
                        "received_bytes": len(raw),
                    },
                )
            )

        body_obj: Mapping[str, Any] | None = {}
        if raw:
            try:
                decoded = loads_strict_json_object(raw.decode("utf-8"), context="Corpo JSON")
            except (UnicodeDecodeError, ValueError) as exc:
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
            body_obj = decoded

        query_params_obj = getattr(request, "query_params", None)
        query_params = (
            tuple(query_params_obj.multi_items())
            if query_params_obj is not None and hasattr(query_params_obj, "multi_items")
            else ()
        )
        request_headers: tuple[tuple[str, str], ...]
        if isinstance(headers, Mapping):
            request_headers = tuple(headers.items())
        elif headers is not None:
            request_headers = tuple(
                (str(_decode_header_part(k)), str(_decode_header_part(v))) for k, v in headers
            )
        else:
            request_headers = ()
        return _to_json_response(
            service.handle(
                ApiRequest(
                    method="POST",
                    path=f"{API_PREFIX}/{subpath}",
                    body=body_obj,
                    headers=request_headers,
                    query_params=query_params,
                )
            )
        )

    _dispatch_post.__annotations__["subpath"] = str
    _dispatch_post.__annotations__["request"] = request_cls
    _dispatch_post.__annotations__["return"] = Any
    app.post(f"{API_PREFIX}/{{subpath:path}}")(_dispatch_post)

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
    p_readiness.add_argument(
        "--evidence",
        type=Path,
        default=None,
        help="Caminho opcional para arquivo JSON de EvidenceBundleInput.",
    )

    p_collect = subparsers.add_parser(
        "collect-evidence",
        help=(
            "Executa deterministicamente os 16 pares de probes RC-T001..RC-T016 e RC-LAB-001 "
            "para gerar um EvidenceBundleInput com digests SHA-256 reais."
        ),
    )
    p_collect.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Semente determinística para execução da suíte comportamental e RC-LAB-001 (padrão: 42).",
    )
    p_collect.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o JSON de EvidenceBundleInput coletado.",
    )

    p_export = subparsers.add_parser(
        "export-evidence",
        help=(
            "Emite JSON de evidências compatível com "
            "rafael-arkhe/arkhe/scripts/check_reality_compiler_gate.py --evidence."
        ),
    )
    p_export.add_argument(
        "--evidence",
        type=Path,
        default=None,
        help="Caminho opcional para arquivo JSON de EvidenceBundleInput.",
    )
    p_export.add_argument(
        "--run-suite",
        action="store_true",
        help=(
            "Executa o coletor comportamental RC-T001..RC-T016 + RC-LAB-001 antes de exportar "
            "o JSON de evidências do portão."
        ),
    )
    p_export.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Semente determinística utilizada em conjunto com --run-suite (padrão: 42).",
    )
    p_export.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para gravar o JSON exportado de evidências.",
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
        help="Valida critérios explícitos de falsificabilidade (RC-I07).",
    )
    p_hyp.add_argument(
        "--payload",
        required=True,
        help="JSON inline da hipótese ou '-' para ler de stdin.",
    )

    p_lab = subparsers.add_parser(
        "run-lab",
        help="Executa um laboratório canônico (RC-LAB-001 ou RC-LAB-002).",
    )
    p_lab.add_argument(
        "--lab",
        choices=("RC-LAB-001", "RC-LAB-002"),
        default="RC-LAB-001",
        help="Identificador do laboratório executável (padrão: RC-LAB-001).",
    )
    p_lab.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Semente determinística para o laboratório (padrão: 42).",
    )
    p_lab.add_argument(
        "--dimensions",
        type=int,
        default=2,
        help="Dimensionalidade de entrada para validação de escopo em RC-LAB-002 (padrão: 2).",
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
    p_serve.add_argument(
        "--max-body-bytes",
        type=int,
        default=DEFAULT_MAX_BODY_BYTES,
        help=(
            "Limite máximo em bytes para o corpo de requisições HTTP "
            f"(padrão: {DEFAULT_MAX_BODY_BYTES})."
        ),
    )

    return parser


def _load_cli_payload(raw_arg: str, stdin: TextIO) -> Mapping[str, Any]:
    raw_text = stdin.read() if raw_arg == "-" else raw_arg
    try:
        return loads_strict_json_object(raw_text, context="Payload JSON no CLI")
    except ValueError as exc:
        raise InvalidPayloadError(f"Payload JSON inválido no CLI: {exc}") from exc


def _load_evidence_file(evidence_path: Path | None) -> EvidenceBundleInput | None:
    if evidence_path is None:
        return None
    if not evidence_path.is_file():
        raise InvalidPayloadError(f"Arquivo de evidência não encontrado: {evidence_path}")
    try:
        raw_text = evidence_path.read_text(encoding="utf-8")
        parsed = loads_strict_json_object(raw_text, context="Arquivo de evidência")
    except (OSError, ValueError) as exc:
        raise InvalidPayloadError(f"Arquivo de evidência JSON inválido: {exc}") from exc
    return EvidenceBundleInput.from_mapping(parsed)


def _format_readiness_text(report: ReadinessReport) -> str:
    verified_count = sum(1 for c in report.checks if c.status is ComplianceStatus.VERIFIED_IN_SCOPE)
    tested_count = sum(1 for c in report.checks if c.status is ComplianceStatus.TESTED)
    implemented_count = sum(1 for c in report.checks if c.status is ComplianceStatus.IMPLEMENTED)
    lines = [
        f"Reality Compiler Readiness ({report.contract_version})",
        f"Veredito: {report.verdict.value}",
        (
            f"Critérios: VERIFIED_IN_SCOPE={verified_count}/{len(report.checks)} | "
            f"TESTED={tested_count} | IMPLEMENTED={implemented_count}"
        ),
    ]
    if report.missing_subsystems:
        lines.append(f"Subsistemas ausentes: {', '.join(report.missing_subsystems)}")
    if report.failing_criteria:
        lines.append(f"Critérios bloqueantes: {', '.join(report.failing_criteria)}")
    if report.pending_criteria:
        lines.append(
            f"Critérios pendentes (IMPLEMENTED_UNVERIFIED): {', '.join(report.pending_criteria)}"
        )
    if report.blocking_reasons:
        lines.append("Motivos de bloqueio:")
        for reason in report.blocking_reasons:
            lines.append(f"  - {reason}")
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
        try:
            cli_evidence = _load_evidence_file(args.evidence)
        except RealityCompilerServiceError as exc:
            err.write(
                json.dumps(
                    {"error": {"code": exc.error_code, "message": exc.message}},
                    allow_nan=False,
                )
                + "\n"
            )
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        report = svc.readiness(evidence=cli_evidence)
        if args.as_json:
            out.write(
                json.dumps(report.to_dict(), ensure_ascii=False, indent=2, allow_nan=False) + "\n"
            )
        else:
            out.write(_format_readiness_text(report) + "\n")
        if args.strict and report.verdict is ReadinessVerdict.FREEZE_NOT_AUTHORIZED:
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        return EXIT_OK

    if args.command == "collect-evidence":
        try:
            bundle = collect_behavioral_evidence(seed=args.seed)
        except (RealityCompilerServiceError, NotImplementedError) as exc:
            error_code = (
                exc.error_code
                if isinstance(exc, RealityCompilerServiceError)
                else "COLLECTOR_NOT_IMPLEMENTED"
            )
            error_message = (
                exc.message if isinstance(exc, RealityCompilerServiceError) else str(exc)
            )
            err.write(
                json.dumps(
                    {"error": {"code": error_code, "message": error_message}},
                    allow_nan=False,
                )
                + "\n"
            )
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        serialized_bundle = (
            json.dumps(bundle.to_dict(), ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        )
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(serialized_bundle, encoding="utf-8")
        out.write(serialized_bundle)
        return EXIT_OK

    if args.command == "export-evidence":
        try:
            if args.run_suite and args.evidence is not None:
                raise InvalidPayloadError(
                    "FAIL_CLOSED: não combine --run-suite e --evidence na mesma invocação."
                )
            if args.run_suite:
                cli_evidence = collect_behavioral_evidence(seed=args.seed)
            else:
                cli_evidence = _load_evidence_file(args.evidence)
            exported = svc.export_evidence(evidence=cli_evidence)
        except (RealityCompilerServiceError, NotImplementedError) as exc:
            error_code = (
                exc.error_code
                if isinstance(exc, RealityCompilerServiceError)
                else "COLLECTOR_NOT_IMPLEMENTED"
            )
            error_message = (
                exc.message if isinstance(exc, RealityCompilerServiceError) else str(exc)
            )
            err.write(
                json.dumps(
                    {"error": {"code": error_code, "message": error_message}},
                    allow_nan=False,
                )
                + "\n"
            )
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        serialized = json.dumps(exported, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        if args.output is not None:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(serialized, encoding="utf-8")
        out.write(serialized)
        return EXIT_OK

    if args.command == "ingest":
        try:
            payload = _load_cli_payload(args.payload, inp)
        except RealityCompilerServiceError as exc:
            err.write(
                json.dumps(
                    {"error": {"code": exc.error_code, "message": exc.message}},
                    allow_nan=False,
                )
                + "\n"
            )
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        resp = svc.handle(
            ApiRequest(method="POST", path=f"{API_PREFIX}/observations", body=payload)
        )
        target_stream = out if resp.status_code < 400 else err
        target_stream.write(json.dumps(resp.body, ensure_ascii=False, allow_nan=False) + "\n")
        return EXIT_OK if resp.status_code < 400 else EXIT_EPISTEMIC_OR_GATE_REJECTED

    if args.command == "validate-hypothesis":
        try:
            payload = _load_cli_payload(args.payload, inp)
        except RealityCompilerServiceError as exc:
            err.write(
                json.dumps(
                    {"error": {"code": exc.error_code, "message": exc.message}},
                    allow_nan=False,
                )
                + "\n"
            )
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        resp = svc.handle(
            ApiRequest(method="POST", path=f"{API_PREFIX}/hypotheses/validate", body=payload)
        )
        target_stream = out if resp.status_code < 400 else err
        target_stream.write(json.dumps(resp.body, ensure_ascii=False, allow_nan=False) + "\n")
        return EXIT_OK if resp.status_code < 400 else EXIT_EPISTEMIC_OR_GATE_REJECTED

    if args.command == "run-lab":
        if args.lab == "RC-LAB-002":
            resp = svc.handle(
                ApiRequest(
                    method="POST",
                    path=f"{API_PREFIX}/lab/rc-lab-002",
                    body={"seed": args.seed, "dimensions": args.dimensions},
                )
            )
        else:
            resp = svc.handle(
                ApiRequest(
                    method="POST",
                    path=f"{API_PREFIX}/lab/rc-lab-001",
                    body={"seed": args.seed},
                )
            )
        target_stream = out if resp.status_code < 400 else err
        target_stream.write(json.dumps(resp.body, ensure_ascii=False, allow_nan=False) + "\n")
        return EXIT_OK if resp.status_code < 400 else EXIT_EPISTEMIC_OR_GATE_REJECTED

    if args.command == "serve":
        try:
            validated_max_body_bytes = _validate_max_body_bytes(args.max_body_bytes)
        except ValueError as exc:
            err.write(
                json.dumps(
                    {"error": {"code": "INVALID_PAYLOAD", "message": str(exc)}},
                    ensure_ascii=False,
                    allow_nan=False,
                )
                + "\n"
            )
            return EXIT_EPISTEMIC_OR_GATE_REJECTED
        server = RealityCompilerHTTPServer(
            (args.host, args.port),
            service=svc,
            quiet=False,
            max_body_bytes=validated_max_body_bytes,
        )
        out.write(
            json.dumps(
                {
                    "status": "listening",
                    "base_url": server.base_url,
                    "api_prefix": API_PREFIX,
                    "contract_version": CONTRACT_VERSION,
                    "max_body_bytes": server.max_body_bytes,
                },
                ensure_ascii=False,
                allow_nan=False,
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
