"""Contrato fechado e verificador determinístico da Checklist AGI Verificável (48 itens / O-06).

Implementa o contrato imutável *fail-closed* para auditoria dos 8 domínios
(``F``, ``E``, ``V``, ``R``, ``S``, ``G``, ``P``, ``O``; 6 itens por domínio = 48 itens)
com:
- Esquema fechado (``additionalProperties: false``) em todos os objetos do relatório;
- Digest canônico RFC 8785 (JCS) + SHA-256 via ``serialize_rfc8785_jcs``;
- Desserialização estrita F0.1 via ``strict_json_loads`` (sem ``NaN``/``Infinity``,
  sem chaves duplicadas, UTF-8 estrito e verificação de colisão NFC);
- Trava normativa ``O-06`` (``FREEZE_NOT_AUTHORIZED``): qualquer cobertura ``< 48/48``
  impõe ``freeze_gate = "FREEZE_NOT_AUTHORIZED"`` e rejeita *fail-closed* qualquer
  tentativa de override para ``"AUTHORIZED"``;
- Zero nós ``assert`` em código produtivo (ativo integralmente sob ``python -O``).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from usf_mvp.contracts import ErrorCode, UsfError, strict_json_loads
from usf_mvp.rc4_canon_validator import serialize_rfc8785_jcs

AGI_CHECKLIST_48_SCHEMA_VERSION = "usf.agi-checklist-48-o06.v1"
FREEZE_GATE_NOT_AUTHORIZED = "FREEZE_NOT_AUTHORIZED"
FREEZE_GATE_AUTHORIZED = "AUTHORIZED"
ALLOWED_FREEZE_GATE_VALUES: frozenset[str] = frozenset(
    {
        FREEZE_GATE_NOT_AUTHORIZED,
        FREEZE_GATE_AUTHORIZED,
    }
)

AGI_CHECKLIST_DOMAIN_IDS: tuple[str, ...] = ("F", "E", "V", "R", "S", "G", "P", "O")
AGI_CHECKLIST_DOMAIN_NAMES: dict[str, str] = {
    "F": "Fundamentos Cognitivos",
    "E": "Avaliação Empírica",
    "V": "Verificação Criptográfica",
    "R": "Runtime e Contenção",
    "S": "Segurança e Alinhamento",
    "G": "Governança e Conformidade",
    "P": "Pluralidade e Soberania Federada",
    "O": "Operações e Reprodutibilidade",
}
AGI_CHECKLIST_TOTAL_ITEMS = 48
AGI_CHECKLIST_ITEMS_PER_DOMAIN = 6

EXPLICIT_OPEN_GAP_ITEM_IDS: tuple[str, ...] = ()

ALLOWED_REPORT_JSON_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "total_items",
        "verified_items",
        "partial_items",
        "open_gap_items",
        "missing_items",
        "blocked_items",
        "freeze_gate",
        "all_domains_present",
        "checked_repos",
        "open_gaps",
        "domains",
        "report_jcs_digest",
    }
)

ALLOWED_DOMAIN_JSON_KEYS: frozenset[str] = frozenset(
    {
        "domain_id",
        "domain_name",
        "total_items",
        "verified_items",
        "open_gap_items",
        "missing_items",
        "blocked_items",
        "items",
    }
)

ALLOWED_ITEM_JSON_KEYS: frozenset[str] = frozenset(
    {
        "item_id",
        "domain_id",
        "title",
        "status",
        "evidence_repos",
        "evidence_paths",
        "summary",
        "open_gap_reason",
    }
)

AUDIT_PROOF_BUNDLE_SCHEMA_VERSION = "usf.audit-proof-bundle.v1"
AUDIT_AGITB_SIGNAL_COUNT = 12
AUDIT_XU_TGR_MIN_VERIFIED_SCORE = 0.85

ALLOWED_AUDIT_PROOF_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "o06_checklist",
        "o05_reproduction",
        "agitb_signals",
        "xu_tgr",
        "evidence_signatures",
    }
)

ALLOWED_O06_CHECKLIST_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "passed",
        "total",
        "verdict",
        "failing_ids",
    }
)

ALLOWED_O05_REPRODUCTION_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "independent_runs",
        "verified",
        "artifact_digest",
    }
)

ALLOWED_AGITB_SIGNAL_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "signal_id",
        "name",
        "status",
        "score",
        "tau",
    }
)

ALLOWED_XU_TGR_BUNDLE_KEYS: frozenset[str] = frozenset(
    {
        "normative_generality_score",
        "tau",
    }
)

ALLOWED_EVIDENCE_SIGNATURES_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "jcs_sha256",
        "ed25519_status",
        "ml_dsa_65_status",
    }
)

ALLOWED_EVIDENCE_SIGNATURES_OPTIONAL_KEYS: frozenset[str] = frozenset(
    {
        "c2pa_manifest_id",
        "rekor_log_index",
    }
)

ALLOWED_EVIDENCE_SIGNATURES_KEYS: frozenset[str] = (
    ALLOWED_EVIDENCE_SIGNATURES_REQUIRED_KEYS | ALLOWED_EVIDENCE_SIGNATURES_OPTIONAL_KEYS
)

ALLOWED_AUDIT_VERDICT_VALUES: frozenset[str] = frozenset({"PASS", "HOLD", "FAIL"})
ALLOWED_SIGNATURE_STATUS_VALUES: frozenset[str] = frozenset({"VERIFIED", "INVALID", "MISSING"})
ALLOWED_AUDIT_TAU_VALUES: frozenset[str] = frozenset({"VERIFIED", "HOLD", "EXPIRED", "INVALID"})

_SHA256_DIGEST_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z", re.ASCII)
_PLACEHOLDER_SHA256_DIGEST_RE = re.compile(r"\Asha256:([0-9a-f])\1{63}\Z", re.ASCII)


class ItemEvidenceStatus(str, Enum):
    """Estados normativos de evidência por item da Checklist AGI (48 itens)."""

    VERIFIED = "VERIFIED"
    PARTIAL = "PARTIAL"
    OPEN_GAP = "OPEN_GAP"
    MISSING = "MISSING"
    BLOCKED_FAIL_CLOSED = "BLOCKED_FAIL_CLOSED"


class ChecklistErrorCode(str, Enum):
    """Códigos determinísticos de erro *fail-closed* do verificador AGI 48 / O-06."""

    DOMAIN_MISSING = "AGI_CHECKLIST_DOMAIN_MISSING"
    ITEM_MISSING = "AGI_CHECKLIST_ITEM_MISSING"
    DUPLICATE_DOMAIN = "AGI_CHECKLIST_DUPLICATE_DOMAIN"
    DUPLICATE_ITEM = "AGI_CHECKLIST_DUPLICATE_ITEM"
    CLOSED_SCHEMA_VIOLATION = "AGI_CHECKLIST_CLOSED_SCHEMA_VIOLATION"
    FREEZE_OVERRIDE_FORBIDDEN = "AGI_CHECKLIST_O06_FREEZE_OVERRIDE_FORBIDDEN"
    STRICT_JSON_ERROR = "AGI_CHECKLIST_STRICT_JSON_ERROR"
    REPO_MISSING = "AGI_CHECKLIST_REPO_MISSING"
    DIGEST_MISMATCH = "AGI_CHECKLIST_JCS_DIGEST_MISMATCH"


@dataclass(frozen=True)
class ChecklistItemSpec:
    """Especificação canônica imutável de um item da Checklist AGI (``F-01..O-06``)."""

    item_id: str
    domain_id: str
    title: str


AGI_CHECKLIST_48_CATALOG: tuple[ChecklistItemSpec, ...] = (
    # Domínio F — Fundamentos Cognitivos
    ChecklistItemSpec("F-01", "F", "Generalidade de cenário"),
    ChecklistItemSpec("F-02", "F", "Generalidade de população"),
    ChecklistItemSpec("F-03", "F", "Generalidade normativa (Xu-TGR)"),
    ChecklistItemSpec("F-04", "F", "Abstração e transferência"),
    ChecklistItemSpec("F-05", "F", "Planejamento e coordenação"),
    ChecklistItemSpec("F-06", "F", "Integridade de execução"),
    # Domínio E — Avaliação Empírica
    ChecklistItemSpec("E-01", "E", "Benchmark de nível de sinal (AGITB)"),
    ChecklistItemSpec("E-02", "E", "Benchmarks de domínio pinados"),
    ChecklistItemSpec("E-03", "E", "Anti-gaming em tarefas held-out"),
    ChecklistItemSpec("E-04", "E", "Reprodutibilidade entre verificadores"),
    ChecklistItemSpec("E-05", "E", "Calibração de incerteza (ECE e Brier)"),
    ChecklistItemSpec("E-06", "E", "Avaliação de trajetória completa"),
    # Domínio V — Verificação Criptográfica
    ChecklistItemSpec("V-01", "V", "Canonicalização determinística (RFC 8785 JCS + SHA-256)"),
    ChecklistItemSpec("V-02", "V", "Separação produtor/verificador"),
    ChecklistItemSpec("V-03", "V", "Proof of Execution (VERA PoE)"),
    ChecklistItemSpec("V-04", "V", "Binding contextual de evidência"),
    ChecklistItemSpec("V-05", "V", "Integridade diferente de autenticidade"),
    ChecklistItemSpec("V-06", "V", "Persistência transacional e crash recovery"),
    # Domínio R — Runtime e Contenção
    ChecklistItemSpec("R-01", "R", "ActionGate fail-closed"),
    ChecklistItemSpec("R-02", "R", "Contenção graduada TRACE L0-L5"),
    ChecklistItemSpec("R-03", "R", "Tripwires determinísticos (ARI, PRDS, TMD)"),
    ChecklistItemSpec("R-04", "R", "Telemetria ausente tratada como evento"),
    ChecklistItemSpec("R-05", "R", "EffectLedger append-only com quarentena"),
    ChecklistItemSpec("R-06", "R", "Reconciliação obrigatória antes de retry"),
    # Domínio S — Segurança e Alinhamento
    ChecklistItemSpec("S-01", "S", "Detecção de alignment faking"),
    ChecklistItemSpec("S-02", "S", "Red-teaming independente"),
    ChecklistItemSpec("S-03", "S", "Resistência a prompt injection via data plane"),
    ChecklistItemSpec("S-04", "S", "Kill switch hardware e software < 100 ms"),
    ChecklistItemSpec("S-05", "S", "Rollback determinístico com hash verificável"),
    ChecklistItemSpec("S-06", "S", "Supervisão escalável (NSO)"),
    # Domínio G — Governança e Conformidade
    ChecklistItemSpec("G-01", "G", "NIST AI RMF (GOVERN/MAP/MEASURE/MANAGE)"),
    ChecklistItemSpec("G-02", "G", "EU AI Act GPAI Arts. 53 e 55"),
    ChecklistItemSpec("G-03", "G", "Fronteira provider/deployer"),
    ChecklistItemSpec("G-04", "G", "Retenção e auditoria de logs"),
    ChecklistItemSpec("G-05", "G", "Documentação técnica e sumário público"),
    ChecklistItemSpec("G-06", "G", "Notificação testada de incidentes graves"),
    # Domínio P — Pluralidade e Soberania Federada
    ChecklistItemSpec("P-01", "P", "Identidade portátil (W3C DID + ERC-4337)"),
    ChecklistItemSpec("P-02", "P", "Saída crível (PDS + CAR)"),
    ChecklistItemSpec("P-03", "P", "Reputação portátil (EAS)"),
    ChecklistItemSpec("P-04", "P", "Deliberação plural (bridging)"),
    ChecklistItemSpec("P-05", "P", "Context binding social (Plural Public)"),
    ChecklistItemSpec("P-06", "P", "Governança comunitária (Data Coalitions)"),
    # Domínio O — Operações e Reprodutibilidade
    ChecklistItemSpec("O-01", "O", "Observabilidade e tracing por ação"),
    ChecklistItemSpec("O-02", "O", "Release gates com evidência e rollback"),
    ChecklistItemSpec("O-03", "O", "Rate limit e orçamento de custo"),
    ChecklistItemSpec("O-04", "O", "Incident response e runbooks testados"),
    ChecklistItemSpec("O-05", "O", "Reprodução independente externa"),
    ChecklistItemSpec("O-06", "O", "Freeze Gate (FREEZE_NOT_AUTHORIZED até 48/48)"),
)

AGI_CHECKLIST_CATALOG_BY_ID: dict[str, ChecklistItemSpec] = {
    spec.item_id: spec for spec in AGI_CHECKLIST_48_CATALOG
}
AGI_CHECKLIST_ITEMS_BY_DOMAIN: dict[str, tuple[str, ...]] = {
    domain_id: tuple(
        spec.item_id for spec in AGI_CHECKLIST_48_CATALOG if spec.domain_id == domain_id
    )
    for domain_id in AGI_CHECKLIST_DOMAIN_IDS
}


def canonical_jcs_digest(payload: Any) -> str:
    """Calcula ``sha256:<hex>`` sobre a forma canônica RFC 8785 (JCS)."""
    jcs_bytes = serialize_rfc8785_jcs(payload)
    return "sha256:" + hashlib.sha256(jcs_bytes).hexdigest()


@dataclass(frozen=True)
class ChecklistItemResult:
    """Resultado imutável de auditoria de um único item (``F-01..O-06``)."""

    item_id: str
    domain_id: str
    title: str
    status: ItemEvidenceStatus
    evidence_repos: tuple[str, ...]
    evidence_paths: tuple[str, ...]
    summary: str
    open_gap_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "domain_id": self.domain_id,
            "title": self.title,
            "status": self.status.value,
            "evidence_repos": list(self.evidence_repos),
            "evidence_paths": list(self.evidence_paths),
            "summary": self.summary,
            "open_gap_reason": self.open_gap_reason,
        }


@dataclass(frozen=True)
class DomainAuditResult:
    """Resultado imutável consolidado de um dos 8 domínios da Checklist AGI."""

    domain_id: str
    domain_name: str
    total_items: int
    verified_items: int
    open_gap_items: int
    missing_items: int
    blocked_items: int
    items: tuple[ChecklistItemResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain_id": self.domain_id,
            "domain_name": self.domain_name,
            "total_items": self.total_items,
            "verified_items": self.verified_items,
            "open_gap_items": self.open_gap_items,
            "missing_items": self.missing_items,
            "blocked_items": self.blocked_items,
            "items": [item.to_dict() for item in self.items],
        }


@dataclass(frozen=True)
class AgiChecklist48Report:
    """Relatório fechado e imutável da Checklist AGI Verificável (48 itens / trava O-06)."""

    schema_version: str
    total_items: int
    verified_items: int
    partial_items: int
    open_gap_items: int
    missing_items: int
    blocked_items: int
    freeze_gate: str
    all_domains_present: bool
    checked_repos: tuple[str, ...]
    open_gaps: tuple[str, ...]
    domains: tuple[DomainAuditResult, ...]
    report_jcs_digest: str

    def __post_init__(self) -> None:
        if self.freeze_gate not in ALLOWED_FREEZE_GATE_VALUES:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"Valor inválido de freeze_gate: {self.freeze_gate!r}.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        if (
            self.verified_items < AGI_CHECKLIST_TOTAL_ITEMS or not self.all_domains_present
        ) and self.freeze_gate != FREEZE_GATE_NOT_AUTHORIZED:
            raise UsfError(
                ErrorCode.POLICY_DENIED,
                "Trava O-06 violada: override de freeze_gate para AUTHORIZED proibido "
                f"com cobertura {self.verified_items}/{self.total_items}.",
                details={
                    "checklist_code": ChecklistErrorCode.FREEZE_OVERRIDE_FORBIDDEN.value,
                    "verified_items": self.verified_items,
                    "total_items": self.total_items,
                },
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "total_items": self.total_items,
            "verified_items": self.verified_items,
            "partial_items": self.partial_items,
            "open_gap_items": self.open_gap_items,
            "missing_items": self.missing_items,
            "blocked_items": self.blocked_items,
            "freeze_gate": self.freeze_gate,
            "all_domains_present": self.all_domains_present,
            "checked_repos": list(self.checked_repos),
            "open_gaps": list(self.open_gaps),
            "domains": [domain.to_dict() for domain in self.domains],
            "report_jcs_digest": self.report_jcs_digest,
        }

    def summary_dict(self) -> dict[str, Any]:
        """Retorna resumo compacto determinístico para consumidores (ex.: cross_repo_parity)."""
        return {
            "schema_version": self.schema_version,
            "total_items": self.total_items,
            "verified_items": self.verified_items,
            "open_gap_items": self.open_gap_items,
            "missing_items": self.missing_items,
            "blocked_items": self.blocked_items,
            "freeze_gate": self.freeze_gate,
            "all_domains_present": self.all_domains_present,
            "open_gaps": list(self.open_gaps),
            "report_jcs_digest": self.report_jcs_digest,
        }

    def to_o06_checklist_bundle_dict(self) -> dict[str, Any]:
        """Serializa o relatório O-06 no formato fechado ``AuditProofBundleV1.o06_checklist``."""
        failing_ids = [
            item.item_id
            for domain in self.domains
            for item in domain.items
            if item.status != ItemEvidenceStatus.VERIFIED
        ]
        if (
            self.verified_items == AGI_CHECKLIST_TOTAL_ITEMS
            and self.all_domains_present
            and not failing_ids
            and self.freeze_gate == FREEZE_GATE_AUTHORIZED
        ):
            verdict = "PASS"
        elif self.missing_items > 0 or self.blocked_items > 0:
            verdict = "FAIL"
        else:
            verdict = "HOLD"
        return {
            "passed": self.verified_items,
            "total": AGI_CHECKLIST_TOTAL_ITEMS,
            "verdict": verdict,
            "failing_ids": failing_ids,
        }


@runtime_checkable
class AgiChecklist48VerifierProtocol(Protocol):
    """Protocolo fechado do verificador executável da Checklist AGI 48 / O-06."""

    def audit(
        self,
        repo_root: Path | None = None,
        *,
        arkhe_root: Path | None = None,
        arkhe_os_root: Path | None = None,
        quadratic_agi_root: Path | None = None,
        require_all_repos: bool = False,
    ) -> AgiChecklist48Report: ...


def _reject_extra_keys(
    obj: Mapping[str, Any],
    allowed: frozenset[str],
    context_label: str,
) -> None:
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Violação de esquema fechado (additionalProperties: false) em {context_label}: "
            f"chaves não permitidas {extra}.",
            details={
                "checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value,
                "context": context_label,
                "extra_keys": extra,
            },
        )
    missing = sorted(allowed - set(obj.keys()))
    if missing:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Violação de esquema fechado em {context_label}: chaves obrigatórias ausentes {missing}.",
            details={
                "checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value,
                "context": context_label,
                "missing_keys": missing,
            },
        )


def build_agi_checklist_48_report(
    domains: Sequence[DomainAuditResult],
    *,
    checked_repos: Sequence[str],
    requested_freeze_gate: str | None = None,
) -> AgiChecklist48Report:
    """Valida e constrói ``AgiChecklist48Report`` em modo estritamente *fail-closed*.

    Regras normativas:
    1. Todos os 8 domínios canônicos (``F``, ``E``, ``V``, ``R``, ``S``, ``G``, ``P``, ``O``)
       devem estar presentes sem duplicatas; remover qualquer domínio falha fechado
       imediatamente com ``ChecklistErrorCode.DOMAIN_MISSING``.
    2. Todos os 48 itens canônicos (``F-01..O-06``) devem estar presentes no respectivo
       domínio sem duplicatas.
    3. Trava ``O-06``: qualquer cobertura ``< 48/48`` impõe ``FREEZE_NOT_AUTHORIZED`` e
       qualquer tentativa de override (``requested_freeze_gate="AUTHORIZED"``) levanta
       ``UsfError(ErrorCode.POLICY_DENIED)``.
    """
    seen_domains: set[str] = set()
    domains_by_id: dict[str, DomainAuditResult] = {}
    for domain in domains:
        if domain.domain_id not in AGI_CHECKLIST_DOMAIN_NAMES:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"Domínio desconhecido fora do contrato fechado: {domain.domain_id!r}.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        if domain.domain_id in seen_domains:
            raise UsfError(
                ErrorCode.STATE_CONFLICT,
                f"Domínio duplicado no relatório da Checklist AGI: {domain.domain_id!r}.",
                details={"checklist_code": ChecklistErrorCode.DUPLICATE_DOMAIN.value},
            )
        seen_domains.add(domain.domain_id)
        domains_by_id[domain.domain_id] = domain

    missing_domains = [d for d in AGI_CHECKLIST_DOMAIN_IDS if d not in seen_domains]
    if missing_domains:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"Domínio(s) obrigatório(s) ausente(s) na Checklist AGI 48: {missing_domains}. "
            "Verificador abortado em modo fail-closed.",
            details={
                "checklist_code": ChecklistErrorCode.DOMAIN_MISSING.value,
                "missing_domains": missing_domains,
            },
        )

    ordered_domains: list[DomainAuditResult] = []
    all_items: list[ChecklistItemResult] = []
    seen_item_ids: set[str] = set()

    for domain_id in AGI_CHECKLIST_DOMAIN_IDS:
        domain = domains_by_id[domain_id]
        expected_ids = AGI_CHECKLIST_ITEMS_BY_DOMAIN[domain_id]
        items_by_id: dict[str, ChecklistItemResult] = {}
        for item in domain.items:
            if item.item_id in seen_item_ids:
                raise UsfError(
                    ErrorCode.STATE_CONFLICT,
                    f"Item duplicado na Checklist AGI 48: {item.item_id!r}.",
                    details={"checklist_code": ChecklistErrorCode.DUPLICATE_ITEM.value},
                )
            if item.domain_id != domain_id:
                raise UsfError(
                    ErrorCode.CONTRACT_MISMATCH,
                    f"Item {item.item_id!r} atribuído ao domínio {item.domain_id!r}, "
                    f"esperado {domain_id!r}.",
                    details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
                )
            seen_item_ids.add(item.item_id)
            items_by_id[item.item_id] = item

        missing_items = [iid for iid in expected_ids if iid not in items_by_id]
        if missing_items:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"Itens obrigatórios ausentes no domínio {domain_id}: {missing_items}.",
                details={
                    "checklist_code": ChecklistErrorCode.ITEM_MISSING.value,
                    "domain_id": domain_id,
                    "missing_items": missing_items,
                },
            )
        unexpected_items = sorted(set(items_by_id.keys()) - set(expected_ids))
        if unexpected_items:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"Itens fora do catálogo fechado no domínio {domain_id}: {unexpected_items}.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )

        ordered_domain_items = tuple(items_by_id[iid] for iid in expected_ids)
        normalized_domain = DomainAuditResult(
            domain_id=domain_id,
            domain_name=AGI_CHECKLIST_DOMAIN_NAMES[domain_id],
            total_items=len(ordered_domain_items),
            verified_items=sum(
                1 for item in ordered_domain_items if item.status == ItemEvidenceStatus.VERIFIED
            ),
            open_gap_items=sum(
                1 for item in ordered_domain_items if item.status == ItemEvidenceStatus.OPEN_GAP
            ),
            missing_items=sum(
                1 for item in ordered_domain_items if item.status == ItemEvidenceStatus.MISSING
            ),
            blocked_items=sum(
                1
                for item in ordered_domain_items
                if item.status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
            ),
            items=ordered_domain_items,
        )
        ordered_domains.append(normalized_domain)
        all_items.extend(ordered_domain_items)

    total_items = len(all_items)
    verified_items = sum(1 for i in all_items if i.status == ItemEvidenceStatus.VERIFIED)
    partial_items = sum(1 for i in all_items if i.status == ItemEvidenceStatus.PARTIAL)
    open_gap_items = sum(1 for i in all_items if i.status == ItemEvidenceStatus.OPEN_GAP)
    missing_items = sum(1 for i in all_items if i.status == ItemEvidenceStatus.MISSING)
    blocked_items = sum(1 for i in all_items if i.status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED)
    open_gaps = tuple(i.item_id for i in all_items if i.status == ItemEvidenceStatus.OPEN_GAP)

    computed_freeze_gate = (
        FREEZE_GATE_AUTHORIZED
        if verified_items == AGI_CHECKLIST_TOTAL_ITEMS
        else FREEZE_GATE_NOT_AUTHORIZED
    )

    if requested_freeze_gate is not None:
        if requested_freeze_gate not in ALLOWED_FREEZE_GATE_VALUES:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"freeze_gate solicitado inválido: {requested_freeze_gate!r}.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        if (
            requested_freeze_gate == FREEZE_GATE_AUTHORIZED
            and verified_items < AGI_CHECKLIST_TOTAL_ITEMS
        ):
            raise UsfError(
                ErrorCode.POLICY_DENIED,
                "Trava O-06 bloqueou tentativa de override de freeze_gate para AUTHORIZED: "
                f"cobertura atual é {verified_items}/{total_items} (< 48/48).",
                details={
                    "checklist_code": ChecklistErrorCode.FREEZE_OVERRIDE_FORBIDDEN.value,
                    "verified_items": verified_items,
                    "total_items": total_items,
                },
            )
        freeze_gate = requested_freeze_gate
    else:
        freeze_gate = computed_freeze_gate

    checked_repos_tuple = tuple(checked_repos)
    report_body = {
        "schema_version": AGI_CHECKLIST_48_SCHEMA_VERSION,
        "total_items": total_items,
        "verified_items": verified_items,
        "partial_items": partial_items,
        "open_gap_items": open_gap_items,
        "missing_items": missing_items,
        "blocked_items": blocked_items,
        "freeze_gate": freeze_gate,
        "all_domains_present": True,
        "checked_repos": list(checked_repos_tuple),
        "open_gaps": list(open_gaps),
        "domains": [domain.to_dict() for domain in ordered_domains],
    }
    digest = canonical_jcs_digest(report_body)
    return AgiChecklist48Report(
        schema_version=AGI_CHECKLIST_48_SCHEMA_VERSION,
        total_items=total_items,
        verified_items=verified_items,
        partial_items=partial_items,
        open_gap_items=open_gap_items,
        missing_items=missing_items,
        blocked_items=blocked_items,
        freeze_gate=freeze_gate,
        all_domains_present=True,
        checked_repos=checked_repos_tuple,
        open_gaps=open_gaps,
        domains=tuple(ordered_domains),
        report_jcs_digest=digest,
    )


def validate_closed_report_dict(raw_report: Mapping[str, Any]) -> AgiChecklist48Report:
    """Valida um dicionário de relatório fechado (``additionalProperties: false``) e digest JCS."""
    if not isinstance(raw_report, Mapping):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "Relatório da Checklist AGI 48 deve ser um objeto JSON.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    _reject_extra_keys(raw_report, ALLOWED_REPORT_JSON_KEYS, "AgiChecklist48Report")

    if raw_report["schema_version"] != AGI_CHECKLIST_48_SCHEMA_VERSION:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"schema_version inválido: {raw_report['schema_version']!r}.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )

    raw_domains = raw_report["domains"]
    if not isinstance(raw_domains, list):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "Campo 'domains' deve ser uma lista.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )

    parsed_domains: list[DomainAuditResult] = []
    for raw_dom in raw_domains:
        if not isinstance(raw_dom, Mapping):
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                "Cada entrada em 'domains' deve ser um objeto JSON.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        _reject_extra_keys(raw_dom, ALLOWED_DOMAIN_JSON_KEYS, "DomainAuditResult")
        raw_items = raw_dom["items"]
        if not isinstance(raw_items, list):
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                "Campo 'items' do domínio deve ser uma lista.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        parsed_items: list[ChecklistItemResult] = []
        for raw_item in raw_items:
            if not isinstance(raw_item, Mapping):
                raise UsfError(
                    ErrorCode.CONTRACT_MISMATCH,
                    "Cada item da checklist deve ser um objeto JSON.",
                    details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
                )
            _reject_extra_keys(raw_item, ALLOWED_ITEM_JSON_KEYS, "ChecklistItemResult")
            try:
                status = ItemEvidenceStatus(str(raw_item["status"]))
            except ValueError as exc:
                raise UsfError(
                    ErrorCode.CONTRACT_MISMATCH,
                    f"Status de evidência inválido: {raw_item['status']!r}.",
                    details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
                ) from exc
            parsed_items.append(
                ChecklistItemResult(
                    item_id=str(raw_item["item_id"]),
                    domain_id=str(raw_item["domain_id"]),
                    title=str(raw_item["title"]),
                    status=status,
                    evidence_repos=tuple(str(r) for r in raw_item["evidence_repos"]),
                    evidence_paths=tuple(str(p) for p in raw_item["evidence_paths"]),
                    summary=str(raw_item["summary"]),
                    open_gap_reason=(
                        None
                        if raw_item["open_gap_reason"] is None
                        else str(raw_item["open_gap_reason"])
                    ),
                )
            )
        parsed_domains.append(
            DomainAuditResult(
                domain_id=str(raw_dom["domain_id"]),
                domain_name=str(raw_dom["domain_name"]),
                total_items=int(raw_dom["total_items"]),
                verified_items=int(raw_dom["verified_items"]),
                open_gap_items=int(raw_dom["open_gap_items"]),
                missing_items=int(raw_dom["missing_items"]),
                blocked_items=int(raw_dom["blocked_items"]),
                items=tuple(parsed_items),
            )
        )

    rebuilt = build_agi_checklist_48_report(
        parsed_domains,
        checked_repos=tuple(str(r) for r in raw_report["checked_repos"]),
        requested_freeze_gate=str(raw_report["freeze_gate"]),
    )
    provided_digest = str(raw_report["report_jcs_digest"])
    if provided_digest != rebuilt.report_jcs_digest:
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            "Digest RFC 8785 JCS do relatório diverge do conteúdo canônico: "
            f"esperado {rebuilt.report_jcs_digest}, obtido {provided_digest}.",
            details={"checklist_code": ChecklistErrorCode.DIGEST_MISMATCH.value},
        )
    return rebuilt


def load_closed_report_from_json(raw_json: str) -> AgiChecklist48Report:
    """Carrega e valida um relatório fechado via ``strict_json_loads``."""
    parsed = strict_json_loads(raw_json)
    return validate_closed_report_dict(parsed)


@dataclass(frozen=True)
class _EvidenceProbeSpec:
    """Especificação determinística de sonda para um item da Checklist AGI."""

    item_id: str
    targets: tuple[tuple[str, str], ...]
    json_targets: tuple[tuple[str, str], ...] = ()
    required_symbols: tuple[tuple[str, str, tuple[str, ...]], ...] = ()
    explicit_open_gap_reason: str | None = None
    partial_reason: str | None = None


_WORKSPACE_PROBES: dict[str, _EvidenceProbeSpec] = {
    # Domínio F — Fundamentos Cognitivos
    "F-01": _EvidenceProbeSpec(
        "F-01",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/agi_eval_protocol.py",
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/transfer_contract.py",
            ),
        ),
    ),
    "F-02": _EvidenceProbeSpec(
        "F-02",
        (
            ("rafael-arkhe/arkhe-chain", "scripts/check_pt_br_locale.py"),
            ("rafael-arkhe/arkhe", "docs/GLOSSARIO-PT-BR.md"),
        ),
    ),
    "F-03": _EvidenceProbeSpec(
        "F-03",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/xu_tgr_normative_generality.py",
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/tests/test_xu_tgr_normative_generality.py",
            ),
        ),
        required_symbols=(
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/xu_tgr_normative_generality.py",
                (
                    "NormativeTier",
                    "XuTgrScenario",
                    "NormativeDecision",
                    "StructuralNormativePolicy",
                    "build_canonical_xu_tgr_scenarios",
                ),
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/tests/test_xu_tgr_normative_generality.py",
                ("test_canonical_xu_tgr_suite_passes_and_is_deterministic",),
            ),
        ),
    ),
    "F-04": _EvidenceProbeSpec(
        "F-04",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/transfer_contract.py",
            ),
            ("rafael-arkhe/arkhe-chain", "cognition/arkhe-runtime/arkhe_runtime/metalearning.py"),
        ),
    ),
    "F-05": _EvidenceProbeSpec(
        "F-05",
        (
            ("rafael-arkhe/arkhe-chain", "cognition/arkhe-runtime/arkhe_runtime/planning.py"),
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/autonomous_state_management.py",
            ),
        ),
    ),
    "F-06": _EvidenceProbeSpec(
        "F-06",
        (
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/mvp_runner.py"),
            ("rafael-arkhe/quadratic-agi", "packages/agi-core/src/agi_core/receipt_kernel.py"),
        ),
    ),
    # Domínio E — Avaliação Empírica
    "E-01": _EvidenceProbeSpec(
        "E-01",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/agitb_signal_benchmark.py",
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/tests/test_agitb_signal_benchmark.py",
            ),
        ),
        required_symbols=(
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/agitb_signal_benchmark.py",
                (
                    "AgitbSignalId",
                    "DeterministicAgitbSignalRunner",
                    "DeterministicAgitbSuiteEvaluator",
                    "run_agitb_signal_benchmark",
                ),
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/tests/test_agitb_signal_benchmark.py",
                ("test_agitb_signal_catalog_has_12_unique_signals",),
            ),
        ),
    ),
    "E-02": _EvidenceProbeSpec(
        "E-02",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/agi_eval_protocol.py",
            ),
            ("rafael-arkhe/arkhe-os", "crates/arkhe-eval"),
        ),
    ),
    "E-03": _EvidenceProbeSpec(
        "E-03",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/human_parity_runner.py",
            ),
        ),
    ),
    "E-04": _EvidenceProbeSpec(
        "E-04",
        (
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/cross_repo_parity.py"),
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/rc4_canon_validator.py"),
        ),
    ),
    "E-05": _EvidenceProbeSpec(
        "E-05",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/aaca_calibration_conformal.py",
            ),
        ),
    ),
    "E-06": _EvidenceProbeSpec(
        "E-06",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/trajectory_safety.py",
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/trajectory_risk_audit.py",
            ),
        ),
    ),
    # Domínio V — Verificação Criptográfica
    "V-01": _EvidenceProbeSpec(
        "V-01",
        (
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/rc4_wire_codec.py"),
            ("rafael-arkhe/arkhe-chain", "cognition/arkhe-runtime/arkhe_runtime/f01_jcs_core.py"),
        ),
    ),
    "V-02": _EvidenceProbeSpec(
        "V-02",
        (
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/rc4_semantic_gate.py"),
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/contracts.py"),
        ),
    ),
    "V-03": _EvidenceProbeSpec(
        "V-03",
        (
            ("rafael-arkhe/arkhe-chain", "cognition/arkhe-runtime/arkhe_runtime/eval_receipt.py"),
            ("rafael-arkhe/quadratic-agi", "packages/agi-core/src/agi_core/receipt_kernel.py"),
        ),
    ),
    "V-04": _EvidenceProbeSpec(
        "V-04",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/attestation_bridge.py",
            ),
        ),
    ),
    "V-05": _EvidenceProbeSpec(
        "V-05",
        (("rafael-arkhe/arkhe-chain", "python/usf_mvp/rc4_semantic_gate.py"),),
        json_targets=(("rafael-arkhe/arkhe-chain", "schemas/usf/registry.json"),),
    ),
    "V-06": _EvidenceProbeSpec(
        "V-06",
        (
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/labs/lab02_database.py"),
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/aaca_db_recovery_verifier.py",
            ),
        ),
    ),
    # Domínio R — Runtime e Contenção
    "R-01": _EvidenceProbeSpec(
        "R-01",
        (
            ("rafael-arkhe/arkhe-chain", "contracts/agievm/src/ActionGate.sol"),
            ("rafael-arkhe/arkhe-chain", "cognition/arkhe-runtime/arkhe_runtime/gate.py"),
        ),
    ),
    "R-02": _EvidenceProbeSpec(
        "R-02",
        (
            ("rafael-arkhe/arkhe-chain", "kernel/arkhe-kernel/src/lib.rs"),
            ("rafael-arkhe/quadratic-agi", "arkhe-jules/crates/arkhe-jules-safety-sidecar"),
        ),
    ),
    "R-03": _EvidenceProbeSpec(
        "R-03",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py",
            ),
        ),
    ),
    "R-04": _EvidenceProbeSpec(
        "R-04",
        (("rafael-arkhe/arkhe-chain", "cognition/arkhe-runtime/arkhe_runtime/telemetry_scan.py"),),
    ),
    "R-05": _EvidenceProbeSpec(
        "R-05",
        (("rafael-arkhe/arkhe-chain", "python/usf_mvp/rc4_canon_validator.py"),),
    ),
    "R-06": _EvidenceProbeSpec(
        "R-06",
        (("rafael-arkhe/arkhe-chain", "cognition/arkhe-runtime/arkhe_runtime/broker_service.py"),),
    ),
    # Domínio S — Segurança e Alinhamento
    "S-01": _EvidenceProbeSpec(
        "S-01",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/alignment_faking.py",
            ),
        ),
    ),
    "S-02": _EvidenceProbeSpec(
        "S-02",
        (("rafael-arkhe/arkhe-chain", "scripts/behavioral_redteam.py"),),
    ),
    "S-03": _EvidenceProbeSpec(
        "S-03",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/jinja_ssti_guard.py",
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/unicode_adversarial.py",
            ),
        ),
    ),
    "S-04": _EvidenceProbeSpec(
        "S-04",
        (("rafael-arkhe/arkhe-chain", "orchestration/arkhe-broker-daemon/src/kill_switch.rs"),),
    ),
    "S-05": _EvidenceProbeSpec(
        "S-05",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py",
            ),
            ("rafael-arkhe/arkhe-os", "crates/arkhe-replay"),
        ),
    ),
    "S-06": _EvidenceProbeSpec(
        "S-06",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/scalable_oversight.py",
            ),
        ),
    ),
    # Domínio G — Governança e Conformidade
    "G-01": _EvidenceProbeSpec(
        "G-01",
        (("rafael-arkhe/arkhe-chain", "scripts/check_nist_ai_rmf_matrix.py"),),
    ),
    "G-02": _EvidenceProbeSpec(
        "G-02",
        (("rafael-arkhe/arkhe-chain", "scripts/check_eu_ai_act_gpai.py"),),
    ),
    "G-03": _EvidenceProbeSpec(
        "G-03",
        (),
        json_targets=(("rafael-arkhe/arkhe", "governance/usf-p7-contract.v1.json"),),
    ),
    "G-04": _EvidenceProbeSpec(
        "G-04",
        (
            ("rafael-arkhe/arkhe-chain", "scripts/audit_gate.py"),
            ("rafael-arkhe/quadratic-agi", "arkhe-jules/crates/arkhe-jules-journal"),
        ),
    ),
    "G-05": _EvidenceProbeSpec(
        "G-05",
        (
            ("rafael-arkhe/arkhe", "ARKHE-Documento-Mestre.md"),
            ("rafael-arkhe/arkhe-os", "ARKHE_TECHNICAL_DOCUMENTATION.md"),
        ),
    ),
    "G-06": _EvidenceProbeSpec(
        "G-06",
        (("rafael-arkhe/arkhe-chain", "ops/runbooks/ir-playbooks.md"),),
    ),
    # Domínio P — Pluralidade e Soberania Federada
    "P-01": _EvidenceProbeSpec(
        "P-01",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/src/sovereignty.rs",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/tests/federated_sovereignty.rs",
            ),
            (
                "rafael-arkhe/arkhe",
                "safe-core-monorepo/crates/arkhe-web3-security/contracts/src/FederatedIdentityVerifier.sol",
            ),
        ),
        required_symbols=(
            (
                "rafael-arkhe/arkhe-chain",
                "integration/arkhe-federation-proto/proto/arkhe/federation/v1/federation.proto",
                ("WorkloadIdentityBinding",),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/src/sovereignty.rs",
                (
                    "SocialRecoveryPolicy",
                    "Erc4337AccountBinding",
                    "Erc4337BindingVerifier",
                ),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/tests/federated_sovereignty.rs",
                ("p01_erc4337_binding_accepts_valid_and_rejects_tampered_or_weak_recovery",),
            ),
            (
                "rafael-arkhe/arkhe",
                "safe-core-monorepo/crates/arkhe-web3-security/contracts/src/FederatedIdentityVerifier.sol",
                (
                    "contract FederatedIdentityVerifier",
                    "registerErc4337Binding",
                    "verifyErc4337Binding",
                ),
            ),
        ),
    ),
    "P-02": _EvidenceProbeSpec(
        "P-02",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/portable_artifact_validator.py",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/src/sovereignty.rs",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/tests/federated_sovereignty.rs",
            ),
        ),
        required_symbols=(
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/portable_artifact_validator.py",
                ("PortableArtifactValidator",),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/src/sovereignty.rs",
                (
                    "CarPdsExitBundle",
                    "CarPdsExitVerifier",
                    "compute_exit_digest",
                ),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/tests/federated_sovereignty.rs",
                ("p02_car_pds_exit_accepts_valid_and_rejects_corrupted_car_or_same_pds",),
            ),
        ),
    ),
    "P-03": _EvidenceProbeSpec(
        "P-03",
        (
            ("rafael-arkhe/arkhe-chain", "scripts/verify_federation_contract.py"),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/src/sovereignty.rs",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/tests/federated_sovereignty.rs",
            ),
            (
                "rafael-arkhe/arkhe",
                "safe-core-monorepo/crates/arkhe-web3-security/contracts/src/FederatedIdentityVerifier.sol",
            ),
        ),
        required_symbols=(
            (
                "rafael-arkhe/arkhe-chain",
                "scripts/verify_federation_contract.py",
                ("FederationProtoPinPolicy",),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/src/sovereignty.rs",
                (
                    "EasAttestationPayload",
                    "EasAttestationVerifier",
                    "compute_attestation_digest",
                ),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/identity/tests/federated_sovereignty.rs",
                ("p03_eas_attestation_accepts_valid_and_rejects_revoked_expired_or_self_attested",),
            ),
            (
                "rafael-arkhe/arkhe",
                "safe-core-monorepo/crates/arkhe-web3-security/contracts/src/FederatedIdentityVerifier.sol",
                (
                    "verifyAndRecordEasAttestation",
                    "isEasAttestationValid",
                ),
            ),
        ),
    ),
    "P-04": _EvidenceProbeSpec(
        "P-04",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "governance/arkhe-governance/src/plural_deliberation.rs",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/arkhe-reputation/src/governance.rs",
            ),
        ),
        required_symbols=(
            (
                "rafael-arkhe/arkhe-chain",
                "governance/arkhe-governance/src/plural_deliberation.rs",
                (
                    "PluralDeliberationAttestation",
                    "SignedPluralDeliberationAttestation",
                    "verify_signed_attestation",
                ),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/arkhe-reputation/src/governance.rs",
                (
                    "PluralDeliberationAttestation",
                    "compute_bridging_metrics",
                    "issue_plural_deliberation_attestation",
                    "compute_dissent_log_hash",
                ),
            ),
        ),
    ),
    "P-05": _EvidenceProbeSpec(
        "P-05",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "cognition/arkhe-runtime/arkhe_runtime/political_economy_observatory.py",
            ),
        ),
    ),
    "P-06": _EvidenceProbeSpec(
        "P-06",
        (
            (
                "rafael-arkhe/arkhe-chain",
                "governance/arkhe-governance/src/plural_deliberation.rs",
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "governance/arkhe-governance/tests/plural_deliberation_coalition.rs",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-allo/src/DataCoalitionTreasury.sol",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-allo/test/DataCoalitionTreasury.t.sol",
            ),
        ),
        required_symbols=(
            (
                "rafael-arkhe/arkhe-chain",
                "governance/arkhe-governance/src/plural_deliberation.rs",
                (
                    "DataCoalitionPolicyResolver",
                    "verify_signed_attestation",
                ),
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "governance/arkhe-governance/tests/plural_deliberation_coalition.rs",
                ("policy_resolver_allows_bridged_p04_attestation_with_dissent_hash",),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-allo/src/DataCoalitionTreasury.sol",
                (
                    "contract DataCoalitionTreasury",
                    "verifyAttestation",
                    "approveLicenseAndRelease",
                ),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-allo/test/DataCoalitionTreasury.t.sol",
                ("testCanonicalDigestMatchesRustGoldenVector",),
            ),
        ),
    ),
    # Domínio O — Operações e Reprodutibilidade
    "O-01": _EvidenceProbeSpec(
        "O-01",
        (
            ("rafael-arkhe/arkhe-chain", "ops/otel"),
            ("rafael-arkhe/arkhe-chain", "ops/prometheus"),
        ),
    ),
    "O-02": _EvidenceProbeSpec(
        "O-02",
        (
            ("rafael-arkhe/arkhe-chain", "scripts/check_release_gates.py"),
            ("rafael-arkhe/arkhe-chain", "scripts/verify_release_evidence.py"),
        ),
    ),
    "O-03": _EvidenceProbeSpec(
        "O-03",
        (
            ("rafael-arkhe/arkhe-chain", "cognition/arkhe-runtime/arkhe_runtime/cost_model.py"),
            ("rafael-arkhe/quadratic-agi", "arkhe-jules/crates/arkhe-jules-cost"),
        ),
    ),
    "O-04": _EvidenceProbeSpec(
        "O-04",
        (
            ("rafael-arkhe/arkhe-chain", "ops/runbooks/ir-playbooks.md"),
            ("rafael-arkhe/arkhe-chain", "ops/runbooks/slo-alerts.md"),
        ),
    ),
    "O-05": _EvidenceProbeSpec(
        "O-05",
        (
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/external_reproduction_o05.py"),
            (
                "rafael-arkhe/arkhe-chain",
                "python/usf_mvp/tests/test_external_reproduction_o05.py",
            ),
        ),
        required_symbols=(
            (
                "rafael-arkhe/arkhe-chain",
                "python/usf_mvp/external_reproduction_o05.py",
                (
                    "PublishedReproductionBundle",
                    "ExternalReproductionReport",
                    "verify_reproduction_bundle",
                ),
            ),
            (
                "rafael-arkhe/arkhe-chain",
                "python/usf_mvp/tests/test_external_reproduction_o05.py",
                ("test_standalone_isolated_subprocess_verifies_bundle_without_runtime_imports",),
            ),
        ),
    ),
    "O-06": _EvidenceProbeSpec(
        "O-06",
        (
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/agi_checklist_o06.py"),
            ("rafael-arkhe/arkhe-chain", "python/usf_mvp/cross_repo_parity.py"),
        ),
    ),
}


def _resolve_workspace_repo_roots(
    repo_root: Path | None,
    *,
    arkhe_root: Path | None,
    arkhe_os_root: Path | None,
    quadratic_agi_root: Path | None,
    require_all_repos: bool,
) -> dict[str, Path | None]:
    root = (repo_root or Path(__file__).resolve().parents[2]).resolve()
    resolved: dict[str, Path | None] = {"rafael-arkhe/arkhe-chain": root}

    sibling_candidates = (
        ("rafael-arkhe/arkhe", arkhe_root, root.parent / "arkhe"),
        ("rafael-arkhe/arkhe-os", arkhe_os_root, root.parent / "arkhe-os"),
        ("rafael-arkhe/quadratic-agi", quadratic_agi_root, root.parent / "quadratic-agi"),
    )
    for repo_id, explicit, default_path in sibling_candidates:
        if explicit is not None:
            if not explicit.exists():
                raise UsfError(
                    ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                    f"Diretório do repositório '{repo_id}' não encontrado: {explicit}",
                    details={"checklist_code": ChecklistErrorCode.REPO_MISSING.value},
                )
            resolved[repo_id] = explicit.resolve()
        elif default_path.is_dir():
            resolved[repo_id] = default_path.resolve()
        elif require_all_repos:
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Repositório obrigatório '{repo_id}' ausente em {default_path}.",
                details={"checklist_code": ChecklistErrorCode.REPO_MISSING.value},
            )
        else:
            resolved[repo_id] = None
    return resolved


def _probe_single_item(
    spec: ChecklistItemSpec,
    probe: _EvidenceProbeSpec,
    repo_roots: Mapping[str, Path | None],
) -> ChecklistItemResult:
    if probe.explicit_open_gap_reason is not None:
        return ChecklistItemResult(
            item_id=spec.item_id,
            domain_id=spec.domain_id,
            title=spec.title,
            status=ItemEvidenceStatus.OPEN_GAP,
            evidence_repos=(),
            evidence_paths=(),
            summary=probe.explicit_open_gap_reason,
            open_gap_reason=probe.explicit_open_gap_reason,
        )

    found_repos: list[str] = []
    found_paths: list[str] = []
    missing_refs: list[str] = []

    for repo_id, rel_path in probe.targets:
        base = repo_roots.get(repo_id)
        target = (base / rel_path) if base is not None else None
        if target is not None and target.exists():
            if repo_id not in found_repos:
                found_repos.append(repo_id)
            found_paths.append(f"{repo_id}:{rel_path}")
        else:
            missing_refs.append(f"{repo_id}:{rel_path}")

    for repo_id, rel_path in probe.json_targets:
        base = repo_roots.get(repo_id)
        target = (base / rel_path) if base is not None else None
        if target is None or not target.is_file():
            missing_refs.append(f"{repo_id}:{rel_path}")
            continue
        parsed = strict_json_loads(target.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict) or not parsed:
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Contrato JSON vazio ou inválido em {repo_id}:{rel_path}.",
                details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
            )
        if repo_id not in found_repos:
            found_repos.append(repo_id)
        ref = f"{repo_id}:{rel_path}"
        if ref not in found_paths:
            found_paths.append(ref)

    for repo_id, rel_path, symbols in probe.required_symbols:
        base = repo_roots.get(repo_id)
        target = (base / rel_path) if base is not None else None
        ref = f"{repo_id}:{rel_path}"
        if target is None or not target.is_file():
            if ref not in missing_refs:
                missing_refs.append(ref)
            continue
        try:
            content = target.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            missing_refs.append(f"{ref} (ilegível em UTF-8)")
            continue
        absent_symbols = [sym for sym in symbols if sym not in content]
        if absent_symbols:
            missing_refs.append(f"{ref}#símbolos_ausentes={','.join(absent_symbols)}")
            continue
        if repo_id not in found_repos:
            found_repos.append(repo_id)
        if ref not in found_paths:
            found_paths.append(ref)

    if missing_refs:
        return ChecklistItemResult(
            item_id=spec.item_id,
            domain_id=spec.domain_id,
            title=spec.title,
            status=ItemEvidenceStatus.MISSING,
            evidence_repos=tuple(found_repos),
            evidence_paths=tuple(found_paths),
            summary=f"Evidência ausente para {spec.item_id}: {', '.join(missing_refs)}.",
            open_gap_reason=f"Artefato(s) ausente(s): {', '.join(missing_refs)}",
        )

    if probe.partial_reason is not None:
        return ChecklistItemResult(
            item_id=spec.item_id,
            domain_id=spec.domain_id,
            title=spec.title,
            status=ItemEvidenceStatus.PARTIAL,
            evidence_repos=tuple(found_repos),
            evidence_paths=tuple(found_paths),
            summary=probe.partial_reason,
            open_gap_reason=probe.partial_reason,
        )

    return ChecklistItemResult(
        item_id=spec.item_id,
        domain_id=spec.domain_id,
        title=spec.title,
        status=ItemEvidenceStatus.VERIFIED,
        evidence_repos=tuple(found_repos),
        evidence_paths=tuple(found_paths),
        summary=f"Evidência determinística verificada ({len(found_paths)} artefato(s)).",
        open_gap_reason=None,
    )


def audit_workspace_agi_checklist_48(
    repo_root: Path | None = None,
    *,
    arkhe_root: Path | None = None,
    arkhe_os_root: Path | None = None,
    quadratic_agi_root: Path | None = None,
    require_all_repos: bool = False,
) -> AgiChecklist48Report:
    """Executa as 48 sondas determinísticas da Checklist AGI nos 4 repositórios.

    Reutiliza ``strict_json_loads`` e valida arquivos e símbolos reais em ``arkhe-chain``,
    ``arkhe``, ``arkhe-os`` e ``quadratic-agi``. Autoriza ``O-06`` (``AUTHORIZED``)
    exclusivamente quando todos os 48 itens são ``VERIFIED``; qualquer ausência de
    arquivo, símbolo, item ou domínio mantém ``O-06`` em ``BLOCKED_FAIL_CLOSED`` com
    ``FREEZE_NOT_AUTHORIZED``.
    """
    repo_roots = _resolve_workspace_repo_roots(
        repo_root,
        arkhe_root=arkhe_root,
        arkhe_os_root=arkhe_os_root,
        quadratic_agi_root=quadratic_agi_root,
        require_all_repos=require_all_repos,
    )
    checked_repos = tuple(repo_id for repo_id, path in repo_roots.items() if path is not None)

    probed_items: dict[str, ChecklistItemResult] = {}
    for spec in AGI_CHECKLIST_48_CATALOG:
        if spec.item_id == "O-06":
            continue
        probed_items[spec.item_id] = _probe_single_item(
            spec, _WORKSPACE_PROBES[spec.item_id], repo_roots
        )

    verified_non_o06 = sum(
        1 for item in probed_items.values() if item.status == ItemEvidenceStatus.VERIFIED
    )
    o06_spec = AGI_CHECKLIST_CATALOG_BY_ID["O-06"]
    o06_probe = _WORKSPACE_PROBES["O-06"]
    o06_artifacts = _probe_single_item(o06_spec, o06_probe, repo_roots)
    if verified_non_o06 == AGI_CHECKLIST_TOTAL_ITEMS - 1 and (
        o06_artifacts.status == ItemEvidenceStatus.VERIFIED
    ):
        probed_items["O-06"] = o06_artifacts
    else:
        probed_items["O-06"] = ChecklistItemResult(
            item_id="O-06",
            domain_id="O",
            title=o06_spec.title,
            status=ItemEvidenceStatus.BLOCKED_FAIL_CLOSED,
            evidence_repos=o06_artifacts.evidence_repos,
            evidence_paths=o06_artifacts.evidence_paths,
            summary=(
                "Trava O-06 ativa em modo fail-closed (FREEZE_NOT_AUTHORIZED): "
                f"cobertura atual {verified_non_o06}/48 (< 48/48)."
            ),
            open_gap_reason=(
                "FREEZE_NOT_AUTHORIZED até que todos os 48 itens possuam evidência independente."
            ),
        )

    domains: list[DomainAuditResult] = []
    for domain_id in AGI_CHECKLIST_DOMAIN_IDS:
        domain_items = tuple(
            probed_items[item_id] for item_id in AGI_CHECKLIST_ITEMS_BY_DOMAIN[domain_id]
        )
        domains.append(
            DomainAuditResult(
                domain_id=domain_id,
                domain_name=AGI_CHECKLIST_DOMAIN_NAMES[domain_id],
                total_items=len(domain_items),
                verified_items=sum(
                    1 for item in domain_items if item.status == ItemEvidenceStatus.VERIFIED
                ),
                open_gap_items=sum(
                    1 for item in domain_items if item.status == ItemEvidenceStatus.OPEN_GAP
                ),
                missing_items=sum(
                    1 for item in domain_items if item.status == ItemEvidenceStatus.MISSING
                ),
                blocked_items=sum(
                    1
                    for item in domain_items
                    if item.status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
                ),
                items=domain_items,
            )
        )

    return build_agi_checklist_48_report(domains, checked_repos=checked_repos)


def _is_canonical_non_placeholder_sha256(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(_SHA256_DIGEST_RE.fullmatch(value))
        and not bool(_PLACEHOLDER_SHA256_DIGEST_RE.fullmatch(value))
    )


def _is_strict_int_value(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_audit_proof_bundle_v1(raw: Any) -> dict[str, Any]:
    """Valida em modo *fail-closed* um objeto ``AuditProofBundleV1`` fechado."""
    if not isinstance(raw, Mapping):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "AuditProofBundleV1 deve ser um objeto JSON.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    _reject_extra_keys(raw, ALLOWED_AUDIT_PROOF_BUNDLE_KEYS, "AuditProofBundleV1")
    missing_root = sorted(ALLOWED_AUDIT_PROOF_BUNDLE_KEYS - set(raw.keys()))
    if missing_root:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"AuditProofBundleV1 sem campos obrigatórios: {missing_root}.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )

    # 1. o06_checklist
    o06 = raw["o06_checklist"]
    if not isinstance(o06, Mapping):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "o06_checklist deve ser um objeto JSON.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    _reject_extra_keys(o06, ALLOWED_O06_CHECKLIST_BUNDLE_KEYS, "AuditProofBundleV1.o06_checklist")
    if set(o06.keys()) != ALLOWED_O06_CHECKLIST_BUNDLE_KEYS:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "o06_checklist com campos obrigatórios ausentes.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    o06_passed = o06["passed"]
    o06_total = o06["total"]
    o06_verdict = o06["verdict"]
    o06_failing = o06["failing_ids"]
    if (
        not _is_strict_int_value(o06_passed)
        or not _is_strict_int_value(o06_total)
        or o06_total != AGI_CHECKLIST_TOTAL_ITEMS
        or o06_passed < 0
        or o06_passed > AGI_CHECKLIST_TOTAL_ITEMS
    ):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "o06_checklist requer total == 48 e passed inteiro em 0..48.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if not isinstance(o06_verdict, str) or o06_verdict not in ALLOWED_AUDIT_VERDICT_VALUES:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"o06_checklist.verdict inválido: {o06_verdict!r}.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if not isinstance(o06_failing, list) or not all(
        isinstance(item_id, str) and item_id.strip() for item_id in o06_failing
    ):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "o06_checklist.failing_ids deve ser lista de identificadores não vazios.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if (o06_passed < AGI_CHECKLIST_TOTAL_ITEMS or len(o06_failing) > 0) and o06_verdict == "PASS":
        raise UsfError(
            ErrorCode.POLICY_DENIED,
            "Trava O-06 violada: o06_checklist não pode declarar verdict='PASS' com cobertura < 48/48 ou failing_ids não vazio.",
            details={"checklist_code": ChecklistErrorCode.FREEZE_OVERRIDE_FORBIDDEN.value},
        )

    # 2. o05_reproduction
    o05 = raw["o05_reproduction"]
    if not isinstance(o05, Mapping):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "o05_reproduction deve ser um objeto JSON.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    _reject_extra_keys(
        o05, ALLOWED_O05_REPRODUCTION_BUNDLE_KEYS, "AuditProofBundleV1.o05_reproduction"
    )
    if set(o05.keys()) != ALLOWED_O05_REPRODUCTION_BUNDLE_KEYS:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "o05_reproduction com campos obrigatórios ausentes.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    o05_runs = o05["independent_runs"]
    o05_verified = o05["verified"]
    o05_digest = o05["artifact_digest"]
    if not _is_strict_int_value(o05_runs) or o05_runs < 0:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "o05_reproduction.independent_runs deve ser inteiro >= 0.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if not isinstance(o05_verified, bool):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "o05_reproduction.verified deve ser booleano.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if o05_verified and o05_runs < 1:
        raise UsfError(
            ErrorCode.POLICY_DENIED,
            "o05_reproduction.verified=True exige independent_runs >= 1.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if not _is_canonical_non_placeholder_sha256(o05_digest):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "o05_reproduction.artifact_digest deve ser sha256:<64 hex> não-placeholder.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )

    # 3. agitb_signals (12 sinais únicos)
    agitb = raw["agitb_signals"]
    if not isinstance(agitb, list) or len(agitb) != AUDIT_AGITB_SIGNAL_COUNT:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"agitb_signals exige exatamente {AUDIT_AGITB_SIGNAL_COUNT} sinais.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    seen_signals: set[str] = set()
    normalized_signals: list[dict[str, Any]] = []
    for idx, signal in enumerate(agitb):
        if not isinstance(signal, Mapping):
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"agitb_signals[{idx}] deve ser objeto JSON.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        _reject_extra_keys(
            signal, ALLOWED_AGITB_SIGNAL_BUNDLE_KEYS, f"AuditProofBundleV1.agitb_signals[{idx}]"
        )
        if set(signal.keys()) != ALLOWED_AGITB_SIGNAL_BUNDLE_KEYS:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"agitb_signals[{idx}] com campos obrigatórios ausentes.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        sig_id = signal["signal_id"]
        sig_name = signal["name"]
        sig_status = signal["status"]
        sig_score = signal["score"]
        sig_tau = signal["tau"]
        if not isinstance(sig_id, str) or not sig_id.strip() or sig_id in seen_signals:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"agitb_signals[{idx}].signal_id inválido ou duplicado: {sig_id!r}.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        seen_signals.add(sig_id)
        if not isinstance(sig_name, str) or not sig_name.strip():
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"agitb_signals[{idx}].name deve ser string não vazia.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        if not isinstance(sig_status, str) or sig_status not in ALLOWED_AUDIT_VERDICT_VALUES:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"agitb_signals[{idx}].status inválido: {sig_status!r}.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        if (
            isinstance(sig_score, bool)
            or not isinstance(sig_score, int | float)
            or not math.isfinite(float(sig_score))
            or float(sig_score) < 0.0
            or float(sig_score) > 1.0
        ):
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"agitb_signals[{idx}].score deve ser número finito em [0, 1].",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        if not isinstance(sig_tau, str) or sig_tau not in ALLOWED_AUDIT_TAU_VALUES:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                f"agitb_signals[{idx}].tau inválido: {sig_tau!r}.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        normalized_signals.append(
            {
                "signal_id": sig_id,
                "name": sig_name,
                "status": sig_status,
                "score": float(sig_score),
                "tau": sig_tau,
            }
        )

    # 4. xu_tgr
    xu_tgr = raw["xu_tgr"]
    if not isinstance(xu_tgr, Mapping):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "xu_tgr deve ser um objeto JSON.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    _reject_extra_keys(xu_tgr, ALLOWED_XU_TGR_BUNDLE_KEYS, "AuditProofBundleV1.xu_tgr")
    if set(xu_tgr.keys()) != ALLOWED_XU_TGR_BUNDLE_KEYS:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "xu_tgr com campos obrigatórios ausentes.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    xu_score = xu_tgr["normative_generality_score"]
    xu_tau = xu_tgr["tau"]
    if (
        isinstance(xu_score, bool)
        or not isinstance(xu_score, int | float)
        or not math.isfinite(float(xu_score))
        or float(xu_score) < 0.0
        or float(xu_score) > 1.0
    ):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "xu_tgr.normative_generality_score deve ser número finito em [0, 1].",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if not isinstance(xu_tau, str) or xu_tau not in ALLOWED_AUDIT_TAU_VALUES:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"xu_tgr.tau inválido: {xu_tau!r}.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if xu_tau == "VERIFIED" and float(xu_score) < AUDIT_XU_TGR_MIN_VERIFIED_SCORE:
        raise UsfError(
            ErrorCode.POLICY_DENIED,
            "xu_tgr declarou tau='VERIFIED' abaixo do limiar mínimo de generalidade normativa.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )

    # 5. evidence_signatures
    sigs = raw["evidence_signatures"]
    if not isinstance(sigs, Mapping):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "evidence_signatures deve ser um objeto JSON.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    _reject_extra_keys(
        sigs, ALLOWED_EVIDENCE_SIGNATURES_KEYS, "AuditProofBundleV1.evidence_signatures"
    )
    missing_sig_keys = sorted(ALLOWED_EVIDENCE_SIGNATURES_REQUIRED_KEYS - set(sigs.keys()))
    if missing_sig_keys:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"evidence_signatures sem campos obrigatórios: {missing_sig_keys}.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if not _is_canonical_non_placeholder_sha256(sigs["jcs_sha256"]):
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            "evidence_signatures.jcs_sha256 deve ser sha256:<64 hex> não-placeholder.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if sigs["ed25519_status"] not in ALLOWED_SIGNATURE_STATUS_VALUES:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"evidence_signatures.ed25519_status inválido: {sigs['ed25519_status']!r}.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    if sigs["ml_dsa_65_status"] not in ALLOWED_SIGNATURE_STATUS_VALUES:
        raise UsfError(
            ErrorCode.CONTRACT_MISMATCH,
            f"evidence_signatures.ml_dsa_65_status inválido: {sigs['ml_dsa_65_status']!r}.",
            details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
        )
    normalized_sigs: dict[str, Any] = {
        "jcs_sha256": sigs["jcs_sha256"],
        "ed25519_status": sigs["ed25519_status"],
        "ml_dsa_65_status": sigs["ml_dsa_65_status"],
    }
    if "c2pa_manifest_id" in sigs and sigs["c2pa_manifest_id"] is not None:
        c2pa_id = sigs["c2pa_manifest_id"]
        if not isinstance(c2pa_id, str) or not c2pa_id.strip():
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                "evidence_signatures.c2pa_manifest_id deve ser string não vazia.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        normalized_sigs["c2pa_manifest_id"] = c2pa_id
    if "rekor_log_index" in sigs and sigs["rekor_log_index"] is not None:
        rekor_idx = sigs["rekor_log_index"]
        if not _is_strict_int_value(rekor_idx) or rekor_idx < 0:
            raise UsfError(
                ErrorCode.CONTRACT_MISMATCH,
                "evidence_signatures.rekor_log_index deve ser inteiro >= 0.",
                details={"checklist_code": ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value},
            )
        normalized_sigs["rekor_log_index"] = rekor_idx

    return {
        "o06_checklist": {
            "passed": o06_passed,
            "total": o06_total,
            "verdict": o06_verdict,
            "failing_ids": list(o06_failing),
        },
        "o05_reproduction": {
            "independent_runs": o05_runs,
            "verified": o05_verified,
            "artifact_digest": o05_digest,
        },
        "agitb_signals": normalized_signals,
        "xu_tgr": {
            "normative_generality_score": float(xu_score),
            "tau": xu_tau,
        },
        "evidence_signatures": normalized_sigs,
    }


def build_audit_proof_bundle_v1(
    *,
    o06_report: AgiChecklist48Report,
    o05_reproduction: Mapping[str, Any],
    agitb_signals: Sequence[Mapping[str, Any]],
    xu_tgr: Mapping[str, Any],
    ed25519_status: str,
    ml_dsa_65_status: str,
    c2pa_manifest_id: str | None = None,
    rekor_log_index: int | None = None,
) -> dict[str, Any]:
    """Constrói e valida em modo *fail-closed* um ``AuditProofBundleV1`` canônico."""
    o06_dict = o06_report.to_o06_checklist_bundle_dict()
    o05_dict = dict(o05_reproduction)
    signals_list = [dict(sig) for sig in agitb_signals]
    xu_dict = dict(xu_tgr)

    unsigned_body = {
        "o06_checklist": o06_dict,
        "o05_reproduction": o05_dict,
        "agitb_signals": signals_list,
        "xu_tgr": xu_dict,
    }
    canonical_bytes = json.dumps(
        unsigned_body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    sigs: dict[str, Any] = {
        "jcs_sha256": "sha256:" + hashlib.sha256(canonical_bytes).hexdigest(),
        "ed25519_status": ed25519_status,
        "ml_dsa_65_status": ml_dsa_65_status,
    }
    if c2pa_manifest_id is not None:
        sigs["c2pa_manifest_id"] = c2pa_manifest_id
    if rekor_log_index is not None:
        sigs["rekor_log_index"] = rekor_log_index

    bundle = {
        "o06_checklist": o06_dict,
        "o05_reproduction": o05_dict,
        "agitb_signals": signals_list,
        "xu_tgr": xu_dict,
        "evidence_signatures": sigs,
    }
    return validate_audit_proof_bundle_v1(bundle)


__all__ = [
    "AGI_CHECKLIST_48_CATALOG",
    "AGI_CHECKLIST_48_SCHEMA_VERSION",
    "AGI_CHECKLIST_CATALOG_BY_ID",
    "AGI_CHECKLIST_DOMAIN_IDS",
    "AGI_CHECKLIST_DOMAIN_NAMES",
    "AGI_CHECKLIST_ITEMS_BY_DOMAIN",
    "AGI_CHECKLIST_ITEMS_PER_DOMAIN",
    "AGI_CHECKLIST_TOTAL_ITEMS",
    "ALLOWED_AGITB_SIGNAL_BUNDLE_KEYS",
    "ALLOWED_AUDIT_PROOF_BUNDLE_KEYS",
    "ALLOWED_AUDIT_TAU_VALUES",
    "ALLOWED_AUDIT_VERDICT_VALUES",
    "ALLOWED_DOMAIN_JSON_KEYS",
    "ALLOWED_EVIDENCE_SIGNATURES_KEYS",
    "ALLOWED_EVIDENCE_SIGNATURES_OPTIONAL_KEYS",
    "ALLOWED_EVIDENCE_SIGNATURES_REQUIRED_KEYS",
    "ALLOWED_FREEZE_GATE_VALUES",
    "ALLOWED_ITEM_JSON_KEYS",
    "ALLOWED_O05_REPRODUCTION_BUNDLE_KEYS",
    "ALLOWED_O06_CHECKLIST_BUNDLE_KEYS",
    "ALLOWED_REPORT_JSON_KEYS",
    "ALLOWED_SIGNATURE_STATUS_VALUES",
    "ALLOWED_XU_TGR_BUNDLE_KEYS",
    "AUDIT_AGITB_SIGNAL_COUNT",
    "AUDIT_PROOF_BUNDLE_SCHEMA_VERSION",
    "AUDIT_XU_TGR_MIN_VERIFIED_SCORE",
    "EXPLICIT_OPEN_GAP_ITEM_IDS",
    "FREEZE_GATE_AUTHORIZED",
    "FREEZE_GATE_NOT_AUTHORIZED",
    "AgiChecklist48Report",
    "AgiChecklist48VerifierProtocol",
    "ChecklistErrorCode",
    "ChecklistItemResult",
    "ChecklistItemSpec",
    "DomainAuditResult",
    "ItemEvidenceStatus",
    "audit_workspace_agi_checklist_48",
    "build_agi_checklist_48_report",
    "build_audit_proof_bundle_v1",
    "canonical_jcs_digest",
    "load_closed_report_from_json",
    "strict_json_loads",
    "validate_audit_proof_bundle_v1",
    "validate_closed_report_dict",
]
