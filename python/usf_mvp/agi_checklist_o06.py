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
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from usf_mvp.contracts import ErrorCode, UsfError
from usf_mvp.rc4_canon_validator import serialize_rfc8785_jcs

try:  # pragma: no cover - usado quando cognition/arkhe-runtime está no sys.path
    from arkhe_runtime.f01_jcs_core import strict_json_loads as _runtime_strict_json_loads
except ImportError:
    _runtime_strict_json_loads = None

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


def _validate_strict_utf8_recursive(value: Any) -> None:
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"String JSON inválida em UTF-8 estrito: {value!r}",
                details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
            ) from exc
    elif isinstance(value, list):
        for item in value:
            _validate_strict_utf8_recursive(item)
    elif isinstance(value, dict):
        for item in value.values():
            _validate_strict_utf8_recursive(item)


def strict_json_loads(raw: str) -> Any:
    """Desserializa JSON estritamente sob disciplina F0.1 (fail-closed).

    Reutiliza ``arkhe_runtime.f01_jcs_core.strict_json_loads`` quando disponível no
    ``sys.path`` e mantém implementação equivalente embutida para execução isolada
    com ``PYTHONPATH=python``.
    """
    if not isinstance(raw, str):
        raise UsfError(
            ErrorCode.INVALID_INPUT,
            f"Entrada JSON estrita deve ser str, obtido {type(raw).__name__}.",
            details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
        )
    if _runtime_strict_json_loads is not None:
        try:
            return _runtime_strict_json_loads(raw)
        except Exception as exc:
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Falha na desserialização JSON estrita F0.1: {exc}",
                details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
            ) from exc

    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            "Entrada JSON inválida em UTF-8 estrito (surrogate proibido).",
            details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
        ) from exc

    def _reject_non_finite_constant(token: str) -> Any:
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"Constante JSON não finita proibida sob disciplina F0.1: {token!r}",
            details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
        )

    def _parse_strict_finite_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise UsfError(
                ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                f"Literal numérico JSON não finito (overflow IEEE-754) proibido: {token!r}",
                details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
            )
        return val

    def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_raw_keys: set[str] = set()
        for key, value in pairs:
            normalized_key = unicodedata.normalize("NFC", key)
            if key in seen_raw_keys:
                raise UsfError(
                    ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                    f"Chave JSON duplicada proibida sob disciplina F0.1: {key!r}",
                    details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
                )
            if normalized_key in result:
                raise UsfError(
                    ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
                    f"Colisão de chaves JSON após normalização NFC proibida: {normalized_key!r}",
                    details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
                )
            seen_raw_keys.add(key)
            result[normalized_key] = value
        return result

    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_strict_finite_float,
            object_pairs_hook=_strict_object_pairs_hook,
        )
    except UsfError:
        raise
    except json.JSONDecodeError as exc:
        raise UsfError(
            ErrorCode.ARTIFACT_INTEGRITY_FAILURE,
            f"JSON inválido rejeitado em modo fail-closed: {exc}",
            details={"checklist_code": ChecklistErrorCode.STRICT_JSON_ERROR.value},
        ) from exc

    _validate_strict_utf8_recursive(parsed)
    return parsed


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
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/arkhe-reputation/src/bridging.rs",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/arkhe-reputation/tests/bridging_integration.rs",
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-allo/src/DataCoalitionRoyaltyTreasury.sol",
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
                    "compute_dissent_log_hash",
                ),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/arkhe-reputation/src/bridging.rs",
                (
                    "BridgingEvaluator",
                    "BridgingPolicy",
                    "DeliberationOutcome",
                    "evaluate_bridging",
                ),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-monorepo/packages/arkhe-reputation/tests/bridging_integration.rs",
                (
                    "polarizing_majority_fails_bridging_while_cross_group_statement_passes_and_preserves_dissent",
                ),
            ),
            (
                "rafael-arkhe/arkhe",
                "arkhe-allo/src/DataCoalitionRoyaltyTreasury.sol",
                (
                    "contract DataCoalitionRoyaltyTreasury",
                    "IPluralDeliberationVerifier",
                    "anchorBridgingApproval",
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


__all__ = [
    "AGI_CHECKLIST_48_CATALOG",
    "AGI_CHECKLIST_48_SCHEMA_VERSION",
    "AGI_CHECKLIST_CATALOG_BY_ID",
    "AGI_CHECKLIST_DOMAIN_IDS",
    "AGI_CHECKLIST_DOMAIN_NAMES",
    "AGI_CHECKLIST_ITEMS_BY_DOMAIN",
    "AGI_CHECKLIST_ITEMS_PER_DOMAIN",
    "AGI_CHECKLIST_TOTAL_ITEMS",
    "ALLOWED_DOMAIN_JSON_KEYS",
    "ALLOWED_FREEZE_GATE_VALUES",
    "ALLOWED_ITEM_JSON_KEYS",
    "ALLOWED_REPORT_JSON_KEYS",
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
    "canonical_jcs_digest",
    "load_closed_report_from_json",
    "strict_json_loads",
    "validate_closed_report_dict",
]
