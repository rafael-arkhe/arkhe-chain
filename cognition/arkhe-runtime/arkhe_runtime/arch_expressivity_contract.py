"""Contrato executável ARCH-G1 de classe de expressividade teórica de arquiteturas.

Define o contrato canônico fail-closed para declaração explícita de expressividade
(`ExpressivityClass`: `TC0`, `NC1`, `HYBRID_EXPLICIT_STATE`), a estrutura imutável
`ArchExpressivityDeclaration` e o validador anti-disfarce que bloqueia arquiteturas
híbridas com ferramentas, memória externa ou scratchpad explícito tentando se passar
por modelos puros (`TC0`/`NC1`) durante pré-treino, emissão de `ModelArtifactManifest`
e promoção no `PretrainingPromotionGate` / `PretrainingModelRegistry`.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)

ARCH_EXPRESSIVITY_CONTRACT_SCHEMA_VERSION = "arkhe.arch-g1.expressivity-contract.v1"
ARCH_G1_INVARIANT = "ARCH-G1"
DEFAULT_ARCHITECTURE_FAMILY = "dense_transformer"

ALLOWED_FRONTIER_MOE_FAMILIES: frozenset[str] = frozenset({"moe", "hybrid_moe"})

DISGUISED_HYBRID_FAMILY_TOKENS: frozenset[str] = frozenset(
    {
        "agent",
        "agentic",
        "code_exec",
        "explicit_state",
        "external_memory",
        "external_state",
        "external_tool",
        "external_tools",
        "hybrid_memory",
        "hybrid_state",
        "hybrid_tool",
        "interpreter",
        "memory",
        "rag",
        "retrieval",
        "scratchpad",
        "symbolic",
        "tool",
        "tools",
    }
)

REASON_MISSING_EXPRESSIVITY_CLASS = "missing_expressivity_class"
REASON_INVALID_EXPRESSIVITY_CLASS = "invalid_expressivity_class"
REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS = "disguised_hybrid_expressivity_class"
REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS = "empty_hybrid_expressivity_class"
REASON_EXPRESSIVITY_CLASS_MISMATCH = "expressivity_class_mismatch"
REASON_INVALID_ARCHITECTURE_FAMILY = "invalid_architecture_family"
REASON_FRONTIER_MOE_REQUIRES_MOE_FAMILY = "frontier_moe_requires_moe_family"
REASON_INVALID_EXPRESSIVITY_DECLARATION = "invalid_expressivity_declaration"
REASON_ARCH_G1_OUT_OF_CLASS_REJECTED = "ARCH_G1_OUT_OF_CLASS_REJECTED"
REASON_ARCH_G1_DIGEST_MISMATCH = "ARCH_G1_DIGEST_MISMATCH"

DISGUISED_PURE_EXPRESSIVITY_MARKERS: tuple[str, ...] = (
    "ssm melhorado",
    "improved ssm",
    "enhanced ssm",
    "super ssm",
)

_FORBIDDEN_PLACEHOLDER_TOKENS: frozenset[str] = frozenset(
    {
        "dummy",
        "fake",
        "mock",
        "placeholder",
        "stub",
        "tbd",
        "todo",
        "unknown",
    }
)


class ExpressivityClass(str, Enum):
    """Classe de expressividade teórica declarada para uma arquitetura (ARCH-G1)."""

    TC0 = "TC0"
    TC0_SSM_LINEAR = "TC0_SSM_LINEAR"
    NC1 = "NC1"
    HYBRID_EXPLICIT_STATE = "HYBRID_EXPLICIT_STATE"
    OUT_OF_CLASS = "OUT_OF_CLASS"


class ArchExpressivityContractError(ExperimentContractError):
    """Erro fail-closed de violação do contrato ARCH-G1 de expressividade arquitetural."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "arch_expressivity_contract_violation",
        invariant: str = ARCH_G1_INVARIANT,
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ArchExpressivityContractError(
            f"ARCH-G1: campo booleano '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _normalize_non_empty_str(value: Any, field_name: str, *, reason: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ArchExpressivityContractError(
            f"ARCH-G1: campo obrigatório '{field_name}' ausente ou vazio.",
            reason=reason,
        )
    cleaned = unicodedata.normalize("NFC", value).strip()
    lowered = cleaned.lower()
    tokens = [tok for tok in re.split(r"[\s:_\-.]+", lowered) if tok]
    if lowered in _FORBIDDEN_PLACEHOLDER_TOKENS or any(
        tok in _FORBIDDEN_PLACEHOLDER_TOKENS for tok in tokens
    ):
        raise ArchExpressivityContractError(
            f"ARCH-G1: valor placeholder proibido em '{field_name}': {cleaned!r}.",
            reason="forbidden_placeholder_value",
        )
    return cleaned


def _normalize_external_capabilities(capabilities: Any) -> tuple[str, ...]:
    if isinstance(capabilities, (str, bytes)) or not isinstance(capabilities, Sequence):
        raise ArchExpressivityContractError(
            "ARCH-G1: external_capabilities deve ser uma sequência de strings (tupla/lista).",
            reason="invalid_external_capabilities",
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in capabilities:
        clean = _normalize_non_empty_str(
            raw,
            "external_capabilities",
            reason="invalid_external_capabilities",
        ).lower()
        if clean not in seen:
            seen.add(clean)
            normalized.append(clean)
    return tuple(sorted(normalized))


def parse_expressivity_class(value: ExpressivityClass | str | None) -> ExpressivityClass:
    """Converte e valida `expressivity_class` em modo fail-closed (ARCH-G1)."""
    if value is None:
        raise ArchExpressivityContractError(
            "ARCH-G1: expressivity_class obrigatório ausente.",
            reason=REASON_MISSING_EXPRESSIVITY_CLASS,
        )
    if isinstance(value, ExpressivityClass):
        return value
    if not isinstance(value, str):
        raise ArchExpressivityContractError(
            f"ARCH-G1: expressivity_class inválido (tipo {type(value).__name__}): {value!r}.",
            reason=REASON_INVALID_EXPRESSIVITY_CLASS,
        )
    cleaned_nfc = unicodedata.normalize("NFC", value).strip()
    if not cleaned_nfc:
        raise ArchExpressivityContractError(
            "ARCH-G1: expressivity_class obrigatório vazio.",
            reason=REASON_MISSING_EXPRESSIVITY_CLASS,
        )
    normalized_spaces = re.sub(r"[\s_\-]+", " ", cleaned_nfc.lower()).strip()
    if any(marker in normalized_spaces for marker in DISGUISED_PURE_EXPRESSIVITY_MARKERS):
        raise ArchExpressivityContractError(
            f"ARCH-G1: rótulo não-canônico/disfarçado em expressivity_class: {cleaned_nfc!r}. "
            "Declare classe teórica canônica em ExpressivityClass.",
            reason=REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS,
        )
    cleaned = cleaned_nfc.upper()
    try:
        return ExpressivityClass(cleaned)
    except ValueError as exc:
        allowed = [member.value for member in ExpressivityClass]
        raise ArchExpressivityContractError(
            f"ARCH-G1: expressivity_class '{cleaned}' inválido; esperado um de {allowed}.",
            reason=REASON_INVALID_EXPRESSIVITY_CLASS,
        ) from exc


def normalize_architecture_family(architecture_family: Any) -> str:
    """Normaliza e valida `architecture_family` como identificador canônico não vazio."""
    return _normalize_non_empty_str(
        architecture_family,
        "architecture_family",
        reason=REASON_INVALID_ARCHITECTURE_FAMILY,
    ).lower()


def validate_architecture_family_for_scale_tier(
    architecture_family: Any,
    *,
    require_frontier_moe: bool = False,
) -> str:
    """Valida `architecture_family` de forma canônica única (incluindo regra FRONTIER_MOE)."""
    family = normalize_architecture_family(architecture_family)
    if require_frontier_moe and family not in ALLOWED_FRONTIER_MOE_FAMILIES:
        raise ArchExpressivityContractError(
            "Faixa FRONTIER_MOE (30B–70B+) exige architecture_family em "
            f"{sorted(ALLOWED_FRONTIER_MOE_FAMILIES)}; recebido {family!r}.",
            reason=REASON_FRONTIER_MOE_REQUIRES_MOE_FAMILY,
        )
    return family


def _extract_family_hybrid_tokens(architecture_family: str | None) -> tuple[str, ...]:
    if not isinstance(architecture_family, str) or not architecture_family.strip():
        return ()
    normalized = unicodedata.normalize("NFKC", architecture_family).strip().lower()
    raw_tokens = [tok for tok in re.split(r"[\s:_\-./]+", normalized) if tok]
    matches: list[str] = []
    for tok in raw_tokens:
        if tok in DISGUISED_HYBRID_FAMILY_TOKENS and tok not in matches:
            matches.append(tok)
    for left, right in zip(raw_tokens, raw_tokens[1:]):
        pair = f"{left}_{right}"
        if pair in DISGUISED_HYBRID_FAMILY_TOKENS and pair not in matches:
            matches.append(pair)
    return tuple(matches)


def has_disguised_hybrid_signals(
    *,
    architecture_family: str | None = None,
    uses_external_tools: bool = False,
    uses_external_memory: bool = False,
    uses_explicit_state_scratchpad: bool = False,
    external_capabilities: Sequence[str] = (),
) -> bool:
    """Indica se a arquitetura exibe sinais de runtime híbrido com ferramentas ou estado externo."""
    if uses_external_tools or uses_external_memory or uses_explicit_state_scratchpad:
        return True
    if external_capabilities:
        return True
    if isinstance(architecture_family, str) and architecture_family.strip():
        normalized_spaces = re.sub(
            r"[\s_\-]+", " ", unicodedata.normalize("NFC", architecture_family).strip().lower()
        ).strip()
        if any(marker in normalized_spaces for marker in DISGUISED_PURE_EXPRESSIVITY_MARKERS):
            return True
    return bool(_extract_family_hybrid_tokens(architecture_family))


@dataclass(frozen=True)
class ArchExpressivityDeclaration:
    """Declaração imutável ARCH-G1 de classe de expressividade e fronteira híbrida."""

    expressivity_class: ExpressivityClass | str | None
    architecture_family: str = DEFAULT_ARCHITECTURE_FAMILY
    uses_external_tools: bool = False
    uses_external_memory: bool = False
    uses_explicit_state_scratchpad: bool = False
    external_capabilities: tuple[str, ...] = ()
    schema_version: str = ARCH_EXPRESSIVITY_CONTRACT_SCHEMA_VERSION

    def is_hybrid_runtime(self) -> bool:
        """Retorna True quando há sinais explícitos ou nominais de arquitetura híbrida."""
        return has_disguised_hybrid_signals(
            architecture_family=self.architecture_family,
            uses_external_tools=bool(self.uses_external_tools),
            uses_external_memory=bool(self.uses_external_memory),
            uses_explicit_state_scratchpad=bool(self.uses_explicit_state_scratchpad),
            external_capabilities=self.external_capabilities,
        )

    def validate(self) -> ArchExpressivityDeclaration:
        """Valida em modo fail-closed a declaração de expressividade ARCH-G1."""
        return validate_arch_expressivity_declaration(self)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida e serializa a declaração ARCH-G1 em dicionário canônico determinístico."""
        validated = validate_arch_expressivity_declaration(self)
        parsed_class = parse_expressivity_class(validated.expressivity_class)
        family = normalize_architecture_family(validated.architecture_family)
        capabilities = _normalize_external_capabilities(validated.external_capabilities)
        return {
            "architecture_family": family,
            "expressivity_class": parsed_class.value,
            "external_capabilities": list(capabilities),
            "schema_version": validated.schema_version,
            "uses_explicit_state_scratchpad": validated.uses_explicit_state_scratchpad,
            "uses_external_memory": validated.uses_external_memory,
            "uses_external_tools": validated.uses_external_tools,
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) da declaração ARCH-G1."""
        return sha256_jcs_canonical(self.to_canonical_dict())


def compute_arch_g1_digest(
    *,
    expressivity_class: ExpressivityClass | str | None,
    architecture_family: str | None = None,
    uses_external_tools: bool = False,
    uses_external_memory: bool = False,
    uses_explicit_state_scratchpad: bool = False,
    external_capabilities: Sequence[str] = (),
) -> str:
    """Calcula o digest SHA-256 canônico JCS (RFC 8785) da classificação ARCH-G1.

    Fonte única de verdade: constrói `ArchExpressivityDeclaration` e delega integralmente a
    `validate_arch_expressivity_declaration(...).to_canonical_dict()`, cobrindo
    `expressivity_class`, `architecture_family`, `uses_external_tools`,
    `uses_external_memory`, `uses_explicit_state_scratchpad` e `external_capabilities`.
    """
    resolved_family = (
        DEFAULT_ARCHITECTURE_FAMILY if architecture_family is None else architecture_family
    )
    resolved_capabilities = (
        tuple(external_capabilities)
        if isinstance(external_capabilities, Sequence)
        and not isinstance(external_capabilities, (str, bytes))
        else external_capabilities
    )
    declaration = ArchExpressivityDeclaration(
        expressivity_class=expressivity_class,
        architecture_family=resolved_family,
        uses_external_tools=uses_external_tools,
        uses_external_memory=uses_external_memory,
        uses_explicit_state_scratchpad=uses_explicit_state_scratchpad,
        external_capabilities=resolved_capabilities,  # type: ignore[arg-type]
    )
    return sha256_jcs_canonical(
        validate_arch_expressivity_declaration(declaration).to_canonical_dict()
    )


def validate_arch_expressivity_declaration(
    declaration: ArchExpressivityDeclaration,
) -> ArchExpressivityDeclaration:
    """Valida em modo fail-closed `ArchExpressivityDeclaration` e aplica regra anti-disfarce.

    Contrato bidirecional ARCH-G1:
    - Sinais de runtime híbrido (`has_disguised_hybrid_signals(...) == True`) exigem
      `expressivity_class == HYBRID_EXPLICIT_STATE` (caso contrário,
      `REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS`).
    - `expressivity_class == HYBRID_EXPLICIT_STATE` exige
      `has_disguised_hybrid_signals(...) == True` — ao menos um sinal explícito de
      ferramenta, memória externa, scratchpad, `external_capabilities` ou família
      híbrida em `architecture_family` (caso contrário,
      `REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS`).
    """
    if not isinstance(declaration, ArchExpressivityDeclaration):
        raise ArchExpressivityContractError(
            "ARCH-G1: declaração deve ser instância válida de ArchExpressivityDeclaration.",
            reason=REASON_INVALID_EXPRESSIVITY_DECLARATION,
        )
    if declaration.schema_version != ARCH_EXPRESSIVITY_CONTRACT_SCHEMA_VERSION:
        raise ArchExpressivityContractError(
            f"ARCH-G1: schema_version não suportada: {declaration.schema_version!r}.",
            reason="unsupported_expressivity_schema_version",
        )
    parsed_class = parse_expressivity_class(declaration.expressivity_class)
    family = normalize_architecture_family(declaration.architecture_family)
    uses_tools = _require_bool(declaration.uses_external_tools, "uses_external_tools")
    uses_memory = _require_bool(declaration.uses_external_memory, "uses_external_memory")
    uses_scratchpad = _require_bool(
        declaration.uses_explicit_state_scratchpad,
        "uses_explicit_state_scratchpad",
    )
    capabilities = _normalize_external_capabilities(declaration.external_capabilities)

    has_hybrid_signals = has_disguised_hybrid_signals(
        architecture_family=family,
        uses_external_tools=uses_tools,
        uses_external_memory=uses_memory,
        uses_explicit_state_scratchpad=uses_scratchpad,
        external_capabilities=capabilities,
    )
    if has_hybrid_signals and parsed_class is not ExpressivityClass.HYBRID_EXPLICIT_STATE:
        raise ArchExpressivityContractError(
            "ARCH-G1: arquitetura híbrida com ferramentas, memória externa ou estado explícito "
            f"não pode declarar expressivity_class={parsed_class.value!r}; "
            f"exige '{ExpressivityClass.HYBRID_EXPLICIT_STATE.value}'.",
            reason=REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS,
        )
    if parsed_class is ExpressivityClass.HYBRID_EXPLICIT_STATE and not has_hybrid_signals:
        raise ArchExpressivityContractError(
            "ARCH-G1: expressivity_class='HYBRID_EXPLICIT_STATE' exige ao menos um sinal "
            "explícito de ferramenta externa, memória externa, scratchpad de estado explícito, "
            "external_capabilities ou família híbrida em architecture_family.",
            reason=REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS,
        )
    return declaration


def validate_expressivity_fields_for_promotion(
    *,
    expressivity_class: ExpressivityClass | str | None,
    architecture_family: str | None = None,
    uses_external_tools: bool = False,
    uses_external_memory: bool = False,
    uses_explicit_state_scratchpad: bool = False,
    external_capabilities: Sequence[str] = (),
    expected_expressivity_class: ExpressivityClass | str | None = None,
) -> list[str]:
    """Valida campos ARCH-G1 para promoção fail-closed e retorna reason codes canônicos.

    Contrato bidirecional ARCH-G1:
    - `OUT_OF_CLASS` é rejeitado com `REASON_ARCH_G1_OUT_OF_CLASS_REJECTED`.
    - `has_disguised_hybrid_signals(...) == True` exige `HYBRID_EXPLICIT_STATE`
      (`REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS`).
    - `HYBRID_EXPLICIT_STATE` exige `has_disguised_hybrid_signals(...) == True`
      (`REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS`).
    """
    reasons: list[str] = []
    parsed_class: ExpressivityClass | None = None

    try:
        parsed_class = parse_expressivity_class(expressivity_class)
    except ArchExpressivityContractError as exc:
        reasons.append(exc.reason)

    clean_family: str | None = None
    if architecture_family is not None:
        try:
            clean_family = normalize_architecture_family(architecture_family)
        except ArchExpressivityContractError as exc:
            reasons.append(exc.reason)

    valid_bools = True
    for flag_val, flag_name in (
        (uses_external_tools, "uses_external_tools"),
        (uses_external_memory, "uses_external_memory"),
        (uses_explicit_state_scratchpad, "uses_explicit_state_scratchpad"),
    ):
        if not isinstance(flag_val, bool):
            reasons.append(f"invalid_{flag_name}")
            valid_bools = False

    normalized_caps: tuple[str, ...] = ()
    try:
        normalized_caps = _normalize_external_capabilities(external_capabilities)
    except ArchExpressivityContractError as exc:
        reasons.append(exc.reason)

    if parsed_class is not None and valid_bools:
        if parsed_class is ExpressivityClass.OUT_OF_CLASS:
            reasons.append(REASON_ARCH_G1_OUT_OF_CLASS_REJECTED)
        has_hybrid_signals = has_disguised_hybrid_signals(
            architecture_family=clean_family,
            uses_external_tools=uses_external_tools,
            uses_external_memory=uses_external_memory,
            uses_explicit_state_scratchpad=uses_explicit_state_scratchpad,
            external_capabilities=normalized_caps,
        )
        if has_hybrid_signals and parsed_class is not ExpressivityClass.HYBRID_EXPLICIT_STATE:
            reasons.append(REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS)
        if parsed_class is ExpressivityClass.HYBRID_EXPLICIT_STATE and not has_hybrid_signals:
            reasons.append(REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS)

    if expected_expressivity_class is not None:
        try:
            expected_parsed = parse_expressivity_class(expected_expressivity_class)
        except ArchExpressivityContractError as exc:
            reasons.append(exc.reason)
        else:
            if parsed_class is not None and parsed_class is not expected_parsed:
                reasons.append(REASON_EXPRESSIVITY_CLASS_MISMATCH)

    return list(dict.fromkeys(reasons))


__all__ = [
    "ALLOWED_FRONTIER_MOE_FAMILIES",
    "ARCH_EXPRESSIVITY_CONTRACT_SCHEMA_VERSION",
    "ARCH_G1_INVARIANT",
    "DEFAULT_ARCHITECTURE_FAMILY",
    "DISGUISED_HYBRID_FAMILY_TOKENS",
    "DISGUISED_PURE_EXPRESSIVITY_MARKERS",
    "REASON_ARCH_G1_DIGEST_MISMATCH",
    "REASON_ARCH_G1_OUT_OF_CLASS_REJECTED",
    "REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS",
    "REASON_EMPTY_HYBRID_EXPRESSIVITY_CLASS",
    "REASON_EXPRESSIVITY_CLASS_MISMATCH",
    "REASON_FRONTIER_MOE_REQUIRES_MOE_FAMILY",
    "REASON_INVALID_ARCHITECTURE_FAMILY",
    "REASON_INVALID_EXPRESSIVITY_CLASS",
    "REASON_INVALID_EXPRESSIVITY_DECLARATION",
    "REASON_MISSING_EXPRESSIVITY_CLASS",
    "ArchExpressivityContractError",
    "ArchExpressivityDeclaration",
    "ExpressivityClass",
    "compute_arch_g1_digest",
    "has_disguised_hybrid_signals",
    "normalize_architecture_family",
    "parse_expressivity_class",
    "validate_arch_expressivity_declaration",
    "validate_architecture_family_for_scale_tier",
    "validate_expressivity_fields_for_promotion",
]
