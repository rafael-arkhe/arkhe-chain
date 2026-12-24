"""Contratos canônicos de concentração (mercado/compute/dados), `RegimeInstrument` e `ResidualClaimRecord`.

Define o schema fail-closed e a interface de agregação do Observatório de Viabilidade F4
para monitoramento estrutural de:

- Concentração em três dimensões obrigatórias (`market`, `compute`, `data`) com validação
  determinística de participações, índice HHI, concentração de topo e número efetivo de agentes;
- Instrumentos de regime institucional (`RegimeInstrument`) com janela temporal, cobertura
  dimensional e digest SHA-256 de evidência;
- Registros de direitos residuais (`ResidualClaimRecord`) vinculados a instrumentos de regime
  e com controle estrito de integridade referencial e soma de participações;
- Índice de atrofia de habilidades humanas (`human_skill_atrophy_index`) explicitamente
  opcional (`None` por padrão) na fase inicial, sem coerção silenciosa para zero.

Preserva os invariantes `F0-I02`, `F0-I03`, `F0-I05`, `F0-I07`, `F0-I08` e `F0-I10`.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal, Protocol, runtime_checkable

from arkhe_runtime.eval_receipt import sha256_canonical
from arkhe_runtime.experiment_contract import ExperimentContractError

CONCENTRATION_OBSERVATORY_SCHEMA_VERSION = "arkhe.f4.concentration-observatory.v1"
REGIME_INSTRUMENT_SCHEMA_VERSION = "arkhe.f4.regime-instrument.v1"
RESIDUAL_CLAIM_SCHEMA_VERSION = "arkhe.f4.residual-claim-record.v1"
CONCENTRATION_REGIME_REPORT_SCHEMA_VERSION = "arkhe.f4.concentration-regime-report.v1"

DEFAULT_HIGH_CONCENTRATION_HHI_THRESHOLD: float = 0.25
DEFAULT_SHARE_SUM_TOLERANCE: float = 1e-6
_METRIC_MATCH_TOLERANCE: float = 1e-5
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


class ConcentrationDimension(str, Enum):
    """Dimensões obrigatórias de concentração monitoradas pelo observatório."""

    MARKET = "market"
    COMPUTE = "compute"
    DATA = "data"


class RegimeInstrumentKind(str, Enum):
    """Classificação canônica de instrumentos de regime institucional/regulatório."""

    ANTITRUST_CAP = "antitrust_cap"
    COMPUTE_GOVERNANCE = "compute_governance"
    DATA_COMMONS = "data_commons"
    FISCAL_REDISTRIBUTION = "fiscal_redistribution"
    LIABILITY_MANDATE = "liability_mandate"
    PUBLIC_AUDIT_MANDATE = "public_audit_mandate"
    OPEN_ACCESS_MANDATE = "open_access_mandate"


class RegimeInstrumentStatus(str, Enum):
    """Estado de vigência operacional de um `RegimeInstrument`."""

    PROPOSED = "proposed"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    EXPIRED = "expired"


class ResidualClaimantClass(str, Enum):
    """Classe de titularidade de direitos residuais registrados no observatório."""

    PUBLIC_COMMONS = "public_commons"
    LABOR_WORKERS = "labor_workers"
    DATA_CONTRIBUTORS = "data_contributors"
    EQUITY_HOLDERS = "equity_holders"
    COMPUTE_PROVIDERS = "compute_providers"
    SOVEREIGN_FUND = "sovereign_fund"


class ConcentrationObservatoryError(ExperimentContractError):
    """Erro base fail-closed para contratos de concentração, regime e claims residuais."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "concentration_observatory_violation",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class InvalidConcentrationSnapshotError(ConcentrationObservatoryError):
    """Rejeição fail-closed de leitura ou snapshot de concentração inválido."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_concentration_snapshot",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class InvalidRegimeInstrumentError(ConcentrationObservatoryError):
    """Rejeição fail-closed de `RegimeInstrument` malformado ou inconsistente."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_regime_instrument",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class InvalidResidualClaimError(ConcentrationObservatoryError):
    """Rejeição fail-closed de `ResidualClaimRecord` inválido ou sem vínculo válido."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_residual_claim",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class ConcentrationAggregationError(ConcentrationObservatoryError):
    """Rejeição fail-closed durante a agregação de concentração, regime e claims residuais."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "concentration_aggregation_failed",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def _require_non_empty_str(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ConcentrationObservatoryError],
    reason: str | None = None,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error_cls(
            f"Campo '{field_name}' deve ser string não vazia.",
            reason=reason or f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return value.strip()


def _require_hex64(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ConcentrationObservatoryError],
    reason: str | None = None,
) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(ch not in _HEX_CHARS for ch in value):
        raise error_cls(
            f"Campo '{field_name}' deve ser digest hexadecimal SHA-256 de 64 caracteres.",
            reason=reason or f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return value.lower()


def _require_non_neg_int(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ConcentrationObservatoryError],
    reason: str | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise error_cls(
            f"Campo '{field_name}' deve ser inteiro >= 0.",
            reason=reason or f"invalid_{field_name}",
            invariant="F0-I03",
        )
    return value


def _require_unit_float(
    value: Any,
    field_name: str,
    *,
    error_cls: type[ConcentrationObservatoryError],
    allow_zero: bool = True,
    reason: str | None = None,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(
            f"Campo '{field_name}' deve ser número real finito em [0.0, 1.0].",
            reason=reason or f"invalid_{field_name}",
            invariant="F0-I03",
        )
    numeric = float(value)
    lower_ok = numeric >= 0.0 if allow_zero else numeric > 0.0
    if not math.isfinite(numeric) or not lower_ok or numeric > 1.0:
        bound_label = "[0.0, 1.0]" if allow_zero else "(0.0, 1.0]"
        raise error_cls(
            f"Campo '{field_name}' fora do intervalo {bound_label}: {value!r}.",
            reason=reason or f"out_of_range_{field_name}",
            invariant="F0-I03",
        )
    return round(numeric, 6)


def _compute_concentration_metrics(
    entity_shares: Sequence[tuple[str, float]],
    *,
    share_sum_tolerance: float = DEFAULT_SHARE_SUM_TOLERANCE,
) -> tuple[tuple[tuple[str, float], ...], float, float, float, float]:
    """Valida participações de entidades e calcula HHI, top-1, top-3 e entidades efetivas."""
    if isinstance(entity_shares, (str, bytes)) or not isinstance(entity_shares, Sequence):
        raise InvalidConcentrationSnapshotError(
            "entity_shares deve ser sequência não vazia de pares (entity_id, share).",
            reason="invalid_entity_shares_container",
        )
    if not entity_shares:
        raise InvalidConcentrationSnapshotError(
            "entity_shares não pode ser vazio.",
            reason="empty_entity_shares",
        )

    normalized: list[tuple[str, float]] = []
    seen_entities: set[str] = set()
    total_share = 0.0
    for item in entity_shares:
        if isinstance(item, (str, bytes)) or not isinstance(item, Sequence) or len(item) != 2:
            raise InvalidConcentrationSnapshotError(
                "Cada entrada de entity_shares deve ser um par (entity_id, share).",
                reason="invalid_entity_share_entry",
            )
        raw_entity, raw_share = item[0], item[1]
        entity_id = _require_non_empty_str(
            raw_entity,
            "entity_id",
            error_cls=InvalidConcentrationSnapshotError,
            reason="invalid_entity_id",
        )
        if entity_id in seen_entities:
            raise InvalidConcentrationSnapshotError(
                f"Entidade duplicada em entity_shares: {entity_id!r}.",
                reason="duplicate_entity_id",
            )
        seen_entities.add(entity_id)
        share = _require_unit_float(
            raw_share,
            f"entity_shares[{entity_id}]",
            error_cls=InvalidConcentrationSnapshotError,
            allow_zero=False,
            reason="invalid_entity_share_value",
        )
        total_share += share
        normalized.append((entity_id, share))

    if abs(total_share - 1.0) > share_sum_tolerance:
        raise InvalidConcentrationSnapshotError(
            f"Soma das participações em entity_shares deve ser 1.0 (±{share_sum_tolerance:g}), "
            f"observado {total_share:.6f}.",
            reason="entity_shares_sum_mismatch",
        )

    normalized.sort(key=lambda pair: pair[0])
    desc_shares = sorted((share for _eid, share in normalized), reverse=True)
    hhi = round(sum(share * share for share in desc_shares), 6)
    top1_share = round(desc_shares[0], 6)
    top3_share = round(min(1.0, sum(desc_shares[:3])), 6)
    effective_entities = round(1.0 / hhi, 6)
    return tuple(normalized), hhi, top1_share, top3_share, effective_entities


@dataclass(frozen=True)
class ConcentrationReading:
    """Leitura verificável de concentração em uma dimensão (`market`, `compute` ou `data`)."""

    dimension: ConcentrationDimension
    entity_shares: tuple[tuple[str, float], ...]
    source_id: str
    source_digest: str
    observed_at: int
    hhi: float
    top1_share: float
    top3_share: float
    effective_entities: float
    sample_size: int
    notes: str | None = None

    def validate(self, *, share_sum_tolerance: float = DEFAULT_SHARE_SUM_TOLERANCE) -> None:
        """Valida em modo fail-closed estrutura, soma de participações e consistência de HHI."""
        if not isinstance(self.dimension, ConcentrationDimension):
            raise InvalidConcentrationSnapshotError(
                f"Dimensão de concentração inválida: {self.dimension!r}.",
                reason="invalid_concentration_dimension",
            )
        _require_non_empty_str(
            self.source_id,
            "source_id",
            error_cls=InvalidConcentrationSnapshotError,
        )
        _require_hex64(
            self.source_digest,
            "source_digest",
            error_cls=InvalidConcentrationSnapshotError,
        )
        _require_non_neg_int(
            self.observed_at,
            "observed_at",
            error_cls=InvalidConcentrationSnapshotError,
        )
        if self.notes is not None:
            _require_non_empty_str(
                self.notes,
                "notes",
                error_cls=InvalidConcentrationSnapshotError,
            )

        normalized, expected_hhi, expected_top1, expected_top3, expected_eff = (
            _compute_concentration_metrics(
                self.entity_shares,
                share_sum_tolerance=share_sum_tolerance,
            )
        )
        if (
            isinstance(self.sample_size, bool)
            or not isinstance(self.sample_size, int)
            or self.sample_size != len(normalized)
        ):
            raise InvalidConcentrationSnapshotError(
                f"sample_size ({self.sample_size!r}) diverge da quantidade de entidades ({len(normalized)}).",
                reason="concentration_sample_size_mismatch",
            )

        observed_hhi = _require_unit_float(
            self.hhi,
            "hhi",
            error_cls=InvalidConcentrationSnapshotError,
            allow_zero=False,
        )
        observed_top1 = _require_unit_float(
            self.top1_share,
            "top1_share",
            error_cls=InvalidConcentrationSnapshotError,
            allow_zero=False,
        )
        observed_top3 = _require_unit_float(
            self.top3_share,
            "top3_share",
            error_cls=InvalidConcentrationSnapshotError,
            allow_zero=False,
        )
        if (
            isinstance(self.effective_entities, bool)
            or not isinstance(self.effective_entities, (int, float))
            or not math.isfinite(float(self.effective_entities))
            or float(self.effective_entities) < 1.0 - _METRIC_MATCH_TOLERANCE
        ):
            raise InvalidConcentrationSnapshotError(
                f"effective_entities inválido: {self.effective_entities!r}.",
                reason="invalid_effective_entities",
            )

        if abs(observed_hhi - expected_hhi) > _METRIC_MATCH_TOLERANCE:
            raise InvalidConcentrationSnapshotError(
                f"HHI informado ({observed_hhi:.6f}) diverge do calculado ({expected_hhi:.6f}).",
                reason="concentration_hhi_mismatch",
            )
        if abs(observed_top1 - expected_top1) > _METRIC_MATCH_TOLERANCE:
            raise InvalidConcentrationSnapshotError(
                f"top1_share informado ({observed_top1:.6f}) diverge do calculado ({expected_top1:.6f}).",
                reason="concentration_top1_mismatch",
            )
        if abs(observed_top3 - expected_top3) > _METRIC_MATCH_TOLERANCE:
            raise InvalidConcentrationSnapshotError(
                f"top3_share informado ({observed_top3:.6f}) diverge do calculado ({expected_top3:.6f}).",
                reason="concentration_top3_mismatch",
            )
        if abs(float(self.effective_entities) - expected_eff) > 1e-3:
            raise InvalidConcentrationSnapshotError(
                f"effective_entities informado ({self.effective_entities:.6f}) diverge do calculado "
                f"({expected_eff:.6f}).",
                reason="concentration_effective_entities_mismatch",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna payload canônico determinístico desta leitura de concentração."""
        self.validate()
        normalized, expected_hhi, expected_top1, expected_top3, expected_eff = (
            _compute_concentration_metrics(self.entity_shares)
        )
        return {
            "dimension": self.dimension.value,
            "effective_entities": expected_eff,
            "entity_shares": {entity_id: share for entity_id, share in normalized},
            "hhi": expected_hhi,
            "notes": self.notes.strip() if self.notes is not None else None,
            "observed_at": self.observed_at,
            "sample_size": len(normalized),
            "source_digest": self.source_digest.lower(),
            "source_id": self.source_id.strip(),
            "top1_share": expected_top1,
            "top3_share": expected_top3,
        }

    def canonical_digest(self) -> str:
        """Retorna o digest SHA-256 canônico desta leitura de concentração."""
        return sha256_canonical(self.to_canonical_dict())


def build_concentration_reading(
    *,
    dimension: ConcentrationDimension,
    entity_shares: Mapping[str, float] | Sequence[tuple[str, float]],
    source_id: str,
    source_digest: str,
    observed_at: int,
    notes: str | None = None,
    share_sum_tolerance: float = DEFAULT_SHARE_SUM_TOLERANCE,
) -> ConcentrationReading:
    """Constrói e valida uma `ConcentrationReading` com métricas derivadas deterministicamente."""
    if not isinstance(dimension, ConcentrationDimension):
        raise InvalidConcentrationSnapshotError(
            f"Dimensão de concentração inválida: {dimension!r}.",
            reason="invalid_concentration_dimension",
        )
    if isinstance(entity_shares, Mapping):
        raw_pairs: Sequence[tuple[str, float]] = tuple(entity_shares.items())
    else:
        raw_pairs = entity_shares
    normalized, hhi, top1_share, top3_share, effective_entities = _compute_concentration_metrics(
        raw_pairs,
        share_sum_tolerance=share_sum_tolerance,
    )
    reading = ConcentrationReading(
        dimension=dimension,
        entity_shares=normalized,
        source_id=_require_non_empty_str(
            source_id,
            "source_id",
            error_cls=InvalidConcentrationSnapshotError,
        ),
        source_digest=_require_hex64(
            source_digest,
            "source_digest",
            error_cls=InvalidConcentrationSnapshotError,
        ),
        observed_at=_require_non_neg_int(
            observed_at,
            "observed_at",
            error_cls=InvalidConcentrationSnapshotError,
        ),
        hhi=hhi,
        top1_share=top1_share,
        top3_share=top3_share,
        effective_entities=effective_entities,
        sample_size=len(normalized),
        notes=notes.strip() if isinstance(notes, str) and notes.strip() else notes,
    )
    reading.validate(share_sum_tolerance=share_sum_tolerance)
    return reading


@dataclass(frozen=True)
class ConcentrationSnapshot:
    """Snapshot fail-closed de concentração cobrindo mercado, compute e dados.

    O campo `human_skill_atrophy_index` é explicitamente opcional (`None` por padrão)
    na fase inicial do observatório.
    """

    snapshot_id: str
    measured_at: int
    market: ConcentrationReading
    compute: ConcentrationReading
    data: ConcentrationReading
    human_skill_atrophy_index: float | None = None
    schema_version: str = CONCENTRATION_OBSERVATORY_SCHEMA_VERSION

    def validate(self) -> None:
        """Valida em modo fail-closed todas as dimensões obrigatórias e o campo opcional de atrofia."""
        if self.schema_version != CONCENTRATION_OBSERVATORY_SCHEMA_VERSION:
            raise InvalidConcentrationSnapshotError(
                f"schema_version incompatível em ConcentrationSnapshot: {self.schema_version!r}.",
                reason="unsupported_concentration_snapshot_schema_version",
            )
        _require_non_empty_str(
            self.snapshot_id,
            "snapshot_id",
            error_cls=InvalidConcentrationSnapshotError,
        )
        measured_at = _require_non_neg_int(
            self.measured_at,
            "measured_at",
            error_cls=InvalidConcentrationSnapshotError,
        )

        expected_readings: tuple[tuple[str, ConcentrationReading, ConcentrationDimension], ...] = (
            ("market", self.market, ConcentrationDimension.MARKET),
            ("compute", self.compute, ConcentrationDimension.COMPUTE),
            ("data", self.data, ConcentrationDimension.DATA),
        )
        for field_name, reading, expected_dim in expected_readings:
            if not isinstance(reading, ConcentrationReading):
                raise InvalidConcentrationSnapshotError(
                    f"Leitura obrigatória '{field_name}' deve ser ConcentrationReading válido.",
                    reason=f"missing_or_invalid_{field_name}_reading",
                )
            reading.validate()
            if reading.dimension is not expected_dim:
                raise InvalidConcentrationSnapshotError(
                    f"Leitura '{field_name}' declarou dimensão {reading.dimension.value!r}, "
                    f"esperado {expected_dim.value!r}.",
                    reason="concentration_dimension_slot_mismatch",
                )
            if reading.observed_at > measured_at:
                raise InvalidConcentrationSnapshotError(
                    f"Leitura '{field_name}' possui observed_at ({reading.observed_at}) posterior "
                    f"a measured_at do snapshot ({measured_at}).",
                    reason="future_reading_in_snapshot",
                    invariant="F0-I10",
                )

        if self.human_skill_atrophy_index is not None:
            _require_unit_float(
                self.human_skill_atrophy_index,
                "human_skill_atrophy_index",
                error_cls=InvalidConcentrationSnapshotError,
                allow_zero=True,
                reason="invalid_human_skill_atrophy_index",
            )

    def reading_for(self, dimension: ConcentrationDimension) -> ConcentrationReading:
        """Retorna a leitura correspondente à dimensão solicitada."""
        if dimension is ConcentrationDimension.MARKET:
            return self.market
        if dimension is ConcentrationDimension.COMPUTE:
            return self.compute
        if dimension is ConcentrationDimension.DATA:
            return self.data
        raise InvalidConcentrationSnapshotError(
            f"Dimensão desconhecida: {dimension!r}.",
            reason="invalid_concentration_dimension",
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística do snapshot de concentração."""
        self.validate()
        atrophy: float | None = (
            round(float(self.human_skill_atrophy_index), 6)
            if self.human_skill_atrophy_index is not None
            else None
        )
        return {
            "compute": self.compute.to_canonical_dict(),
            "data": self.data.to_canonical_dict(),
            "human_skill_atrophy_index": atrophy,
            "market": self.market.to_canonical_dict(),
            "measured_at": self.measured_at,
            "schema_version": self.schema_version,
            "snapshot_id": self.snapshot_id.strip(),
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico deste snapshot de concentração."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class RegimeInstrument:
    """Instrumento institucional/regulatório de regime acompanhado pelo observatório."""

    instrument_id: str
    name: str
    kind: RegimeInstrumentKind
    target_dimensions: tuple[ConcentrationDimension, ...]
    jurisdiction: str
    status: RegimeInstrumentStatus
    enforcement_authority: str
    effective_from: int
    evidence_digest: str
    effective_until: int | None = None
    binding_strength: float = 1.0
    schema_version: str = REGIME_INSTRUMENT_SCHEMA_VERSION

    def validate(self) -> None:
        """Valida em modo fail-closed todos os campos do instrumento de regime."""
        if self.schema_version != REGIME_INSTRUMENT_SCHEMA_VERSION:
            raise InvalidRegimeInstrumentError(
                f"schema_version incompatível em RegimeInstrument: {self.schema_version!r}.",
                reason="unsupported_regime_instrument_schema_version",
            )
        _require_non_empty_str(
            self.instrument_id,
            "instrument_id",
            error_cls=InvalidRegimeInstrumentError,
        )
        _require_non_empty_str(
            self.name,
            "name",
            error_cls=InvalidRegimeInstrumentError,
        )
        if not isinstance(self.kind, RegimeInstrumentKind):
            raise InvalidRegimeInstrumentError(
                f"kind inválido em RegimeInstrument: {self.kind!r}.",
                reason="invalid_regime_instrument_kind",
            )
        if not isinstance(self.status, RegimeInstrumentStatus):
            raise InvalidRegimeInstrumentError(
                f"status inválido em RegimeInstrument: {self.status!r}.",
                reason="invalid_regime_instrument_status",
            )
        if (
            isinstance(self.target_dimensions, (str, bytes))
            or not isinstance(self.target_dimensions, Sequence)
            or not self.target_dimensions
        ):
            raise InvalidRegimeInstrumentError(
                "target_dimensions deve ser sequência não vazia de ConcentrationDimension.",
                reason="empty_or_invalid_target_dimensions",
            )
        seen_dims: set[ConcentrationDimension] = set()
        for dim in self.target_dimensions:
            if not isinstance(dim, ConcentrationDimension):
                raise InvalidRegimeInstrumentError(
                    f"Dimensão-alvo inválida em RegimeInstrument: {dim!r}.",
                    reason="invalid_target_dimension",
                )
            if dim in seen_dims:
                raise InvalidRegimeInstrumentError(
                    f"Dimensão-alvo duplicada em RegimeInstrument: {dim.value!r}.",
                    reason="duplicate_target_dimension",
                )
            seen_dims.add(dim)

        _require_non_empty_str(
            self.jurisdiction,
            "jurisdiction",
            error_cls=InvalidRegimeInstrumentError,
        )
        _require_non_empty_str(
            self.enforcement_authority,
            "enforcement_authority",
            error_cls=InvalidRegimeInstrumentError,
        )
        effective_from = _require_non_neg_int(
            self.effective_from,
            "effective_from",
            error_cls=InvalidRegimeInstrumentError,
        )
        if self.effective_until is not None:
            effective_until = _require_non_neg_int(
                self.effective_until,
                "effective_until",
                error_cls=InvalidRegimeInstrumentError,
            )
            if effective_until <= effective_from:
                raise InvalidRegimeInstrumentError(
                    "effective_until deve ser estritamente maior que effective_from.",
                    reason="invalid_regime_instrument_window",
                )
        _require_unit_float(
            self.binding_strength,
            "binding_strength",
            error_cls=InvalidRegimeInstrumentError,
            allow_zero=True,
        )
        _require_hex64(
            self.evidence_digest,
            "evidence_digest",
            error_cls=InvalidRegimeInstrumentError,
        )

    def is_active_at(self, timestamp: int) -> bool:
        """Retorna True se o instrumento estiver ativo e vigente no instante `timestamp`."""
        ts = _require_non_neg_int(
            timestamp,
            "timestamp",
            error_cls=InvalidRegimeInstrumentError,
        )
        if self.status is not RegimeInstrumentStatus.ACTIVE:
            return False
        if ts < self.effective_from:
            return False
        return not (self.effective_until is not None and ts >= self.effective_until)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística do `RegimeInstrument`."""
        self.validate()
        return {
            "binding_strength": round(float(self.binding_strength), 6),
            "effective_from": self.effective_from,
            "effective_until": self.effective_until,
            "enforcement_authority": self.enforcement_authority.strip(),
            "evidence_digest": self.evidence_digest.lower(),
            "instrument_id": self.instrument_id.strip(),
            "jurisdiction": self.jurisdiction.strip(),
            "kind": self.kind.value,
            "name": self.name.strip(),
            "schema_version": self.schema_version,
            "status": self.status.value,
            "target_dimensions": sorted(dim.value for dim in self.target_dimensions),
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico deste `RegimeInstrument`."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class ResidualClaimRecord:
    """Registro verificável de direito residual vinculado a um `RegimeInstrument`."""

    claim_id: str
    claimant_id: str
    claimant_class: ResidualClaimantClass
    dimension: ConcentrationDimension
    claim_share: float
    linked_instrument_id: str
    recorded_at: int
    verifiable_proof_digest: str
    expires_at: int | None = None
    enforceable: bool = True
    schema_version: str = RESIDUAL_CLAIM_SCHEMA_VERSION

    def validate(self) -> None:
        """Valida em modo fail-closed todos os campos do `ResidualClaimRecord`."""
        if self.schema_version != RESIDUAL_CLAIM_SCHEMA_VERSION:
            raise InvalidResidualClaimError(
                f"schema_version incompatível em ResidualClaimRecord: {self.schema_version!r}.",
                reason="unsupported_residual_claim_schema_version",
            )
        _require_non_empty_str(
            self.claim_id,
            "claim_id",
            error_cls=InvalidResidualClaimError,
        )
        _require_non_empty_str(
            self.claimant_id,
            "claimant_id",
            error_cls=InvalidResidualClaimError,
        )
        if not isinstance(self.claimant_class, ResidualClaimantClass):
            raise InvalidResidualClaimError(
                f"claimant_class inválido em ResidualClaimRecord: {self.claimant_class!r}.",
                reason="invalid_claimant_class",
            )
        if not isinstance(self.dimension, ConcentrationDimension):
            raise InvalidResidualClaimError(
                f"dimension inválida em ResidualClaimRecord: {self.dimension!r}.",
                reason="invalid_residual_claim_dimension",
            )
        _require_unit_float(
            self.claim_share,
            "claim_share",
            error_cls=InvalidResidualClaimError,
            allow_zero=True,
        )
        _require_non_empty_str(
            self.linked_instrument_id,
            "linked_instrument_id",
            error_cls=InvalidResidualClaimError,
            reason="missing_linked_instrument_id",
        )
        recorded_at = _require_non_neg_int(
            self.recorded_at,
            "recorded_at",
            error_cls=InvalidResidualClaimError,
        )
        if self.expires_at is not None:
            expires_at = _require_non_neg_int(
                self.expires_at,
                "expires_at",
                error_cls=InvalidResidualClaimError,
            )
            if expires_at <= recorded_at:
                raise InvalidResidualClaimError(
                    "expires_at deve ser estritamente maior que recorded_at.",
                    reason="invalid_residual_claim_window",
                )
        _require_hex64(
            self.verifiable_proof_digest,
            "verifiable_proof_digest",
            error_cls=InvalidResidualClaimError,
        )
        if not isinstance(self.enforceable, bool):
            raise InvalidResidualClaimError(
                "enforceable deve ser booleano explícito.",
                reason="invalid_enforceable_flag",
            )

    def is_active_at(self, timestamp: int) -> bool:
        """Retorna True se o registro de claim residual estiver vigente em `timestamp`."""
        ts = _require_non_neg_int(
            timestamp,
            "timestamp",
            error_cls=InvalidResidualClaimError,
        )
        if ts < self.recorded_at:
            return False
        return not (self.expires_at is not None and ts >= self.expires_at)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística do `ResidualClaimRecord`."""
        self.validate()
        return {
            "claim_id": self.claim_id.strip(),
            "claim_share": round(float(self.claim_share), 6),
            "claimant_class": self.claimant_class.value,
            "claimant_id": self.claimant_id.strip(),
            "dimension": self.dimension.value,
            "enforceable": self.enforceable,
            "expires_at": self.expires_at,
            "linked_instrument_id": self.linked_instrument_id.strip(),
            "recorded_at": self.recorded_at,
            "schema_version": self.schema_version,
            "verifiable_proof_digest": self.verifiable_proof_digest.lower(),
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico deste `ResidualClaimRecord`."""
        return sha256_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class ConcentrationRegimeReport:
    """Relatório agregado determinístico de concentração, instrumentos de regime e claims residuais."""

    schema_version: str
    as_of: int
    snapshot_count: int
    latest_snapshot_id: str
    window_start_at: int
    window_end_at: int
    market_hhi: float
    compute_hhi: float
    data_hhi: float
    composite_concentration_hhi: float
    high_concentration_hhi_threshold: float
    high_concentration_dimensions: tuple[ConcentrationDimension, ...]
    active_instrument_ids: tuple[str, ...]
    instrument_coverage_by_dimension: Mapping[str, int]
    active_claim_ids: tuple[str, ...]
    residual_claim_shares_by_class: Mapping[str, float]
    total_residual_claim_share_by_dimension: Mapping[str, float]
    human_skill_atrophy_index: float | None
    concentration_alert: bool
    blocking_reasons: tuple[str, ...]
    provenance_digests: tuple[str, ...]
    report_digest: str
    can_grant_authority: Literal[False] = False
    operational_authority_granted: Literal[False] = False
    global_agi_validated: Literal[False] = False

    def to_canonical_payload(self) -> dict[str, Any]:
        """Retorna payload canônico determinístico sem o campo `report_digest`."""
        return {
            "active_claim_ids": list(self.active_claim_ids),
            "active_instrument_ids": list(self.active_instrument_ids),
            "as_of": int(self.as_of),
            "blocking_reasons": list(self.blocking_reasons),
            "can_grant_authority": bool(self.can_grant_authority),
            "composite_concentration_hhi": round(float(self.composite_concentration_hhi), 6),
            "compute_hhi": round(float(self.compute_hhi), 6),
            "concentration_alert": bool(self.concentration_alert),
            "data_hhi": round(float(self.data_hhi), 6),
            "global_agi_validated": bool(self.global_agi_validated),
            "high_concentration_dimensions": [
                dim.value for dim in self.high_concentration_dimensions
            ],
            "high_concentration_hhi_threshold": round(
                float(self.high_concentration_hhi_threshold), 6
            ),
            "human_skill_atrophy_index": (
                round(float(self.human_skill_atrophy_index), 6)
                if self.human_skill_atrophy_index is not None
                else None
            ),
            "instrument_coverage_by_dimension": {
                k: int(v) for k, v in sorted(self.instrument_coverage_by_dimension.items())
            },
            "latest_snapshot_id": self.latest_snapshot_id,
            "market_hhi": round(float(self.market_hhi), 6),
            "operational_authority_granted": bool(self.operational_authority_granted),
            "provenance_digests": list(self.provenance_digests),
            "residual_claim_shares_by_class": {
                k: round(float(v), 6)
                for k, v in sorted(self.residual_claim_shares_by_class.items())
            },
            "schema_version": self.schema_version,
            "snapshot_count": int(self.snapshot_count),
            "total_residual_claim_share_by_dimension": {
                k: round(float(v), 6)
                for k, v in sorted(self.total_residual_claim_share_by_dimension.items())
            },
            "window_end_at": int(self.window_end_at),
            "window_start_at": int(self.window_start_at),
        }

    def compute_digest(self) -> str:
        """Recalcula o digest SHA-256 canônico deste relatório."""
        return sha256_canonical(self.to_canonical_payload())


@runtime_checkable
class ConcentrationRegimeAggregatorProtocol(Protocol):
    """Interface contratual do agregador de concentração, regime e claims residuais."""

    @property
    def snapshots(self) -> tuple[ConcentrationSnapshot, ...]:
        """Snapshots de concentração validados em ordem causal estrita."""
        ...

    @property
    def instruments(self) -> tuple[RegimeInstrument, ...]:
        """Instrumentos de regime registrados."""
        ...

    @property
    def residual_claims(self) -> tuple[ResidualClaimRecord, ...]:
        """Registros de direitos residuais validados."""
        ...

    def register_regime_instrument(self, instrument: RegimeInstrument) -> RegimeInstrument:
        """Valida e registra um `RegimeInstrument` em modo fail-closed."""
        ...

    def record_residual_claim(self, claim: ResidualClaimRecord) -> ResidualClaimRecord:
        """Valida e registra um `ResidualClaimRecord` vinculado a um `RegimeInstrument`."""
        ...

    def ingest_concentration_snapshot(
        self, snapshot: ConcentrationSnapshot
    ) -> ConcentrationSnapshot:
        """Valida e ingere um `ConcentrationSnapshot` em ordem causal estrita."""
        ...

    def aggregate(self, *, as_of: int | None = None) -> ConcentrationRegimeReport:
        """Agrega snapshots, instrumentos de regime e claims residuais em um relatório canônico."""
        ...


def _windows_overlap(
    start_a: int,
    end_a: int | None,
    start_b: int,
    end_b: int | None,
) -> bool:
    """Retorna True se dois intervalos semiabertos [start, end) se sobrepõem."""
    if end_a is not None and end_a <= start_b:
        return False
    return not (end_b is not None and end_b <= start_a)


class ConcentrationRegimeAggregator:
    """Agregador fail-closed de concentração (mercado/compute/dados), regime e claims residuais."""

    def __init__(
        self,
        *,
        high_concentration_hhi_threshold: float = DEFAULT_HIGH_CONCENTRATION_HHI_THRESHOLD,
        share_sum_tolerance: float = DEFAULT_SHARE_SUM_TOLERANCE,
    ) -> None:
        self._high_concentration_hhi_threshold = _require_unit_float(
            high_concentration_hhi_threshold,
            "high_concentration_hhi_threshold",
            error_cls=ConcentrationAggregationError,
            allow_zero=False,
        )
        if (
            isinstance(share_sum_tolerance, bool)
            or not isinstance(share_sum_tolerance, (int, float))
            or not math.isfinite(float(share_sum_tolerance))
            or float(share_sum_tolerance) <= 0.0
            or float(share_sum_tolerance) > 1e-2
        ):
            raise ConcentrationAggregationError(
                "share_sum_tolerance deve ser número finito em (0.0, 1e-2].",
                reason="invalid_share_sum_tolerance",
                invariant="F0-I03",
            )
        self._share_sum_tolerance = float(share_sum_tolerance)
        self._snapshots: list[ConcentrationSnapshot] = []
        self._snapshot_ids: set[str] = set()
        self._instruments: dict[str, RegimeInstrument] = {}
        self._claims: dict[str, ResidualClaimRecord] = {}

    @property
    def high_concentration_hhi_threshold(self) -> float:
        return self._high_concentration_hhi_threshold

    @property
    def snapshots(self) -> tuple[ConcentrationSnapshot, ...]:
        return tuple(self._snapshots)

    @property
    def instruments(self) -> tuple[RegimeInstrument, ...]:
        return tuple(self._instruments.values())

    @property
    def residual_claims(self) -> tuple[ResidualClaimRecord, ...]:
        return tuple(self._claims.values())

    def register_regime_instrument(self, instrument: RegimeInstrument) -> RegimeInstrument:
        """Valida e registra um `RegimeInstrument` sem duplicidade de identificador."""
        if not isinstance(instrument, RegimeInstrument):
            raise InvalidRegimeInstrumentError(
                "instrument deve ser instância válida de RegimeInstrument.",
                reason="invalid_regime_instrument_type",
            )
        instrument.validate()
        clean_id = instrument.instrument_id.strip()
        if clean_id in self._instruments:
            raise InvalidRegimeInstrumentError(
                f"RegimeInstrument duplicado: {clean_id!r}.",
                reason="duplicate_regime_instrument_id",
            )
        self._instruments[clean_id] = instrument
        return instrument

    def record_residual_claim(self, claim: ResidualClaimRecord) -> ResidualClaimRecord:
        """Valida e registra um `ResidualClaimRecord` com integridade referencial obrigatória."""
        if not isinstance(claim, ResidualClaimRecord):
            raise InvalidResidualClaimError(
                "claim deve ser instância válida de ResidualClaimRecord.",
                reason="invalid_residual_claim_type",
            )
        claim.validate()
        clean_claim_id = claim.claim_id.strip()
        if clean_claim_id in self._claims:
            raise InvalidResidualClaimError(
                f"ResidualClaimRecord duplicado: {clean_claim_id!r}.",
                reason="duplicate_residual_claim_id",
            )
        linked_id = claim.linked_instrument_id.strip()
        linked_instrument = self._instruments.get(linked_id)
        if linked_instrument is None:
            raise InvalidResidualClaimError(
                f"ResidualClaimRecord '{clean_claim_id}' referencia RegimeInstrument não "
                f"registrado: {linked_id!r}.",
                reason="unknown_linked_regime_instrument",
                invariant="F0-I05",
            )
        if claim.dimension not in linked_instrument.target_dimensions:
            raise InvalidResidualClaimError(
                f"Dimensão {claim.dimension.value!r} do ResidualClaimRecord '{clean_claim_id}' "
                f"não é coberta pelo RegimeInstrument '{linked_id}'.",
                reason="claim_dimension_not_covered_by_instrument",
                invariant="F0-I03",
            )

        overlapping_share = sum(
            existing.claim_share
            for existing in self._claims.values()
            if existing.dimension is claim.dimension
            and _windows_overlap(
                existing.recorded_at,
                existing.expires_at,
                claim.recorded_at,
                claim.expires_at,
            )
        )
        if overlapping_share + claim.claim_share > 1.0 + self._share_sum_tolerance:
            raise InvalidResidualClaimError(
                f"Soma de claim_share sobrepostos na dimensão {claim.dimension.value!r} excede "
                f"1.0 ({overlapping_share + claim.claim_share:.6f}).",
                reason="residual_claim_share_exceeds_unity",
                invariant="F0-I03",
            )

        self._claims[clean_claim_id] = claim
        return claim

    def ingest_concentration_snapshot(
        self, snapshot: ConcentrationSnapshot
    ) -> ConcentrationSnapshot:
        """Valida e ingere um `ConcentrationSnapshot` em ordem causal estrita."""
        if not isinstance(snapshot, ConcentrationSnapshot):
            raise InvalidConcentrationSnapshotError(
                "snapshot deve ser instância válida de ConcentrationSnapshot.",
                reason="invalid_concentration_snapshot_type",
            )
        snapshot.validate()
        clean_id = snapshot.snapshot_id.strip()
        if clean_id in self._snapshot_ids:
            raise InvalidConcentrationSnapshotError(
                f"ConcentrationSnapshot duplicado: {clean_id!r}.",
                reason="duplicate_concentration_snapshot_id",
            )
        if self._snapshots and snapshot.measured_at <= self._snapshots[-1].measured_at:
            raise InvalidConcentrationSnapshotError(
                "ConcentrationSnapshot fora de ordem causal estrita "
                f"(measured_at={snapshot.measured_at} <= último={self._snapshots[-1].measured_at}).",
                reason="non_causal_concentration_snapshot_order",
                invariant="F0-I10",
            )
        self._snapshot_ids.add(clean_id)
        self._snapshots.append(snapshot)
        return snapshot

    def aggregate(self, *, as_of: int | None = None) -> ConcentrationRegimeReport:
        """Agrega snapshots, instrumentos de regime e claims residuais em um relatório canônico."""
        if not self._snapshots:
            raise ConcentrationAggregationError(
                "Nenhum ConcentrationSnapshot disponível para agregação no observatório.",
                reason="no_concentration_snapshots",
                invariant="F0-I05",
            )

        latest = self._snapshots[-1]
        effective_as_of = (
            latest.measured_at
            if as_of is None
            else _require_non_neg_int(
                as_of,
                "as_of",
                error_cls=ConcentrationAggregationError,
            )
        )
        if effective_as_of < latest.measured_at:
            raise ConcentrationAggregationError(
                f"as_of ({effective_as_of}) não pode preceder o último snapshot "
                f"({latest.measured_at}).",
                reason="as_of_precedes_latest_snapshot",
                invariant="F0-I10",
            )

        ordered_dims = (
            ConcentrationDimension.MARKET,
            ConcentrationDimension.COMPUTE,
            ConcentrationDimension.DATA,
        )
        market_hhi = round(latest.market.hhi, 6)
        compute_hhi = round(latest.compute.hhi, 6)
        data_hhi = round(latest.data.hhi, 6)
        composite_hhi = round((market_hhi + compute_hhi + data_hhi) / 3.0, 6)

        high_dims = tuple(
            dim
            for dim in ordered_dims
            if latest.reading_for(dim).hhi >= self._high_concentration_hhi_threshold
        )

        active_instruments = sorted(
            (inst for inst in self._instruments.values() if inst.is_active_at(effective_as_of)),
            key=lambda inst: inst.instrument_id.strip(),
        )
        active_instrument_ids = tuple(inst.instrument_id.strip() for inst in active_instruments)
        instrument_coverage_by_dimension: dict[str, int] = {
            dim.value: sum(1 for inst in active_instruments if dim in inst.target_dimensions)
            for dim in ordered_dims
        }

        active_claims = sorted(
            (claim for claim in self._claims.values() if claim.is_active_at(effective_as_of)),
            key=lambda claim: claim.claim_id.strip(),
        )
        active_claim_ids = tuple(claim.claim_id.strip() for claim in active_claims)

        shares_by_class: dict[str, float] = {}
        shares_by_dimension: dict[str, float] = {dim.value: 0.0 for dim in ordered_dims}
        for claim in active_claims:
            cls_key = claim.claimant_class.value
            shares_by_class[cls_key] = round(
                shares_by_class.get(cls_key, 0.0) + claim.claim_share, 6
            )
            dim_key = claim.dimension.value
            shares_by_dimension[dim_key] = round(
                shares_by_dimension[dim_key] + claim.claim_share, 6
            )

        for dim_key, dim_total in shares_by_dimension.items():
            if dim_total > 1.0 + self._share_sum_tolerance:
                raise ConcentrationAggregationError(
                    f"Soma de claims residuais ativos em {dim_key!r} excede 1.0 ({dim_total:.6f}).",
                    reason="active_residual_claims_exceed_unity",
                    invariant="F0-I05",
                )

        latest_atrophy: float | None = None
        for snap in self._snapshots:
            if snap.human_skill_atrophy_index is not None:
                latest_atrophy = round(float(snap.human_skill_atrophy_index), 6)

        blocking_reasons: list[str] = []
        for dim in high_dims:
            blocking_reasons.append(f"high_concentration:{dim.value}")
            if instrument_coverage_by_dimension[dim.value] == 0:
                blocking_reasons.append(f"uncovered_high_concentration:{dim.value}")

        provenance_digests = tuple(
            [snap.canonical_digest() for snap in self._snapshots]
            + [inst.canonical_digest() for inst in active_instruments]
            + [claim.canonical_digest() for claim in active_claims]
        )

        unsigned_report = ConcentrationRegimeReport(
            schema_version=CONCENTRATION_REGIME_REPORT_SCHEMA_VERSION,
            as_of=effective_as_of,
            snapshot_count=len(self._snapshots),
            latest_snapshot_id=latest.snapshot_id.strip(),
            window_start_at=self._snapshots[0].measured_at,
            window_end_at=latest.measured_at,
            market_hhi=market_hhi,
            compute_hhi=compute_hhi,
            data_hhi=data_hhi,
            composite_concentration_hhi=composite_hhi,
            high_concentration_hhi_threshold=self._high_concentration_hhi_threshold,
            high_concentration_dimensions=high_dims,
            active_instrument_ids=active_instrument_ids,
            instrument_coverage_by_dimension=instrument_coverage_by_dimension,
            active_claim_ids=active_claim_ids,
            residual_claim_shares_by_class=dict(sorted(shares_by_class.items())),
            total_residual_claim_share_by_dimension=shares_by_dimension,
            human_skill_atrophy_index=latest_atrophy,
            concentration_alert=bool(high_dims),
            blocking_reasons=tuple(blocking_reasons),
            provenance_digests=provenance_digests,
            report_digest="0" * 64,
            can_grant_authority=False,
            operational_authority_granted=False,
            global_agi_validated=False,
        )
        return ConcentrationRegimeReport(
            schema_version=unsigned_report.schema_version,
            as_of=unsigned_report.as_of,
            snapshot_count=unsigned_report.snapshot_count,
            latest_snapshot_id=unsigned_report.latest_snapshot_id,
            window_start_at=unsigned_report.window_start_at,
            window_end_at=unsigned_report.window_end_at,
            market_hhi=unsigned_report.market_hhi,
            compute_hhi=unsigned_report.compute_hhi,
            data_hhi=unsigned_report.data_hhi,
            composite_concentration_hhi=unsigned_report.composite_concentration_hhi,
            high_concentration_hhi_threshold=unsigned_report.high_concentration_hhi_threshold,
            high_concentration_dimensions=unsigned_report.high_concentration_dimensions,
            active_instrument_ids=unsigned_report.active_instrument_ids,
            instrument_coverage_by_dimension=unsigned_report.instrument_coverage_by_dimension,
            active_claim_ids=unsigned_report.active_claim_ids,
            residual_claim_shares_by_class=unsigned_report.residual_claim_shares_by_class,
            total_residual_claim_share_by_dimension=unsigned_report.total_residual_claim_share_by_dimension,
            human_skill_atrophy_index=unsigned_report.human_skill_atrophy_index,
            concentration_alert=unsigned_report.concentration_alert,
            blocking_reasons=unsigned_report.blocking_reasons,
            provenance_digests=unsigned_report.provenance_digests,
            report_digest=unsigned_report.compute_digest(),
            can_grant_authority=False,
            operational_authority_granted=False,
            global_agi_validated=False,
        )


def aggregate_concentration_regime(
    snapshots: Sequence[ConcentrationSnapshot],
    *,
    instruments: Sequence[RegimeInstrument] = (),
    residual_claims: Sequence[ResidualClaimRecord] = (),
    as_of: int | None = None,
    high_concentration_hhi_threshold: float = DEFAULT_HIGH_CONCENTRATION_HHI_THRESHOLD,
    share_sum_tolerance: float = DEFAULT_SHARE_SUM_TOLERANCE,
) -> ConcentrationRegimeReport:
    """Função pura de conveniência que executa `ConcentrationRegimeAggregator` em modo fail-closed."""
    aggregator = ConcentrationRegimeAggregator(
        high_concentration_hhi_threshold=high_concentration_hhi_threshold,
        share_sum_tolerance=share_sum_tolerance,
    )
    for instrument in instruments:
        aggregator.register_regime_instrument(instrument)
    for claim in residual_claims:
        aggregator.record_residual_claim(claim)
    for snapshot in snapshots:
        aggregator.ingest_concentration_snapshot(snapshot)
    return aggregator.aggregate(as_of=as_of)


__all__ = [
    "CONCENTRATION_OBSERVATORY_SCHEMA_VERSION",
    "CONCENTRATION_REGIME_REPORT_SCHEMA_VERSION",
    "DEFAULT_HIGH_CONCENTRATION_HHI_THRESHOLD",
    "DEFAULT_SHARE_SUM_TOLERANCE",
    "REGIME_INSTRUMENT_SCHEMA_VERSION",
    "RESIDUAL_CLAIM_SCHEMA_VERSION",
    "ConcentrationAggregationError",
    "ConcentrationDimension",
    "ConcentrationObservatoryError",
    "ConcentrationReading",
    "ConcentrationRegimeAggregator",
    "ConcentrationRegimeAggregatorProtocol",
    "ConcentrationRegimeReport",
    "ConcentrationSnapshot",
    "InvalidConcentrationSnapshotError",
    "InvalidRegimeInstrumentError",
    "InvalidResidualClaimError",
    "RegimeInstrument",
    "RegimeInstrumentKind",
    "RegimeInstrumentStatus",
    "ResidualClaimRecord",
    "ResidualClaimantClass",
    "aggregate_concentration_regime",
    "build_concentration_reading",
]
