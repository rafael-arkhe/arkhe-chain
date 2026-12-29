"""Contrato fail-closed para métricas e seleção de fonte do dashboard `arkhe-rf`.

Define `MetricStatus`, `KpiDefinition`, `MetricPayload` e `SurveillanceSourceConfig`
para impedir auto-execução silenciosa, exigir manifesto/dataset explícito ou modo
sintético explicitamente rotulado com seed fixa e aviso de demonstração.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any


class MetricStatus(str, Enum):
    """Estado explícito de disponibilidade das métricas do observatório RF/ELF."""

    AVAILABLE = "AVAILABLE"
    UNAVAILABLE = "UNAVAILABLE"


class SurveillanceMode(str, Enum):
    """Modos explícitos de aquisição de sinal permitidos no dashboard."""

    MANIFEST = "manifest"
    HARDWARE = "hardware"
    SYNTHETIC = "synthetic"


@dataclass(frozen=True)
class KpiDefinition:
    """Definição explícita e versionada de um KPI RF/ELF."""

    kpi_id: str
    label: str
    unit: str
    source_uri: str
    definition_version: str
    window_utc: str

    def __post_init__(self) -> None:
        for field_name, value in (
            ("kpi_id", self.kpi_id),
            ("label", self.label),
            ("source_uri", self.source_uri),
            ("definition_version", self.definition_version),
            ("window_utc", self.window_utc),
        ):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Campo obrigatório '{field_name}' em KpiDefinition não pode ser vazio.")


@dataclass(frozen=True)
class MetricPayload:
    """Envelope fail-closed para leitura de métricas RF/ELF."""

    status: MetricStatus
    source_uri: str
    definition_version: str
    window_utc: str
    fetched_at: str
    data: Mapping[str, Any] | None = None
    kpis: tuple[KpiDefinition, ...] = field(default_factory=tuple)
    error: str | None = None

    @property
    def is_available(self) -> bool:
        """Retorna True somente quando os dados estão disponíveis e validados."""
        return self.status is MetricStatus.AVAILABLE and self.data is not None


@dataclass(frozen=True)
class SurveillanceSourceConfig:
    """Configuração validada de fonte para execução de vigilância RF/ELF."""

    mode: SurveillanceMode
    source_uri: str
    manifest: Mapping[str, Any] | None = None
    synthetic_seed: int | None = None
    demo_warning: str | None = None


def utc_now_iso() -> str:
    """Retorna timestamp atual em ISO-8601 UTC."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def format_unavailable_message(payload: MetricPayload, context: str) -> str:
    """Formata mensagem padronizada `pt-BR` para estado `UNAVAILABLE`."""
    detail = payload.error or "Fonte não configurada ou inacessível."
    return (
        f"FAIL_CLOSED: {context} | status = {payload.status.value} | "
        f"fonte esperada: {payload.source_uri} | "
        f"última tentativa (UTC): {payload.fetched_at} | "
        f"versão: {payload.definition_version} | janela: {payload.window_utc} | "
        f"detalhe: {detail}"
    )


def resolve_surveillance_source(
    *,
    mode: SurveillanceMode | str,
    manifest_path: str | Path | None = None,
    synthetic_opt_in: bool = False,
    synthetic_seed: int | None = None,
    definition_version: str = "1.0.0",
    window_utc: str = "realtime",
    kpis: Sequence[KpiDefinition] = (),
    now_fn: Callable[[], str] = utc_now_iso,
) -> tuple[SurveillanceSourceConfig | None, MetricPayload]:
    """Valida a fonte de vigilância sob postura estritamente fail-closed.

    Regras:
    - `manifest`: exige caminho explícito para arquivo JSON de manifesto legível e
      não vazio (contendo `dataset_id` ou `source_uri`).
    - `synthetic`: exige `synthetic_opt_in=True` e `synthetic_seed` inteiro explícito,
      produzindo aviso obrigatório de demonstração.
    - `hardware`: exige seleção explícita de backend SoapySDR real.
    """
    attempted_at = now_fn()
    try:
        resolved_mode = mode if isinstance(mode, SurveillanceMode) else SurveillanceMode(str(mode))
    except ValueError:
        payload = MetricPayload(
            status=MetricStatus.UNAVAILABLE,
            source_uri="arkhe-rf://source/unconfigured",
            definition_version=definition_version,
            window_utc=window_utc,
            fetched_at=attempted_at,
            kpis=tuple(kpis),
            error=f"Modo de fonte inválido: {mode!r}.",
        )
        return None, payload

    if resolved_mode is SurveillanceMode.MANIFEST:
        raw_path = str(manifest_path).strip() if manifest_path is not None else ""
        if not raw_path:
            payload = MetricPayload(
                status=MetricStatus.UNAVAILABLE,
                source_uri="arkhe-rf://manifest/missing",
                definition_version=definition_version,
                window_utc=window_utc,
                fetched_at=attempted_at,
                kpis=tuple(kpis),
                error=(
                    "Manifesto/dataset explícito obrigatório para iniciar vigilância. "
                    "Informe um arquivo de manifesto válido ou habilite explicitamente "
                    "o modo sintético rotulado com seed fixa."
                ),
            )
            return None, payload

        path_obj = Path(raw_path)
        source_uri = f"file://{path_obj}"
        if not path_obj.is_file():
            payload = MetricPayload(
                status=MetricStatus.UNAVAILABLE,
                source_uri=source_uri,
                definition_version=definition_version,
                window_utc=window_utc,
                fetched_at=attempted_at,
                kpis=tuple(kpis),
                error=f"Arquivo de manifesto não encontrado: {path_obj}",
            )
            return None, payload

        try:
            manifest_data = json.loads(path_obj.read_text(encoding="utf-8"))
        except Exception as exc:
            payload = MetricPayload(
                status=MetricStatus.UNAVAILABLE,
                source_uri=source_uri,
                definition_version=definition_version,
                window_utc=window_utc,
                fetched_at=attempted_at,
                kpis=tuple(kpis),
                error=f"Manifesto JSON inválido: {exc}",
            )
            return None, payload

        if not isinstance(manifest_data, Mapping) or not (
            manifest_data.get("dataset_id") or manifest_data.get("source_uri")
        ):
            payload = MetricPayload(
                status=MetricStatus.UNAVAILABLE,
                source_uri=source_uri,
                definition_version=definition_version,
                window_utc=window_utc,
                fetched_at=attempted_at,
                kpis=tuple(kpis),
                error="Manifesto deve ser objeto JSON contendo 'dataset_id' ou 'source_uri'.",
            )
            return None, payload

        canonical_uri = str(manifest_data.get("source_uri") or source_uri)
        config = SurveillanceSourceConfig(
            mode=SurveillanceMode.MANIFEST,
            source_uri=canonical_uri,
            manifest=dict(manifest_data),
        )
        payload = MetricPayload(
            status=MetricStatus.AVAILABLE,
            source_uri=canonical_uri,
            definition_version=definition_version,
            window_utc=window_utc,
            fetched_at=attempted_at,
            data={"mode": config.mode.value, "manifest": dict(manifest_data)},
            kpis=tuple(kpis),
        )
        return config, payload

    if resolved_mode is SurveillanceMode.SYNTHETIC:
        if not synthetic_opt_in:
            payload = MetricPayload(
                status=MetricStatus.UNAVAILABLE,
                source_uri="arkhe-rf://synthetic/unconfirmed",
                definition_version=definition_version,
                window_utc=window_utc,
                fetched_at=attempted_at,
                kpis=tuple(kpis),
                error=(
                    "Modo sintético exige confirmação explícita (`synthetic_opt_in=True`) "
                    "e seed inteira fixada."
                ),
            )
            return None, payload

        if isinstance(synthetic_seed, bool) or not isinstance(synthetic_seed, int):
            payload = MetricPayload(
                status=MetricStatus.UNAVAILABLE,
                source_uri="arkhe-rf://synthetic/invalid-seed",
                definition_version=definition_version,
                window_utc=window_utc,
                fetched_at=attempted_at,
                kpis=tuple(kpis),
                error="Modo sintético exige seed inteira explícita e determinística.",
            )
            return None, payload

        source_uri = f"arkhe-rf://synthetic?seed={synthetic_seed}"
        warning = (
            f"AVISO DE DEMONSTRAÇÃO: executando em modo sintético explicitamente rotulado "
            f"(seed={synthetic_seed}). Os sinais exibidos não representam captura de campo."
        )
        config = SurveillanceSourceConfig(
            mode=SurveillanceMode.SYNTHETIC,
            source_uri=source_uri,
            synthetic_seed=synthetic_seed,
            demo_warning=warning,
        )
        payload = MetricPayload(
            status=MetricStatus.AVAILABLE,
            source_uri=source_uri,
            definition_version=definition_version,
            window_utc=window_utc,
            fetched_at=attempted_at,
            data={"mode": config.mode.value, "seed": synthetic_seed, "synthetic_demo": True},
            kpis=tuple(kpis),
        )
        return config, payload

    # SurveillanceMode.HARDWARE
    source_uri = "soapy://antsdr"
    config = SurveillanceSourceConfig(
        mode=SurveillanceMode.HARDWARE,
        source_uri=source_uri,
    )
    payload = MetricPayload(
        status=MetricStatus.AVAILABLE,
        source_uri=source_uri,
        definition_version=definition_version,
        window_utc=window_utc,
        fetched_at=attempted_at,
        data={"mode": config.mode.value},
        kpis=tuple(kpis),
    )
    return config, payload
