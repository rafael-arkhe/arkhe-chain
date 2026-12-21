"""Contrato de interface para o pipeline ETL/ELT determinístico do pacote `arkhe_rf`.

Define exclusivamente os tipos congelados de manifesto (`FeatureDatasetManifest`,
`FeaturePipelineResult`) e o protocolo de estágio (`FeaturePipelineStage`), sem
dependências de execução externa.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

ETL_MANIFEST_SCHEMA_VERSION = "1.0.0"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_sha256_hex(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise ValueError(
            f"{field_name} deve ser um digest SHA-256 hexadecimal minúsculo de 64 caracteres; "
            f"recebido: {value!r}"
        )


@dataclass(frozen=True)
class FeatureDatasetManifest:
    """Manifesto imutável com digests SHA-256 verificáveis do dataset de features."""

    input_sha256: str
    output_sha256: str
    schema_version: str
    row_count: int
    stage_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_sha256_hex(self.input_sha256, "input_sha256")
        _validate_sha256_hex(self.output_sha256, "output_sha256")
        if not isinstance(self.schema_version, str) or not self.schema_version.strip():
            raise ValueError("schema_version deve ser uma string não vazia.")
        if isinstance(self.row_count, bool) or not isinstance(self.row_count, int) or self.row_count < 0:
            raise ValueError(f"row_count deve ser um inteiro >= 0; recebido: {self.row_count!r}")
        if not isinstance(self.stage_names, tuple) or any(
            not isinstance(name, str) or not name.strip() for name in self.stage_names
        ):
            raise ValueError("stage_names deve ser uma tupla de nomes de estágios não vazios.")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o manifesto para um dicionário determinístico pronto para JSON."""
        return {
            "input_sha256": self.input_sha256,
            "output_sha256": self.output_sha256,
            "schema_version": self.schema_version,
            "row_count": self.row_count,
            "stage_names": list(self.stage_names),
        }


@runtime_checkable
class FeaturePipelineStage(Protocol):
    """Protocolo para um estágio determinístico do pipeline ETL/ELT de features."""

    @property
    def name(self) -> str:
        """Identificador estável do estágio no manifesto de proveniência."""
        ...

    def transform(self, records: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
        """Transforma uma sequência de registros de entrada em registros normalizados."""
        ...


@dataclass(frozen=True)
class FeaturePipelineResult:
    """Resultado imutável de uma execução completa do pipeline ETL/ELT."""

    records: tuple[dict[str, Any], ...]
    manifest: FeatureDatasetManifest
