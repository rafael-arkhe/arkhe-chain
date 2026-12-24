"""Executor determinístico de pipeline ETL/ELT para features espectrais de `arkhe_rf`.

Consome o contrato imutável definido em :mod:`arkhe_rf.etl_contract` e produz
registros de features canônicos acompanhados de :class:`FeatureDatasetManifest`
com digests ``SHA-256`` verificáveis em CI.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import numpy as np

from .etl_contract import (
    ETL_MANIFEST_SCHEMA_VERSION,
    ELTContractError,
    FeatureDatasetManifest,
    FeaturePipelineResult,
    FeaturePipelineStage,
    _jcs_normalize_utf8_nfc,
    canonical_jcs_bytes,
)
from .features import extract_features, feature_vector_size


def _normalize_float(value: float, precision: int = 12) -> float:
    if not math.isfinite(value):
        raise ValueError(f"Valor numérico não finito rejeitado no pipeline determinístico: {value!r}")
    rounded = round(float(value), precision)
    return 0.0 if rounded == 0.0 else rounded


def _canonicalize_value(value: Any, *, float_precision: int = 12) -> Any:
    """Converte tipos NumPy/Python em estruturas JSON-canônicas determinísticas."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, np.integer)):
        return int(value)
    if isinstance(value, (float, np.floating)):
        return _normalize_float(float(value), precision=float_precision)
    if isinstance(value, (complex, np.complexfloating)):
        return {
            "imag": _normalize_float(float(value.imag), precision=float_precision),
            "real": _normalize_float(float(value.real), precision=float_precision),
        }
    if isinstance(value, str):
        return _jcs_normalize_utf8_nfc(value)
    if isinstance(value, np.ndarray):
        if np.iscomplexobj(value):
            return {
                "imag": [_normalize_float(float(v), precision=float_precision) for v in value.imag.ravel()],
                "real": [_normalize_float(float(v), precision=float_precision) for v in value.real.ravel()],
                "shape": list(value.shape),
            }
        return [_canonicalize_value(item, float_precision=float_precision) for item in value.tolist()]
    if isinstance(value, Mapping):
        normalized_map: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                raise ELTContractError(f"Chave de objeto canônico deve ser string: {k!r}")
            norm_k = _jcs_normalize_utf8_nfc(k)
            if norm_k in normalized_map:
                raise ELTContractError(f"Colisão de chaves após normalização NFC em payload ETL: {norm_k!r}")
            normalized_map[norm_k] = _canonicalize_value(v, float_precision=float_precision)
        return {k: normalized_map[k] for k in sorted(normalized_map, key=lambda key: key.encode("utf-16-be"))}
    if isinstance(value, (list, tuple)):
        return [_canonicalize_value(item, float_precision=float_precision) for item in value]
    raise TypeError(f"Tipo não suportado para serialização canônica determinística: {type(value).__name__}")


def canonical_json_bytes(payload: Any, *, float_precision: int = 12) -> bytes:
    """Serializa ``payload`` em bytes JSON UTF-8 canônicos sob `UTF-8 -> NFC -> JCS` (RFC 8785)."""
    normalized = _canonicalize_value(payload, float_precision=float_precision)
    return canonical_jcs_bytes(normalized)


def compute_canonical_sha256(payload: Any, *, float_precision: int = 12) -> str:
    """Calcula o digest ``SHA-256`` hexadecimal de ``payload`` em forma canônica."""
    return hashlib.sha256(canonical_json_bytes(payload, float_precision=float_precision)).hexdigest()


def _parse_iq_array(record: Mapping[str, Any]) -> np.ndarray:
    if "iq" in record:
        iq = np.asarray(record["iq"], dtype=np.complex128)
    elif "iq_real" in record and "iq_imag" in record:
        real = np.asarray(record["iq_real"], dtype=np.float64)
        imag = np.asarray(record["iq_imag"], dtype=np.float64)
        if real.shape != imag.shape:
            raise ValueError(f"iq_real {real.shape} e iq_imag {imag.shape} devem ter o mesmo formato.")
        iq = real + 1j * imag
    else:
        raise ValueError("Registro de entrada deve conter 'iq' ou o par ('iq_real', 'iq_imag').")

    if iq.ndim != 1 or iq.size == 0:
        raise ValueError("Bloco IQ deve ser um vetor 1D não vazio.")
    if not (np.all(np.isfinite(iq.real)) and np.all(np.isfinite(iq.imag))):
        raise ValueError("Bloco IQ contém valores não finitos (NaN ou Inf).")
    return iq


class SpectralFeatureExtractStage:
    """Estágio de extração espectral IQ -> features 68-dim compatível com :class:`FeaturePipelineStage`."""

    name: str = "spectral_feature_extract"

    def __init__(self, *, float_precision: int = 12) -> None:
        self._float_precision = float_precision

    def transform(self, records: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
        extracted: list[dict[str, Any]] = []
        for idx, record in enumerate(records):
            record_id = str(record.get("record_id", f"record-{idx:06d}"))
            iq = _parse_iq_array(record)
            sample_rate = float(record["sample_rate"])
            center_freq = float(record.get("center_freq", 0.0))
            fft_size = int(record["fft_size"]) if record.get("fft_size") is not None else None

            feat = extract_features(
                iq,
                sample_rate=sample_rate,
                center_freq=center_freq,
                fft_size=fft_size,
            )
            vector = [
                _normalize_float(float(v), precision=self._float_precision)
                for v in feat["feature_vector"].tolist()
            ]
            extracted.append(
                {
                    "record_id": record_id,
                    "center_freq_hz": _normalize_float(center_freq, precision=self._float_precision),
                    "sample_rate_hz": _normalize_float(sample_rate, precision=self._float_precision),
                    "snr_db": _normalize_float(float(feat["snr_db"]), precision=self._float_precision),
                    "peak_freq_hz": _normalize_float(
                        float(feat["peak_freq"]), precision=self._float_precision
                    ),
                    "peak_freq_offset_hz": _normalize_float(
                        float(feat["peak_freq_offset"]), precision=self._float_precision
                    ),
                    "peak_power_db": _normalize_float(
                        float(feat["peak_power_db"]), precision=self._float_precision
                    ),
                    "noise_floor_db": _normalize_float(
                        float(feat["noise_floor_db"]), precision=self._float_precision
                    ),
                    "num_peaks": int(feat["num_peaks"]),
                    "band_flatness_db": _normalize_float(
                        float(feat["band_power"]["band_flatness_db"]),
                        precision=self._float_precision,
                    ),
                    "feature_vector": vector,
                }
            )
        return tuple(extracted)


class FeatureValidationStage:
    """Estágio de validação de esquema e ordenação determinística por ``record_id``."""

    name: str = "feature_schema_validate_and_sort"

    def __init__(self, *, expected_vector_dim: int | None = None) -> None:
        self._expected_dim = expected_vector_dim if expected_vector_dim is not None else feature_vector_size()

    def transform(self, records: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
        validated: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for record in records:
            record_id = str(record.get("record_id", "")).strip()
            if not record_id:
                raise ValueError("Registro de feature deve possuir 'record_id' não vazio.")
            if record_id in seen_ids:
                raise ValueError(f"record_id duplicado detectado no dataset: {record_id!r}")
            seen_ids.add(record_id)

            vector = record.get("feature_vector")
            if not isinstance(vector, Sequence) or isinstance(vector, (str, bytes)):
                raise ValueError(f"feature_vector ausente ou inválido para {record_id!r}.")
            if len(vector) != self._expected_dim:
                raise ValueError(
                    f"feature_vector de {record_id!r} possui dimensão {len(vector)}, "
                    f"esperado {self._expected_dim}."
                )
            for item in vector:
                if not isinstance(item, (int, float)) or isinstance(item, bool) or not math.isfinite(item):
                    raise ValueError(f"Valor inválido em feature_vector de {record_id!r}: {item!r}")

            validated.append(dict(record))

        validated.sort(key=lambda row: row["record_id"])
        return tuple(validated)


class DeterministicFeatureETLPipeline:
    """Orquestra estágios :class:`FeaturePipelineStage` e emite :class:`FeatureDatasetManifest`."""

    def __init__(
        self,
        stages: Sequence[FeaturePipelineStage],
        *,
        schema_version: str = ETL_MANIFEST_SCHEMA_VERSION,
        float_precision: int = 12,
    ) -> None:
        if not stages:
            raise ValueError("Pipeline ETL deve receber ao menos um estágio.")
        for stage in stages:
            if not isinstance(stage, FeaturePipelineStage):
                raise TypeError(f"Estágio {stage!r} não satisfaz o protocolo FeaturePipelineStage.")
        self._stages = tuple(stages)
        self._schema_version = schema_version
        self._float_precision = float_precision

    @property
    def stages(self) -> tuple[FeaturePipelineStage, ...]:
        return self._stages

    def run(self, raw_records: Sequence[Mapping[str, Any]]) -> FeaturePipelineResult:
        """Executa todos os estágios em sequência e gera o manifesto SHA-256."""
        input_sha256 = compute_canonical_sha256(list(raw_records), float_precision=self._float_precision)
        current: tuple[dict[str, Any], ...] = tuple(dict(r) for r in raw_records)
        for stage in self._stages:
            current = stage.transform(current)

        output_sha256 = compute_canonical_sha256(list(current), float_precision=self._float_precision)
        manifest = FeatureDatasetManifest(
            input_sha256=input_sha256,
            output_sha256=output_sha256,
            schema_version=self._schema_version,
            row_count=len(current),
            stage_names=tuple(stage.name for stage in self._stages),
        )
        return FeaturePipelineResult(records=current, manifest=manifest)

    def run_and_write_manifest(
        self,
        raw_records: Sequence[Mapping[str, Any]],
        output_dir: Path,
    ) -> FeaturePipelineResult:
        """Executa o pipeline e grava ``features.json`` e ``manifest.json`` canônicos."""
        result = self.run(raw_records)
        output_dir.mkdir(parents=True, exist_ok=True)

        features_bytes = canonical_json_bytes(list(result.records), float_precision=self._float_precision)
        manifest_bytes = canonical_json_bytes(
            result.manifest.to_dict(), float_precision=self._float_precision
        )
        (output_dir / "features.json").write_bytes(features_bytes)
        (output_dir / "manifest.json").write_bytes(manifest_bytes)
        return result


def verify_feature_manifest(
    records: Sequence[Mapping[str, Any]],
    manifest: FeatureDatasetManifest,
    *,
    float_precision: int = 12,
) -> bool:
    """Valida de forma fail-closed se ``records`` corresponde ao ``manifest`` informado."""
    if len(records) != manifest.row_count:
        return False
    digest = compute_canonical_sha256(list(records), float_precision=float_precision)
    return digest == manifest.output_sha256


def build_default_rf_etl_pipeline(
    *,
    schema_version: str = ETL_MANIFEST_SCHEMA_VERSION,
    float_precision: int = 12,
) -> DeterministicFeatureETLPipeline:
    """Constroi o pipeline ETL padrão de extração e validação espectral de ``arkhe_rf``."""
    return DeterministicFeatureETLPipeline(
        stages=(
            SpectralFeatureExtractStage(float_precision=float_precision),
            FeatureValidationStage(),
        ),
        schema_version=schema_version,
        float_precision=float_precision,
    )
