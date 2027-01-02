#!/usr/bin/env python3
"""Contrato estrito (fail-closed) de entrada e saída de episódios de simulação aérea 3D.

Define estruturas determinísticas e validadores puros em stdlib Python para
episódios executados em `learnsyslab/gym-pybullet-drones` (modos `pid` e `angle`,
trajetórias 3D e injeção determinística de perda de enlace com corte de empuxo).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
import unicodedata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

CONTRACT_SCHEMA_VERSION = "arkhe.aerial_sim.episode.v1"
_SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")

ALLOWED_CONTROL_MODES: frozenset[str] = frozenset({"pid", "angle"})
ALLOWED_TRAJECTORIES: frozenset[str] = frozenset({"hover", "circle", "waypoints"})
ALLOWED_DRONE_MODELS: frozenset[str] = frozenset({"cf2x", "cf2p"})
ALLOWED_PHYSICS_BACKENDS: frozenset[str] = frozenset({"pyb", "pyb_drag", "pyb_gnd"})

MIN_SIM_FREQ_HZ = 48
MAX_SIM_FREQ_HZ = 1000
MIN_CTRL_FREQ_HZ = 10
MAX_CTRL_FREQ_HZ = 240
MAX_EPISODE_STEPS = 20_000
DEFAULT_MAX_TILT_RAD = 0.35

_INPUT_FIELDS: frozenset[str] = frozenset(
    {
        "schema_version",
        "seed",
        "control_mode",
        "trajectory",
        "drone_model",
        "physics",
        "sim_freq_hz",
        "ctrl_freq_hz",
        "steps",
        "initial_xyz",
        "target_altitude_m",
        "circle_radius_m",
        "max_tilt_rad",
        "link_loss_step",
    }
)


def _require_strict_int(value: Any, name: str, *, minimum: int, maximum: int | None = None) -> int:
    """Valida inteiro estrito (rejeita bool, float e fora da faixa)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Campo '{name}' deve ser inteiro estrito, recebido: {value!r}")
    if value < minimum:
        raise ValueError(f"Campo '{name}' deve ser >= {minimum}, recebido: {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"Campo '{name}' deve ser <= {maximum}, recebido: {value}")
    return value


def _require_finite_float(
    value: Any,
    name: str,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float:
    """Valida float finito (rejeita bool, NaN, +/-Inf e valores fora da faixa)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Campo '{name}' deve ser número finito, recebido: {value!r}")
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError(f"Campo '{name}' deve ser finito, recebido: {value!r}")
    if minimum is not None and parsed < minimum:
        raise ValueError(f"Campo '{name}' deve ser >= {minimum}, recebido: {parsed}")
    if maximum is not None and parsed > maximum:
        raise ValueError(f"Campo '{name}' deve ser <= {maximum}, recebido: {parsed}")
    return parsed


def _require_vec(value: Any, name: str, length: int) -> tuple[float, ...]:
    """Valida vetor numérico de comprimento fixo com todos os elementos finitos."""
    if not isinstance(value, (list, tuple)) or len(value) != length:
        raise ValueError(f"Campo '{name}' deve ser sequência de {length} números finitos.")
    return tuple(_require_finite_float(item, f"{name}[{idx}]") for idx, item in enumerate(value))


def _validate_strict_unicode_nfc(value: str, *, source: str, field: str) -> None:
    """Valida UTF-8 estrito (sem surrogates) e forma normal Unicode NFC (AACA/F0.1)."""
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(
            f"{source}: {field} contém UTF-8 inválido ou surrogate proibido (AACA/F0.1)."
        ) from exc
    if not unicodedata.is_normalized("NFC", value):
        raise ValueError(f"{source}: {field} fora da forma normal Unicode NFC (AACA/F0.1).")


def _validate_decoded_json_strings_nfc(root: Any, *, source: str) -> None:
    """Valida iterativamente todas as strings decodificadas quanto a UTF-8 estrito e NFC."""
    stack: list[tuple[str, Any]] = [("$", root)]
    while stack:
        path, current = stack.pop()
        if isinstance(current, str):
            _validate_strict_unicode_nfc(current, source=source, field=f"string JSON em '{path}'")
        elif isinstance(current, dict):
            for key, val in current.items():
                stack.append((f"{path}.{key}", val))
        elif isinstance(current, list):
            for idx, item in enumerate(current):
                stack.append((f"{path}[{idx}]", item))


def parse_strict_json_object(raw: str | bytes, *, source: str) -> dict[str, Any]:
    """Faz parse de objeto JSON em modo fail-closed (AACA/F0.1).

    Rejeita BOM UTF-8, UTF-8 inválido/surrogates, strings fora da forma normal Unicode NFC,
    constantes não finitas (`NaN`/`Infinity`), overflow IEEE-754 (`1e500` -> `inf`),
    chaves duplicadas e colisões NFC de chaves.
    """
    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="strict")
    elif isinstance(raw, str):
        text = raw
    else:
        raise ValueError(f"{source}: entrada deve ser str ou bytes.")

    if text.startswith("\ufeff"):
        raise ValueError(f"{source}: BOM UTF-8 proibido pela disciplina AACA/F0.1.")
    _validate_strict_unicode_nfc(text, source=source, field="entrada JSON")

    def _reject_constant(token: str) -> Any:
        raise ValueError(f"{source}: constante JSON não permitida: {token!r}")

    def _parse_finite_float(token: str) -> float:
        value = float(token)
        if not math.isfinite(value):
            raise ValueError(
                f"{source}: literal numérico JSON não finito (overflow IEEE-754): {token!r}"
            )
        return value

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        seen_nfc: set[str] = set()
        for key, val in pairs:
            try:
                key.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError(
                    f"{source}: chave JSON com UTF-8 inválido/surrogate: {key!r}"
                ) from exc
            nfc_key = unicodedata.normalize("NFC", key)
            if key in result:
                raise ValueError(f"{source}: chave JSON duplicada detectada: {key!r}")
            if nfc_key in seen_nfc:
                raise ValueError(
                    f"{source}: colisão NFC de chaves JSON detectada: {key!r} (NFC={nfc_key!r})"
                )
            if not unicodedata.is_normalized("NFC", key):
                raise ValueError(f"{source}: chave JSON fora da forma normal Unicode NFC: {key!r}")
            seen_nfc.add(nfc_key)
            result[key] = val
        return result

    parsed = json.loads(
        text,
        parse_constant=_reject_constant,
        parse_float=_parse_finite_float,
        object_pairs_hook=_reject_duplicate_keys,
    )
    if not isinstance(parsed, dict):
        raise ValueError(f"{source}: raiz JSON deve ser um objeto.")
    _validate_decoded_json_strings_nfc(parsed, source=source)
    return parsed


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serializa payload em JSON determinístico (chaves ordenadas, UTF-8, sem NaN)."""
    text = json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return text.encode("utf-8")


def compute_payload_sha256(payload: dict[str, Any]) -> str:
    """Calcula digest SHA-256 hexadecimal do payload JSON canônico."""
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


@dataclass(frozen=True)
class EpisodeInputContract:
    """Contrato imutável de entrada para um episódio determinístico de simulação aérea 3D."""

    schema_version: str = CONTRACT_SCHEMA_VERSION
    seed: int = 42
    control_mode: str = "pid"
    trajectory: str = "hover"
    drone_model: str = "cf2x"
    physics: str = "pyb"
    sim_freq_hz: int = 240
    ctrl_freq_hz: int = 48
    steps: int = 120
    initial_xyz: tuple[float, float, float] = (0.0, 0.0, 0.5)
    target_altitude_m: float = 1.0
    circle_radius_m: float = 0.35
    max_tilt_rad: float = DEFAULT_MAX_TILT_RAD
    link_loss_step: int | None = None

    def __post_init__(self) -> None:
        if self.schema_version != CONTRACT_SCHEMA_VERSION:
            raise ValueError(
                f"schema_version inválido: esperado '{CONTRACT_SCHEMA_VERSION}', "
                f"recebido {self.schema_version!r}"
            )
        _require_strict_int(self.seed, "seed", minimum=0, maximum=2**32 - 1)
        if self.control_mode not in ALLOWED_CONTROL_MODES:
            raise ValueError(
                f"control_mode inválido: {self.control_mode!r}. "
                f"Permitidos: {sorted(ALLOWED_CONTROL_MODES)}"
            )
        if self.trajectory not in ALLOWED_TRAJECTORIES:
            raise ValueError(
                f"trajectory inválida: {self.trajectory!r}. "
                f"Permitidas: {sorted(ALLOWED_TRAJECTORIES)}"
            )
        if self.drone_model not in ALLOWED_DRONE_MODELS:
            raise ValueError(
                f"drone_model inválido: {self.drone_model!r}. "
                f"Permitidos: {sorted(ALLOWED_DRONE_MODELS)}"
            )
        if self.physics not in ALLOWED_PHYSICS_BACKENDS:
            raise ValueError(
                f"physics inválido: {self.physics!r}. "
                f"Permitidos: {sorted(ALLOWED_PHYSICS_BACKENDS)}"
            )
        sim_hz = _require_strict_int(
            self.sim_freq_hz, "sim_freq_hz", minimum=MIN_SIM_FREQ_HZ, maximum=MAX_SIM_FREQ_HZ
        )
        ctrl_hz = _require_strict_int(
            self.ctrl_freq_hz, "ctrl_freq_hz", minimum=MIN_CTRL_FREQ_HZ, maximum=MAX_CTRL_FREQ_HZ
        )
        if sim_hz % ctrl_hz != 0:
            raise ValueError(
                f"sim_freq_hz ({sim_hz}) deve ser múltiplo exato de ctrl_freq_hz ({ctrl_hz})."
            )
        steps = _require_strict_int(self.steps, "steps", minimum=1, maximum=MAX_EPISODE_STEPS)
        xyz = _require_vec(self.initial_xyz, "initial_xyz", 3)
        if xyz[2] < 0.05:
            raise ValueError(
                f"initial_xyz[2] (altitude inicial) deve ser >= 0.05 m, recebido: {xyz[2]}"
            )
        object.__setattr__(self, "initial_xyz", xyz)
        _require_finite_float(
            self.target_altitude_m, "target_altitude_m", minimum=0.1, maximum=50.0
        )
        _require_finite_float(self.circle_radius_m, "circle_radius_m", minimum=0.05, maximum=20.0)
        _require_finite_float(self.max_tilt_rad, "max_tilt_rad", minimum=0.05, maximum=1.0)
        if self.link_loss_step is not None:
            _require_strict_int(self.link_loss_step, "link_loss_step", minimum=0, maximum=steps - 1)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EpisodeInputContract:
        """Constrói e valida o contrato a partir de um dicionário (rejeita campos desconhecidos)."""
        if not isinstance(data, dict):
            raise ValueError("Entrada do contrato deve ser um objeto JSON.")
        unknown = set(data.keys()) - _INPUT_FIELDS
        if unknown:
            raise ValueError(f"Campos desconhecidos rejeitados (fail-closed): {sorted(unknown)}")
        kwargs: dict[str, Any] = dict(data)
        if "initial_xyz" in kwargs and isinstance(kwargs["initial_xyz"], list):
            kwargs["initial_xyz"] = tuple(kwargs["initial_xyz"])
        return cls(**kwargs)

    @classmethod
    def from_json_file(cls, path: Path) -> EpisodeInputContract:
        """Carrega e valida o contrato de entrada a partir de um arquivo JSON."""
        raw = path.read_bytes()
        data = parse_strict_json_object(raw, source=str(path))
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        """Serializa o contrato de entrada para dicionário compatível com JSON."""
        payload = asdict(self)
        payload["initial_xyz"] = list(self.initial_xyz)
        return payload


@dataclass(frozen=True)
class TelemetrySample:
    """Amostra determinística de telemetria em um passo de controle."""

    step: int
    sim_time_s: float
    position_m: tuple[float, float, float]
    target_position_m: tuple[float, float, float]
    velocity_mps: tuple[float, float, float]
    rpy_rad: tuple[float, float, float]
    commanded_rpm: tuple[float, float, float, float]
    position_error_m: float
    link_active: bool
    failsafe_triggered: bool

    def __post_init__(self) -> None:
        _require_strict_int(self.step, "step", minimum=0)
        _require_finite_float(self.sim_time_s, "sim_time_s", minimum=0.0)
        object.__setattr__(self, "position_m", _require_vec(self.position_m, "position_m", 3))
        object.__setattr__(
            self,
            "target_position_m",
            _require_vec(self.target_position_m, "target_position_m", 3),
        )
        object.__setattr__(self, "velocity_mps", _require_vec(self.velocity_mps, "velocity_mps", 3))
        object.__setattr__(self, "rpy_rad", _require_vec(self.rpy_rad, "rpy_rad", 3))
        rpm = _require_vec(self.commanded_rpm, "commanded_rpm", 4)
        if any(val < 0.0 for val in rpm):
            raise ValueError(f"commanded_rpm não pode conter valores negativos: {rpm}")
        object.__setattr__(self, "commanded_rpm", rpm)
        _require_finite_float(self.position_error_m, "position_error_m", minimum=0.0)
        if not isinstance(self.link_active, bool):
            raise ValueError("link_active deve ser booleano.")
        if not isinstance(self.failsafe_triggered, bool):
            raise ValueError("failsafe_triggered deve ser booleano.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "sim_time_s": round(self.sim_time_s, 6),
            "position_m": [round(v, 6) for v in self.position_m],
            "target_position_m": [round(v, 6) for v in self.target_position_m],
            "velocity_mps": [round(v, 6) for v in self.velocity_mps],
            "rpy_rad": [round(v, 6) for v in self.rpy_rad],
            "commanded_rpm": [round(v, 6) for v in self.commanded_rpm],
            "position_error_m": round(self.position_error_m, 6),
            "link_active": self.link_active,
            "failsafe_triggered": self.failsafe_triggered,
        }


@dataclass(frozen=True)
class FailsafeSummary:
    """Resumo verificável do comportamento de corte de empuxo em perda de enlace."""

    injected: bool
    link_loss_step: int | None
    first_cutoff_step: int | None
    cutoff_latency_steps: int | None
    max_rpm_after_link_loss: float | None
    altitude_at_link_loss_m: float | None
    min_altitude_after_link_loss_m: float | None
    altitude_drop_m: float | None
    thrust_cutoff_verified: bool

    def __post_init__(self) -> None:
        if not isinstance(self.injected, bool):
            raise ValueError("injected deve ser booleano.")
        if not isinstance(self.thrust_cutoff_verified, bool):
            raise ValueError("thrust_cutoff_verified deve ser booleano.")
        if not self.injected:
            optional_fields = (
                ("link_loss_step", self.link_loss_step),
                ("first_cutoff_step", self.first_cutoff_step),
                ("cutoff_latency_steps", self.cutoff_latency_steps),
                ("max_rpm_after_link_loss", self.max_rpm_after_link_loss),
                ("altitude_at_link_loss_m", self.altitude_at_link_loss_m),
                ("min_altitude_after_link_loss_m", self.min_altitude_after_link_loss_m),
                ("altitude_drop_m", self.altitude_drop_m),
            )
            populated = [name for name, val in optional_fields if val is not None]
            if populated:
                raise ValueError(
                    "FailsafeSummary inconsistente: injected=False com campos preenchidos: "
                    f"{populated}."
                )
            if self.thrust_cutoff_verified:
                raise ValueError(
                    "FailsafeSummary inconsistente: thrust_cutoff_verified=True com injected=False."
                )
        else:
            loss_step = _require_strict_int(self.link_loss_step, "link_loss_step", minimum=0)
            first_cutoff: int | None = None
            if self.first_cutoff_step is not None:
                first_cutoff = _require_strict_int(
                    self.first_cutoff_step, "first_cutoff_step", minimum=loss_step
                )
            latency: int | None = None
            if self.cutoff_latency_steps is not None:
                latency = _require_strict_int(
                    self.cutoff_latency_steps, "cutoff_latency_steps", minimum=0
                )
            if first_cutoff is None:
                if latency is not None:
                    raise ValueError(
                        "FailsafeSummary inconsistente: cutoff_latency_steps preenchido "
                        "com first_cutoff_step=None."
                    )
            else:
                expected_latency = first_cutoff - loss_step
                if latency != expected_latency:
                    raise ValueError(
                        "FailsafeSummary inconsistente: cutoff_latency_steps "
                        f"({latency}) difere de first_cutoff_step - link_loss_step ({expected_latency})."
                    )
            max_rpm: float | None = None
            if self.max_rpm_after_link_loss is not None:
                max_rpm = _require_finite_float(
                    self.max_rpm_after_link_loss, "max_rpm_after_link_loss", minimum=0.0
                )
            alt_at_loss: float | None = None
            if self.altitude_at_link_loss_m is not None:
                alt_at_loss = _require_finite_float(
                    self.altitude_at_link_loss_m, "altitude_at_link_loss_m"
                )
            min_alt_after: float | None = None
            if self.min_altitude_after_link_loss_m is not None:
                min_alt_after = _require_finite_float(
                    self.min_altitude_after_link_loss_m, "min_altitude_after_link_loss_m"
                )
            alt_drop: float | None = None
            if self.altitude_drop_m is not None:
                alt_drop = _require_finite_float(self.altitude_drop_m, "altitude_drop_m")
            if alt_at_loss is not None and min_alt_after is not None and alt_drop is not None:
                expected_drop = alt_at_loss - min_alt_after
                if not math.isclose(alt_drop, expected_drop, rel_tol=1e-6, abs_tol=1e-6):
                    raise ValueError(
                        "FailsafeSummary inconsistente: altitude_drop_m "
                        f"({alt_drop}) difere de altitude_at_link_loss_m - min_altitude_after_link_loss_m "
                        f"({expected_drop})."
                    )
            if self.thrust_cutoff_verified:
                if first_cutoff != loss_step or latency != 0 or max_rpm != 0.0:
                    raise ValueError(
                        "FailsafeSummary inconsistente: thrust_cutoff_verified=True exige "
                        "first_cutoff_step == link_loss_step, cutoff_latency_steps == 0 e "
                        "max_rpm_after_link_loss == 0.0."
                    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "injected": self.injected,
            "link_loss_step": self.link_loss_step,
            "first_cutoff_step": self.first_cutoff_step,
            "cutoff_latency_steps": self.cutoff_latency_steps,
            "max_rpm_after_link_loss": (
                None
                if self.max_rpm_after_link_loss is None
                else round(self.max_rpm_after_link_loss, 6)
            ),
            "altitude_at_link_loss_m": (
                None
                if self.altitude_at_link_loss_m is None
                else round(self.altitude_at_link_loss_m, 6)
            ),
            "min_altitude_after_link_loss_m": (
                None
                if self.min_altitude_after_link_loss_m is None
                else round(self.min_altitude_after_link_loss_m, 6)
            ),
            "altitude_drop_m": (
                None if self.altitude_drop_m is None else round(self.altitude_drop_m, 6)
            ),
            "thrust_cutoff_verified": self.thrust_cutoff_verified,
        }


@dataclass(frozen=True)
class EpisodeOutputContract:
    """Contrato imutável de saída de um episódio executado com digest determinístico."""

    schema_version: str
    backend: str
    input_contract: EpisodeInputContract
    steps_executed: int
    mean_position_error_m: float
    max_position_error_m: float
    max_tilt_observed_rad: float
    final_position_m: tuple[float, float, float]
    failsafe: FailsafeSummary
    telemetry: tuple[TelemetrySample, ...]
    episode_sha256: str

    def __post_init__(self) -> None:
        if self.schema_version != CONTRACT_SCHEMA_VERSION:
            raise ValueError(f"schema_version inválido: {self.schema_version!r}")
        if not isinstance(self.backend, str) or not self.backend.strip():
            raise ValueError("backend deve ser string não vazia.")
        if not isinstance(self.input_contract, EpisodeInputContract):
            raise ValueError("input_contract deve ser instância de EpisodeInputContract.")
        if not isinstance(self.failsafe, FailsafeSummary):
            raise ValueError("failsafe deve ser instância de FailsafeSummary.")
        if not isinstance(self.telemetry, tuple) or not all(
            isinstance(sample, TelemetrySample) for sample in self.telemetry
        ):
            raise ValueError("telemetry deve ser tupla de TelemetrySample.")
        _require_strict_int(self.steps_executed, "steps_executed", minimum=1)
        if self.steps_executed != self.input_contract.steps:
            raise ValueError(
                f"steps_executed ({self.steps_executed}) difere de "
                f"input_contract.steps ({self.input_contract.steps})."
            )
        if len(self.telemetry) != self.steps_executed:
            raise ValueError(
                f"len(telemetry) ({len(self.telemetry)}) difere de steps_executed ({self.steps_executed})."
            )
        for expected_step, sample in enumerate(self.telemetry):
            if sample.step != expected_step:
                raise ValueError(
                    f"Telemetria fora de ordem ou descontínua no índice {expected_step}: "
                    f"recebido step={sample.step}."
                )
        mean_err = _require_finite_float(
            self.mean_position_error_m, "mean_position_error_m", minimum=0.0
        )
        max_err = _require_finite_float(
            self.max_position_error_m, "max_position_error_m", minimum=0.0
        )
        if max_err + 1e-6 < mean_err:
            raise ValueError(
                f"max_position_error_m ({max_err}) não pode ser menor que "
                f"mean_position_error_m ({mean_err})."
            )
        max_tilt = _require_finite_float(
            self.max_tilt_observed_rad, "max_tilt_observed_rad", minimum=0.0
        )
        object.__setattr__(
            self, "final_position_m", _require_vec(self.final_position_m, "final_position_m", 3)
        )
        if (
            not isinstance(self.episode_sha256, str)
            or _SHA256_HEX_RE.fullmatch(self.episode_sha256) is None
        ):
            raise ValueError(
                "episode_sha256 deve ser hash SHA-256 hexadecimal minúsculo de 64 caracteres."
            )

        # Invariante de integridade fail-closed: métricas agregadas <-> telemetria
        errors = [sample.position_error_m for sample in self.telemetry]
        expected_mean_err = round(sum(errors) / len(errors), 6)
        expected_max_err = round(max(errors), 6)
        expected_max_tilt = round(
            max(max(abs(sample.rpy_rad[0]), abs(sample.rpy_rad[1])) for sample in self.telemetry),
            6,
        )
        expected_final_pos = self.telemetry[-1].position_m

        if not math.isclose(mean_err, expected_mean_err, rel_tol=0.0, abs_tol=1e-5):
            raise ValueError(
                "EpisodeOutputContract inconsistente: mean_position_error_m "
                f"({mean_err}) difere da telemetria ({expected_mean_err})."
            )
        if not math.isclose(max_err, expected_max_err, rel_tol=0.0, abs_tol=1e-5):
            raise ValueError(
                "EpisodeOutputContract inconsistente: max_position_error_m "
                f"({max_err}) difere da telemetria ({expected_max_err})."
            )
        if not math.isclose(max_tilt, expected_max_tilt, rel_tol=0.0, abs_tol=1e-5):
            raise ValueError(
                "EpisodeOutputContract inconsistente: max_tilt_observed_rad "
                f"({max_tilt}) difere da telemetria ({expected_max_tilt})."
            )
        for axis_idx, (actual_coord, expected_coord) in enumerate(
            zip(self.final_position_m, expected_final_pos, strict=True)
        ):
            if not math.isclose(actual_coord, expected_coord, rel_tol=0.0, abs_tol=1e-5):
                raise ValueError(
                    "EpisodeOutputContract inconsistente: "
                    f"final_position_m[{axis_idx}] ({actual_coord}) difere de "
                    f"telemetry[-1].position_m[{axis_idx}] ({expected_coord})."
                )

        # Invariante criptográfico fail-closed: recomputar digest SHA-256 canônico
        body_for_hash = {
            "schema_version": self.schema_version,
            "backend": self.backend,
            "input_contract": self.input_contract.to_dict(),
            "steps_executed": self.steps_executed,
            "mean_position_error_m": round(mean_err, 6),
            "max_position_error_m": round(max_err, 6),
            "max_tilt_observed_rad": round(max_tilt, 6),
            "final_position_m": [round(v, 6) for v in self.final_position_m],
            "failsafe": self.failsafe.to_dict(),
            "telemetry": [sample.to_dict() for sample in self.telemetry],
        }
        expected_sha256 = compute_payload_sha256(body_for_hash)
        if self.episode_sha256 != expected_sha256:
            raise ValueError(
                "EpisodeOutputContract inconsistente: episode_sha256 "
                f"({self.episode_sha256}) difere do digest canônico ({expected_sha256})."
            )

        # Invariante cruzado fail-closed: input_contract <-> failsafe <-> telemetry
        expected_loss_step = self.input_contract.link_loss_step
        if expected_loss_step is None:
            if self.failsafe.injected:
                raise ValueError(
                    "EpisodeOutputContract inconsistente: input_contract.link_loss_step=None "
                    "com failsafe.injected=True."
                )
            for sample in self.telemetry:
                if not sample.link_active or sample.failsafe_triggered:
                    raise ValueError(
                        "EpisodeOutputContract inconsistente: telemetria sinaliza perda de enlace "
                        f"no passo {sample.step} com input_contract.link_loss_step=None."
                    )
        else:
            if not self.failsafe.injected:
                raise ValueError(
                    "EpisodeOutputContract inconsistente: input_contract.link_loss_step="
                    f"{expected_loss_step} exige failsafe.injected=True."
                )
            if self.failsafe.link_loss_step != expected_loss_step:
                raise ValueError(
                    "EpisodeOutputContract inconsistente: failsafe.link_loss_step "
                    f"({self.failsafe.link_loss_step}) difere de input_contract.link_loss_step "
                    f"({expected_loss_step})."
                )
            if expected_loss_step >= self.steps_executed:
                raise ValueError(
                    "EpisodeOutputContract inconsistente: link_loss_step "
                    f"({expected_loss_step}) deve ser < steps_executed ({self.steps_executed})."
                )
            if (
                self.failsafe.first_cutoff_step is not None
                and self.failsafe.first_cutoff_step >= self.steps_executed
            ):
                raise ValueError(
                    "EpisodeOutputContract inconsistente: failsafe.first_cutoff_step "
                    f"({self.failsafe.first_cutoff_step}) deve ser < steps_executed "
                    f"({self.steps_executed})."
                )

            for sample in self.telemetry[:expected_loss_step]:
                if not sample.link_active or sample.failsafe_triggered:
                    raise ValueError(
                        "EpisodeOutputContract inconsistente: falha de enlace antecipada "
                        f"no passo {sample.step} antes de link_loss_step={expected_loss_step}."
                    )

            post_loss = self.telemetry[expected_loss_step:]
            observed_max_rpm = max(max(sample.commanded_rpm) for sample in post_loss)
            observed_first_cutoff = next(
                (sample.step for sample in post_loss if max(sample.commanded_rpm) == 0.0),
                None,
            )
            all_post_loss_latched = all(
                (not sample.link_active) and sample.failsafe_triggered for sample in post_loss
            )

            if self.failsafe.first_cutoff_step != observed_first_cutoff:
                raise ValueError(
                    "EpisodeOutputContract inconsistente: failsafe.first_cutoff_step "
                    f"({self.failsafe.first_cutoff_step}) difere da telemetria "
                    f"({observed_first_cutoff})."
                )
            if self.failsafe.max_rpm_after_link_loss is None or not math.isclose(
                self.failsafe.max_rpm_after_link_loss,
                observed_max_rpm,
                rel_tol=1e-6,
                abs_tol=1e-6,
            ):
                raise ValueError(
                    "EpisodeOutputContract inconsistente: failsafe.max_rpm_after_link_loss "
                    f"({self.failsafe.max_rpm_after_link_loss}) difere do máximo observado "
                    f"na telemetria pós-falha ({observed_max_rpm})."
                )
            if self.failsafe.min_altitude_after_link_loss_m is not None:
                observed_min_alt = min(sample.position_m[2] for sample in post_loss)
                if not math.isclose(
                    self.failsafe.min_altitude_after_link_loss_m,
                    observed_min_alt,
                    rel_tol=1e-6,
                    abs_tol=1e-6,
                ):
                    raise ValueError(
                        "EpisodeOutputContract inconsistente: "
                        "failsafe.min_altitude_after_link_loss_m "
                        f"({self.failsafe.min_altitude_after_link_loss_m}) difere da telemetria "
                        f"({observed_min_alt})."
                    )
            if self.failsafe.thrust_cutoff_verified:
                if (
                    not all_post_loss_latched
                    or observed_max_rpm != 0.0
                    or observed_first_cutoff != expected_loss_step
                ):
                    raise ValueError(
                        "EpisodeOutputContract inconsistente: thrust_cutoff_verified=True "
                        "contradiz a telemetria pós-perda de enlace."
                    )

    @classmethod
    def build(
        cls,
        *,
        backend: str,
        input_contract: EpisodeInputContract,
        telemetry: list[TelemetrySample] | tuple[TelemetrySample, ...],
        failsafe: FailsafeSummary,
    ) -> EpisodeOutputContract:
        """Constrói o contrato de saída calculando métricas agregadas e digest SHA-256 canônico."""
        samples = tuple(telemetry)
        if not samples:
            raise ValueError("Episódio não pode produzir telemetria vazia.")

        errors = [sample.position_error_m for sample in samples]
        mean_err = sum(errors) / len(errors)
        max_err = max(errors)
        max_tilt = max(max(abs(sample.rpy_rad[0]), abs(sample.rpy_rad[1])) for sample in samples)
        final_pos = samples[-1].position_m

        body_for_hash = {
            "schema_version": CONTRACT_SCHEMA_VERSION,
            "backend": backend,
            "input_contract": input_contract.to_dict(),
            "steps_executed": len(samples),
            "mean_position_error_m": round(mean_err, 6),
            "max_position_error_m": round(max_err, 6),
            "max_tilt_observed_rad": round(max_tilt, 6),
            "final_position_m": [round(v, 6) for v in final_pos],
            "failsafe": failsafe.to_dict(),
            "telemetry": [sample.to_dict() for sample in samples],
        }
        digest = compute_payload_sha256(body_for_hash)
        return cls(
            schema_version=CONTRACT_SCHEMA_VERSION,
            backend=backend,
            input_contract=input_contract,
            steps_executed=len(samples),
            mean_position_error_m=round(mean_err, 6),
            max_position_error_m=round(max_err, 6),
            max_tilt_observed_rad=round(max_tilt, 6),
            final_position_m=final_pos,
            failsafe=failsafe,
            telemetry=samples,
            episode_sha256=digest,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "backend": self.backend,
            "input_contract": self.input_contract.to_dict(),
            "steps_executed": self.steps_executed,
            "mean_position_error_m": round(self.mean_position_error_m, 6),
            "max_position_error_m": round(self.max_position_error_m, 6),
            "max_tilt_observed_rad": round(self.max_tilt_observed_rad, 6),
            "final_position_m": [round(v, 6) for v in self.final_position_m],
            "failsafe": self.failsafe.to_dict(),
            "telemetry": [sample.to_dict() for sample in self.telemetry],
            "episode_sha256": self.episode_sha256,
        }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validador de contrato de entrada/saída de episódio de simulação aérea 3D."
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Valida o contrato padrão e imprime resumo JSON determinístico.",
    )
    parser.add_argument(
        "--validate-input",
        type=Path,
        default=None,
        help="Caminho de arquivo JSON de entrada de episódio para validação fail-closed.",
    )
    args = parser.parse_args(argv)

    if args.validate_input is not None:
        contract = EpisodeInputContract.from_json_file(args.validate_input)
        print(json.dumps({"status": "ok", "input_contract": contract.to_dict()}, indent=2))
        return 0

    default_contract = EpisodeInputContract()
    print(
        json.dumps(
            {
                "status": "ok",
                "schema_version": CONTRACT_SCHEMA_VERSION,
                "default_input_sha256": compute_payload_sha256(default_contract.to_dict()),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(_main())
