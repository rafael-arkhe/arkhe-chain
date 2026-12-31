#!/usr/bin/env python3
"""Normalizador mínimo fail-closed de `diff all` (Betaflight/iNav) e rádio (EdgeTX/ExpressLRS).

Converte saídas `diff all` da CLI do controlador de voo para JSON canônico compatível com os
JSON Schemas fechados em `schemas/flight-config/` e oferece validação offline via Draft 2020-12.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any, TypeGuard

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMAS_DIR = REPO_ROOT / "schemas" / "flight-config"

FC_PROFILE_SCHEMA = "flight-controller-profile.v1.schema.json"
RADIO_PROFILE_SCHEMA = "radio-profile.v1.schema.json"
BUNDLE_SCHEMA = "flight-profile-bundle.v1.schema.json"

_HEADER_RE = re.compile(
    r"^#\s*(?P<family>Betaflight|INAV|iNav)\s*/\s*(?P<board>[A-Za-z0-9_.-]+)"
    r"(?:\s*\([^)]*\))?\s+(?P<version>\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?)\b",
    re.IGNORECASE,
)
_SEMVER_MAJOR_RE = re.compile(r"^(?P<major>[1-9]\d*)\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?$")
_SET_RE = re.compile(r"^set\s+(?P<key>[A-Za-z0-9_]+)\s*=\s*(?P<value>\S+)\s*$")
_MAP_RE = re.compile(r"^map\s+(?P<value>[A-Za-z0-9]+)\s*$")
_AUX_RE = re.compile(
    r"^aux\s+(?P<slot>\d+)\s+(?P<mode_id>\d+)\s+(?P<aux_index>\d+)\s+"
    r"(?P<range_start>\d+)\s+(?P<range_end>\d+)(?:\s+\d+\s+\d+)?\s*$"
)
_SERIAL_RE = re.compile(
    r"^serial\s+(?P<port_id>\d+)\s+(?P<function_mask>\d+)\s+"
    r"(?P<msp_baud>\d+)\s+(?P<gps_baud>\d+)\s+"
    r"(?P<telemetry_baud>\d+)\s+(?P<blackbox_baud>\d+)\s*$"
)

_FAMILY_CANONICAL: dict[str, str] = {
    "betaflight": "Betaflight",
    "inav": "iNav",
}

_AUX_MODE_NAMES: dict[int, str] = {
    0: "ARM",
    1: "ANGLE",
    2: "HORIZON",
    13: "BEEPER",
    27: "FAILSAFE",
    28: "PREARM",
    35: "FLIP_OVER_AFTER_CRASH",
}

_SERIAL_RX_FUNCTION_MASK = 64
_ALLOWED_MOTOR_PWM_PROTOCOLS: frozenset[str] = frozenset(
    {"DSHOT150", "DSHOT300", "DSHOT600", "DSHOT1200"}
)


class FlightConfigNormalizationError(ValueError):
    """Erro fail-closed disparado quando a entrada `diff all` ou parâmetros são inválidos."""


class FlightConfigValidationError(ValueError):
    """Erro fail-closed disparado quando o perfil JSON viola o JSON Schema normativo."""


def _parse_int(raw: str, field_name: str) -> int:
    try:
        return int(raw)
    except ValueError as exc:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: valor inteiro inválido para `{field_name}`: {raw!r}"
        ) from exc


def _normalize_cell_voltage(raw: str, field_name: str) -> float:
    value = _parse_int(raw, field_name)
    if value >= 100:
        return round(value / 100.0, 2)
    if value >= 10:
        return round(value / 10.0, 2)
    return float(value)


def normalize_diff_all(raw_text: str) -> dict[str, Any]:
    """Normaliza uma saída textual `diff all` de Betaflight ou iNav para JSON estruturado.

    Mantém semântica estritamente fail-closed: campos críticos ausentes (como `failsafe_procedure`,
    `serialrx_provider`, `map` ou `ARM` em `AUX1`) não recebem defaults permissivos, garantindo que
    a validação contra o schema fechado rejeite configurações incompletas ou inseguras.
    """
    if not raw_text or not raw_text.strip():
        raise FlightConfigNormalizationError("FAIL_CLOSED: entrada `diff all` vazia.")

    firmware: dict[str, Any] | None = None
    receiver: dict[str, Any] = {}
    failsafe: dict[str, Any] = {}
    modes: dict[str, Any] = {}
    aux_slots: dict[int, tuple[int, str, int, int]] = {}
    serial_ports: dict[int, int] = {}
    motor_pwm_protocol: str | None = None
    battery: dict[str, Any] = {}

    for line_no, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue

        if firmware is None and stripped.startswith("#"):
            header_match = _HEADER_RE.match(stripped)
            if header_match is not None:
                family_key = header_match.group("family").lower()
                firmware = {
                    "family": _FAMILY_CANONICAL[family_key],
                    "version": header_match.group("version"),
                    "board": header_match.group("board"),
                }
            continue

        if stripped.startswith("#"):
            continue

        command = stripped.split(None, 1)[0].lower()

        if command == "map":
            map_match = _MAP_RE.match(stripped)
            if map_match is None:
                raise FlightConfigNormalizationError(
                    f"FAIL_CLOSED: linha `map` malformada na linha {line_no}: {stripped!r}"
                )
            raw_map = map_match.group("value").upper()
            if len(raw_map) == 4 and raw_map.isalpha():
                receiver["channel_map"] = raw_map
            elif len(raw_map) == 8 and raw_map[:4].isalpha() and raw_map[4:] == "1234":
                receiver["channel_map"] = raw_map[:4]
            else:
                raise FlightConfigNormalizationError(
                    f"FAIL_CLOSED: remapeamento de canais/AUX não permitido na linha {line_no}: "
                    f"{raw_map!r} (permitido apenas sufixo AUX canônico `1234` ou forma curta de 4 canais)."
                )
            continue

        if command == "set":
            set_match = _SET_RE.match(stripped)
            if set_match is None:
                raise FlightConfigNormalizationError(
                    f"FAIL_CLOSED: linha `set` malformada na linha {line_no}: {stripped!r}"
                )
            key = set_match.group("key").lower()
            value = set_match.group("value")

            if key in {"serialrx_provider", "rx_serial_provider"}:
                receiver["protocol"] = value.upper()
            elif key == "failsafe_procedure":
                failsafe["procedure"] = value.upper()
            elif key == "failsafe_delay":
                failsafe["delay_ds"] = _parse_int(value, key)
            elif key == "failsafe_throttle_low_delay":
                failsafe["throttle_low_delay_ds"] = _parse_int(value, key)
            elif key == "vbat_min_cell_voltage":
                battery["min_cell_voltage"] = _normalize_cell_voltage(value, key)
            elif key == "vbat_warning_cell_voltage":
                battery["warning_cell_voltage"] = _normalize_cell_voltage(value, key)
            elif key == "force_battery_cell_count":
                battery["cell_count"] = _parse_int(value, key)
            elif key == "motor_pwm_protocol":
                motor_pwm_protocol = value.upper()
            continue

        if command == "serial":
            serial_match = _SERIAL_RE.match(stripped)
            if serial_match is None:
                raise FlightConfigNormalizationError(
                    f"FAIL_CLOSED: linha `serial` malformada na linha {line_no}: {stripped!r}"
                )
            port_id = _parse_int(serial_match.group("port_id"), "serial.port_id")
            function_mask = _parse_int(serial_match.group("function_mask"), "serial.function_mask")
            serial_ports[port_id] = function_mask
            continue

        if command == "aux":
            aux_match = _AUX_RE.match(stripped)
            if aux_match is None:
                raise FlightConfigNormalizationError(
                    f"FAIL_CLOSED: linha `aux` malformada na linha {line_no}: {stripped!r}"
                )
            slot = _parse_int(aux_match.group("slot"), "aux.slot")
            mode_id = _parse_int(aux_match.group("mode_id"), "aux.mode_id")
            aux_index = _parse_int(aux_match.group("aux_index"), "aux.aux_index")
            range_start = _parse_int(aux_match.group("range_start"), "aux.range_start")
            range_end = _parse_int(aux_match.group("range_end"), "aux.range_end")

            if range_start >= range_end:
                aux_slots.pop(slot, None)
                continue

            aux_channel = f"AUX{aux_index + 1}"
            aux_slots[slot] = (mode_id, aux_channel, range_start, range_end)
            continue

    if firmware is None:
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED: cabeçalho de firmware Betaflight/iNav ausente ou não reconhecido."
        )

    if serial_ports and not any(mask & _SERIAL_RX_FUNCTION_MASK for mask in serial_ports.values()):
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED: nenhuma UART possui o bit Serial RX (function_mask & 64) ativo "
            "nas linhas `serial`."
        )

    if motor_pwm_protocol is not None and motor_pwm_protocol not in _ALLOWED_MOTOR_PWM_PROTOCOLS:
        allowed = ", ".join(sorted(_ALLOWED_MOTOR_PWM_PROTOCOLS))
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: `motor_pwm_protocol` inseguro ou legado: {motor_pwm_protocol!r} "
            f"(permitidos: {allowed})."
        )

    additional_modes: list[dict[str, Any]] = []
    for slot in sorted(aux_slots):
        mode_id, aux_channel, range_start, range_end = aux_slots[slot]
        if mode_id == 0:
            if "arm" in modes:
                raise FlightConfigNormalizationError(
                    "FAIL_CLOSED: múltiplos slots ativos para o modo ARM não são permitidos."
                )
            modes["arm"] = {
                "aux_channel": aux_channel,
                "range_start": range_start,
                "range_end": range_end,
            }
        else:
            additional_modes.append(
                {
                    "mode_name": _AUX_MODE_NAMES.get(mode_id, f"MODE_{mode_id}"),
                    "aux_channel": aux_channel,
                    "range_start": range_start,
                    "range_end": range_end,
                }
            )

    if additional_modes:
        modes["additional_modes"] = additional_modes

    profile: dict[str, Any] = {
        "schema_version": "arkhe.flight-config.fc-profile.v1",
        "source_format": "diff_all",
        "firmware": firmware,
        "receiver": receiver,
        "failsafe": failsafe,
        "modes": modes,
    }
    if battery:
        profile["battery"] = battery

    return profile


def _extract_major(version: str, field_name: str) -> int:
    match = _SEMVER_MAJOR_RE.match(version.strip())
    if match is None:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: versão semântica inválida para `{field_name}`: {version!r}"
        )
    return int(match.group("major"))


def normalize_radio_profile(
    *,
    edgetx_version: str,
    elrs_tx_version: str,
    elrs_rx_version: str,
    channel_order: str = "AETR",
    rf_protocol: str = "CRSF",
    arm_aux_channel: str = "AUX1",
    arm_switch_name: str = "SA",
    disarmed_us: int = 1000,
    armed_us: int = 2000,
) -> dict[str, Any]:
    """Monta o JSON canônico de perfil de rádio EdgeTX/ExpressLRS."""
    tx_major = _extract_major(elrs_tx_version, "elrs_tx_version")
    rx_major = _extract_major(elrs_rx_version, "elrs_rx_version")

    return {
        "schema_version": "arkhe.flight-config.radio-profile.v1",
        "radio_os": {
            "family": "EdgeTX",
            "version": edgetx_version.strip(),
            "channel_order": channel_order.strip().upper(),
        },
        "link": {
            "protocol": "ExpressLRS",
            "rf_protocol": rf_protocol.strip().upper(),
            "tx_version": elrs_tx_version.strip(),
            "rx_version": elrs_rx_version.strip(),
            "tx_major": tx_major,
            "rx_major": rx_major,
            "major_version_match": tx_major == rx_major,
        },
        "arm_switch": {
            "aux_channel": arm_aux_channel.strip().upper(),
            "switch_name": arm_switch_name.strip(),
            "disarmed_us": disarmed_us,
            "armed_us": armed_us,
        },
    }


def _forbid_network_retrieve(uri: str) -> Any:
    raise RuntimeError(
        f"FAIL_CLOSED: resolução externa ou URI de schema não registrada bloqueada: {uri}"
    )


def load_offline_schema_registry(
    schemas_dir: Path = DEFAULT_SCHEMAS_DIR,
) -> tuple[dict[str, dict[str, Any]], Any]:
    """Carrega todos os schemas locais em um registro offline fail-closed (sem rede)."""
    from referencing import Registry, Resource

    schemas_by_file: dict[str, dict[str, Any]] = {}
    resources: list[tuple[str, Any]] = []

    for schema_path in sorted(schemas_dir.glob("*.schema.json")):
        doc = json.loads(schema_path.read_text(encoding="utf-8"))
        schema_id = doc.get("$id")
        if not isinstance(schema_id, str) or not schema_id:
            raise FlightConfigValidationError(
                f"FAIL_CLOSED: schema sem `$id` válido: {schema_path}"
            )
        schemas_by_file[schema_path.name] = doc
        resources.append((schema_id, Resource.from_contents(doc)))

    registry = Registry(retrieve=_forbid_network_retrieve).with_resources(resources)
    return schemas_by_file, registry


def _is_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _validate_fc_profile_invariants(
    fc_payload: Any,
    prefix: str = "",
) -> list[str]:
    """Valida invariantes cruzados de segurança do perfil de controlador de voo."""
    if not isinstance(fc_payload, dict):
        return []

    errors: list[str] = []

    battery = fc_payload.get("battery")
    if isinstance(battery, dict):
        min_voltage = battery.get("min_cell_voltage")
        warning_voltage = battery.get("warning_cell_voltage")
        if (
            _is_number(min_voltage)
            and _is_number(warning_voltage)
            and warning_voltage < min_voltage
        ):
            errors.append(
                f"{prefix}battery.warning_cell_voltage: {warning_voltage} deve ser >= "
                f"battery.min_cell_voltage ({min_voltage})"
            )

    modes = fc_payload.get("modes")
    if isinstance(modes, dict):
        arm = modes.get("arm")
        if isinstance(arm, dict):
            arm_start = arm.get("range_start")
            arm_end = arm.get("range_end")
            if (
                isinstance(arm_start, int)
                and not isinstance(arm_start, bool)
                and isinstance(arm_end, int)
                and not isinstance(arm_end, bool)
                and arm_start >= arm_end
            ):
                errors.append(
                    f"{prefix}modes.arm: range_start ({arm_start}) deve ser < range_end ({arm_end})"
                )

        additional_modes = modes.get("additional_modes")
        if isinstance(additional_modes, list):
            for idx, entry in enumerate(additional_modes):
                if not isinstance(entry, dict):
                    continue
                start = entry.get("range_start")
                end = entry.get("range_end")
                if (
                    isinstance(start, int)
                    and not isinstance(start, bool)
                    and isinstance(end, int)
                    and not isinstance(end, bool)
                    and start >= end
                ):
                    errors.append(
                        f"{prefix}modes.additional_modes.{idx}: range_start ({start}) "
                        f"deve ser < range_end ({end})"
                    )

    return errors


def validate_profile(
    payload: dict[str, Any],
    schema_filename: str = FC_PROFILE_SCHEMA,
    schemas_dir: Path = DEFAULT_SCHEMAS_DIR,
) -> list[str]:
    """Valida um payload JSON contra um schema fechado local e retorna lista de erros."""
    from jsonschema import Draft202012Validator

    schemas_by_file, registry = load_offline_schema_registry(schemas_dir)
    if schema_filename not in schemas_by_file:
        raise FlightConfigValidationError(
            f"FAIL_CLOSED: schema `{schema_filename}` não encontrado em {schemas_dir}"
        )

    validator = Draft202012Validator(schemas_by_file[schema_filename], registry=registry)
    errors = sorted(validator.iter_errors(payload), key=lambda err: list(err.absolute_path))
    formatted: list[str] = []
    for err in errors:
        path = ".".join(str(part) for part in err.absolute_path) or "$"
        formatted.append(f"{path}: {err.message}")

    if schema_filename == FC_PROFILE_SCHEMA:
        formatted.extend(_validate_fc_profile_invariants(payload))
    elif schema_filename == BUNDLE_SCHEMA and isinstance(payload, dict):
        formatted.extend(
            _validate_fc_profile_invariants(
                payload.get("flight_controller"),
                prefix="flight_controller.",
            )
        )

    return formatted


def validate_or_raise(
    payload: dict[str, Any],
    schema_filename: str = FC_PROFILE_SCHEMA,
    schemas_dir: Path = DEFAULT_SCHEMAS_DIR,
) -> None:
    """Valida um payload JSON e dispara `FlightConfigValidationError` se houver violações."""
    errors = validate_profile(payload, schema_filename=schema_filename, schemas_dir=schemas_dir)
    if errors:
        joined = "; ".join(errors)
        raise FlightConfigValidationError(f"FAIL_CLOSED: violação de schema: {joined}")


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Normaliza `diff all` (Betaflight/iNav) para JSON fechado e valida opcionalmente."
    )
    parser.add_argument(
        "input_file",
        help="Caminho do arquivo `diff all` de entrada (ou `-` para stdin).",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Caminho opcional de saída JSON (padrão: stdout).",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Valida o JSON normalizado contra `flight-controller-profile.v1.schema.json`.",
    )
    parser.add_argument(
        "--schemas-dir",
        type=Path,
        default=DEFAULT_SCHEMAS_DIR,
        help="Diretório contendo os JSON Schemas normativos fechados.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.input_file == "-":
            raw_text = sys.stdin.read()
        else:
            raw_text = Path(args.input_file).read_text(encoding="utf-8")

        normalized = normalize_diff_all(raw_text)
        if args.validate:
            validate_or_raise(
                normalized,
                schema_filename=FC_PROFILE_SCHEMA,
                schemas_dir=args.schemas_dir,
            )

        rendered = json.dumps(normalized, indent=2, ensure_ascii=False) + "\n"
        if args.output is not None:
            args.output.write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)
    except (OSError, FlightConfigNormalizationError, FlightConfigValidationError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
