#!/usr/bin/env python3
"""Normalizador mínimo fail-closed de `diff all` (Betaflight/iNav) e rádio (EdgeTX/ExpressLRS).

Converte saídas `diff all` da CLI do controlador de voo para JSON canônico compatível com os
JSON Schemas fechados em `schemas/flight-config/` e oferece validação offline via Draft 2020-12.
"""

from __future__ import annotations

import argparse
import functools
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMAS_DIR = REPO_ROOT / "schemas" / "flight-config"

FC_PROFILE_SCHEMA = "flight-controller-profile.v1.schema.json"
RADIO_PROFILE_SCHEMA = "radio-profile.v1.schema.json"
BUNDLE_SCHEMA = "flight-profile-bundle.v1.schema.json"
PARITY_VECTORS_FILE = "fpv-gate-parity-vectors.v1.json"

_HEADER_RE = re.compile(
    r"^#\s*(?P<family>Betaflight|INAV|iNav)\s*/\s*(?P<board>[A-Za-z0-9_.-]+)"
    r"(?:\s*\([^)]*\))?\s+(?P<version>\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?)\b",
    re.IGNORECASE,
)
_SEMVER_MAJOR_RE = re.compile(r"^(?P<major>[1-9]\d*)\.\d+\.\d+(?:[-.][0-9A-Za-z.]+)?$")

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


class FlightConfigNormalizationError(ValueError):
    """Erro fail-closed disparado quando a entrada `diff all` ou parâmetros são inválidos."""


class FlightConfigValidationError(ValueError):
    """Erro fail-closed disparado quando o perfil JSON viola o JSON Schema normativo."""


@functools.lru_cache(maxsize=4)
def _load_canonical_policy(schemas_dir: Path = DEFAULT_SCHEMAS_DIR) -> dict[str, Any]:
    """Carrega a política canônica pinada de paridade com `arkhe-fpv-gate`."""
    vectors_path = schemas_dir / PARITY_VECTORS_FILE
    if not vectors_path.is_file():
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: contrato de paridade pinado ausente: {vectors_path}"
        )
    doc = json.loads(vectors_path.read_text(encoding="utf-8"))
    policy = doc.get("policy")
    if not isinstance(policy, dict):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: seção `policy` ausente no contrato de paridade: {vectors_path}"
        )
    return policy


def _parse_int(raw: str, field_name: str) -> int:
    try:
        return int(raw)
    except ValueError as exc:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: valor inteiro inválido para `{field_name}`: {raw!r}"
        ) from exc


def _parse_non_negative_int(token: str, line_no: int, directive: str, field_name: str) -> int:
    try:
        parsed = int(token)
    except ValueError as exc:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: inteiro inválido para "
            f"`{field_name}` na diretiva `{directive}`: `{token}`."
        ) from exc
    if parsed < 0:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: valor negativo proibido para "
            f"`{field_name}` na diretiva `{directive}`: `{parsed}`."
        )
    return parsed


def _is_ascii_ident(value: str, *, allow_underscore: bool = True) -> bool:
    if not value:
        return False
    for ch in value:
        if ch.isascii() and (ch.isalnum() or (allow_underscore and ch == "_")):
            continue
        return False
    return True


def _parse_set_directive(line: str, line_no: int) -> tuple[str, str]:
    rest = line[3:].lstrip()
    if "=" not in rest:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: diretiva `set` malformada "
            "(esperado `set <chave> = <valor>`)."
        )
    raw_key, raw_val = rest.split("=", 1)
    key = raw_key.strip()
    val = raw_val.strip()
    if not _is_ascii_ident(key, allow_underscore=True):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: nome de parâmetro inválido na "
            f"diretiva `set`: `{key}`."
        )
    if not val:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: valor vazio na diretiva `set {key} =`."
        )
    return key.lower(), val


def _parse_feature_directive(tokens: list[str], line_no: int) -> None:
    if len(tokens) != 2:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: diretiva `feature` malformada "
            f"(esperados 2 tokens, recebidos {len(tokens)})."
        )
    raw = tokens[1].strip()
    name = raw[1:] if raw.startswith("-") else raw
    if not _is_ascii_ident(name, allow_underscore=True):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: identificador inválido em `feature`: `{raw}`."
        )


def _parse_serial_directive(tokens: list[str], line_no: int) -> None:
    if len(tokens) != 7:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: diretiva `serial` malformada "
            f"(esperados 7 tokens, recebidos {len(tokens)})."
        )
    field_names = (
        "uart_id",
        "function_mask",
        "msp_baud",
        "gps_baud",
        "telemetry_baud",
        "blackbox_baud",
    )
    for idx, field_name in enumerate(field_names, start=1):
        _parse_non_negative_int(tokens[idx], line_no, "serial", field_name)


def _parse_map_directive(tokens: list[str], line_no: int) -> str:
    if len(tokens) != 2:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: diretiva `map` malformada "
            f"(esperados 2 tokens, recebidos {len(tokens)})."
        )
    map_val = tokens[1].strip().upper()
    if not _is_ascii_ident(map_val, allow_underscore=False):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: ordem de canais inválida em `map`: `{map_val}`."
        )
    return map_val


def _parse_aux_directive(tokens: list[str], line_no: int) -> tuple[int, int, int, int, int]:
    if len(tokens) not in (6, 8):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED [BF_PARSE_ERROR]: linha {line_no}: diretiva `aux` malformada "
            f"(esperados 6 ou 8 tokens, recebidos {len(tokens)})."
        )
    slot_index = _parse_non_negative_int(tokens[1], line_no, "aux", "slot_index")
    mode_id = _parse_non_negative_int(tokens[2], line_no, "aux", "mode_id")
    aux_index = _parse_non_negative_int(tokens[3], line_no, "aux", "aux_channel")
    range_start = _parse_non_negative_int(tokens[4], line_no, "aux", "range_start")
    range_end = _parse_non_negative_int(tokens[5], line_no, "aux", "range_end")
    if len(tokens) == 8:
        _parse_non_negative_int(tokens[6], line_no, "aux", "dir")
        _parse_non_negative_int(tokens[7], line_no, "aux", "logic")
    return slot_index, mode_id, aux_index, range_start, range_end


def _normalize_cell_voltage(raw: str, field_name: str) -> float:
    value = _parse_int(raw, field_name)
    if value >= 100:
        return round(value / 100.0, 2)
    if value >= 10:
        return round(value / 10.0, 2)
    return float(value)


def normalize_diff_all(raw_text: str) -> dict[str, Any]:
    """Normaliza uma saída textual `diff all` de Betaflight ou iNav para JSON estruturado.

    Mantém semântica estritamente fail-closed alinhada ao núcleo `arkhe-fpv-gate`:
    - rejeita BOM UTF-8, entrada vazia e strings fora de Unicode NFC;
    - rejeita diretivas malformadas (`set`, `feature`, `serial`, `map`, `aux`);
    - aplica *last-write-wins* por `slot_index` em `aux`, avaliando faixas ativas apenas após o
      parsing completo;
    - não aplica defaults permissivos para campos críticos ausentes.
    """
    policy = _load_canonical_policy()
    if policy.get("forbid_utf8_bom", True) and raw_text.startswith("\ufeff"):
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED [BF_PARSE_ERROR]: BOM UTF-8 proibido em entrada `diff all`."
        )
    if not raw_text or not raw_text.strip():
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED [BF_PARSE_ERROR]: entrada `diff all` vazia."
        )
    if policy.get("require_unicode_nfc", True) and not unicodedata.is_normalized("NFC", raw_text):
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED [BF_PARSE_ERROR]: entrada `diff all` fora da forma normal Unicode NFC."
        )

    aux_min_us, aux_max_us = policy["aux_active_range_us"]

    firmware: dict[str, Any] | None = None
    receiver: dict[str, Any] = {}
    failsafe: dict[str, Any] = {}
    modes: dict[str, Any] = {}
    aux_slots: dict[int, tuple[int, int, int, int]] = {}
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

        tokens = stripped.split()
        directive = tokens[0].lower()

        if directive == "map":
            raw_map = _parse_map_directive(tokens, line_no)
            receiver["channel_map"] = raw_map[:4]
        elif directive == "set":
            key, value = _parse_set_directive(stripped, line_no)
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
        elif directive == "aux":
            slot_index, mode_id, aux_index, range_start, range_end = _parse_aux_directive(
                tokens, line_no
            )
            # BF-BYPASS-02: last-write-wins por slot_index.
            aux_slots[slot_index] = (mode_id, aux_index, range_start, range_end)
        elif directive == "feature":
            _parse_feature_directive(tokens, line_no)
        elif directive == "serial":
            _parse_serial_directive(tokens, line_no)

    if firmware is None:
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED: cabeçalho de firmware Betaflight/iNav ausente ou não reconhecido."
        )

    arm_candidates: list[dict[str, Any]] = []
    additional_modes: list[dict[str, Any]] = []
    for _slot_index, (mode_id, aux_index, range_start, range_end) in sorted(aux_slots.items()):
        if not (aux_min_us <= range_start < range_end <= aux_max_us):
            continue
        aux_channel = f"AUX{aux_index + 1}"
        if mode_id == 0:
            arm_candidates.append(
                {
                    "aux_channel": aux_channel,
                    "range_start": range_start,
                    "range_end": range_end,
                }
            )
        else:
            additional_modes.append(
                {
                    "mode_name": _AUX_MODE_NAMES.get(mode_id, f"MODE_{mode_id}"),
                    "aux_channel": aux_channel,
                    "range_start": range_start,
                    "range_end": range_end,
                }
            )

    if arm_candidates:
        aux1_arms = [entry for entry in arm_candidates if entry["aux_channel"] == "AUX1"]
        modes["arm"] = aux1_arms[-1] if aux1_arms else arm_candidates[-1]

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
    min_elrs_major = int(_load_canonical_policy()["min_elrs_major_version"])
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
            "major_version_match": tx_major == rx_major and tx_major >= min_elrs_major,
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
