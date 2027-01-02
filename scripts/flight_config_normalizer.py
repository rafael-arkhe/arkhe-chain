#!/usr/bin/env python3
"""Normalizador mínimo fail-closed de `diff all` (Betaflight/iNav) e rádio (EdgeTX/ExpressLRS).

Converte saídas `diff all` da CLI do controlador de voo para JSON canônico compatível com os
JSON Schemas fechados em `schemas/flight-config/` e oferece validação offline via Draft 2020-12.
"""

from __future__ import annotations

import argparse
import functools
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path
from typing import Any, TypeGuard

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCHEMAS_DIR = REPO_ROOT / "schemas" / "flight-config"

FC_PROFILE_SCHEMA = "flight-controller-profile.v1.schema.json"
RADIO_PROFILE_SCHEMA = "radio-profile.v1.schema.json"
BUNDLE_SCHEMA = "flight-profile-bundle.v1.schema.json"
PARITY_VECTORS_SCHEMA = "fpv-gate-parity-vectors.v1.schema.json"
PARITY_VECTORS_FILE = "fpv-gate-parity-vectors.v1.json"

ENV_REQUIRE_RUST_GATE = "ARKHE_FPV_REQUIRE_RUST_GATE"
ENV_FPV_GATE_BIN = "ARKHE_FPV_GATE_BIN"
DEFAULT_RUST_GATE_TIMEOUT_SECONDS = 15.0

_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
_FALSY_ENV_VALUES = frozenset({"", "0", "false", "no", "off"})

_CANONICAL_ELRS_RADIO_PROFILE: dict[str, Any] = {
    "internal_rf": "CRSF",
    "channel_order": "AETR",
    "tx_version": "3.4.3",
    "rx_version": "3.3.2",
    "binding_phrase_configured": True,
    "packet_rate_hz": 250,
    "aux1_in_all_packets": True,
}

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

_SERIAL_RX_FUNCTION_MASK = 64
_ARM_STANDARD_LOW_US = 1000
_ARM_STANDARD_HIGH_US = 2000
_ARM_MARGIN_MIN_START_US = 1300
_ARM_MARGIN_MAX_END_US = 1700


class FlightConfigNormalizationError(ValueError):
    """Erro fail-closed disparado quando a entrada `diff all` ou parâmetros são inválidos."""


class FlightConfigValidationError(ValueError):
    """Erro fail-closed disparado quando o perfil JSON viola o JSON Schema normativo."""


def is_rust_gate_required(explicit: bool | None = None) -> bool:
    """Retorna se o modo estrito de delegação ao binário `arkhe-fpv-gate` está ativo."""
    if explicit is not None:
        return bool(explicit)
    raw = os.environ.get(ENV_REQUIRE_RUST_GATE)
    if raw is None:
        return False
    normalized = raw.strip().lower()
    if normalized in _TRUTHY_ENV_VALUES:
        return True
    if normalized in _FALSY_ENV_VALUES:
        return False
    raise FlightConfigNormalizationError(
        f"FAIL_CLOSED: valor inválido para `{ENV_REQUIRE_RUST_GATE}`: {raw!r} "
        "(esperado 1/true/yes/on ou 0/false/no/off)."
    )


def discover_arkhe_fpv_gate_bin(explicit_bin: Path | None = None) -> Path | None:
    """Localiza o binário canônico `arkhe-fpv-gate` sem fallback silencioso quando explicitado."""
    if explicit_bin is not None:
        return explicit_bin if explicit_bin.is_file() else None

    env_bin = os.environ.get(ENV_FPV_GATE_BIN)
    if env_bin is not None and env_bin.strip():
        candidate = Path(env_bin.strip())
        return candidate if candidate.is_file() else None

    sibling = REPO_ROOT.parent / "arkhe-os"
    for profile in ("release", "debug"):
        candidate = sibling / "target" / profile / "arkhe-fpv-gate"
        if candidate.is_file():
            return candidate

    which_bin = shutil.which("arkhe-fpv-gate")
    if which_bin:
        candidate = Path(which_bin)
        if candidate.is_file():
            return candidate

    return None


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
            f"FAIL_CLOSED: [BF_PARSE_ERROR] valor inteiro inválido para `{field_name}`: {raw!r}"
        ) from exc


def _parse_non_negative_int(token: str, line_no: int, directive: str, field_name: str) -> int:
    try:
        parsed = int(token)
    except ValueError as exc:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: inteiro inválido para "
            f"`{field_name}` na diretiva `{directive}`: `{token}`."
        ) from exc
    if parsed < 0:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: valor negativo proibido para "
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
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: diretiva `set` malformada "
            "(esperado `set <chave> = <valor>`)."
        )
    raw_key, raw_val = rest.split("=", 1)
    key = raw_key.strip()
    val = raw_val.strip()
    if not _is_ascii_ident(key, allow_underscore=True):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: nome de parâmetro inválido na "
            f"diretiva `set`: `{key}`."
        )
    if not val or any(ch.isspace() for ch in val):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: valor inválido na diretiva `set {key} = {val}`."
        )
    return key.lower(), val


def _parse_feature_directive(tokens: list[str], line_no: int) -> tuple[bool, str]:
    if len(tokens) != 2:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: diretiva `feature` malformada "
            f"(esperados 2 tokens, recebidos {len(tokens)})."
        )
    raw = tokens[1].strip()
    is_disabled = raw.startswith("-")
    name = raw[1:] if is_disabled else raw
    if not _is_ascii_ident(name, allow_underscore=True):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: identificador inválido em `feature`: `{raw}`."
        )
    return is_disabled, name.upper()


def _parse_serial_directive(tokens: list[str], line_no: int) -> tuple[int, int]:
    if len(tokens) != 7:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: diretiva `serial` malformada "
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
    parsed = [
        _parse_non_negative_int(tokens[idx], line_no, "serial", field_name)
        for idx, field_name in enumerate(field_names, start=1)
    ]
    return parsed[0], parsed[1]


def _parse_map_directive(tokens: list[str], line_no: int) -> tuple[str, str]:
    if len(tokens) != 2:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: diretiva `map` malformada "
            f"(esperados 2 tokens, recebidos {len(tokens)})."
        )
    map_val = tokens[1].strip().upper()
    if not _is_ascii_ident(map_val, allow_underscore=False):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: ordem de canais inválida em `map`: `{map_val}`."
        )
    return map_val[:4], map_val[4:]


def _parse_aux_directive(tokens: list[str], line_no: int) -> tuple[int, int, int, int, int, int]:
    if len(tokens) not in (6, 8):
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: diretiva `aux` malformada "
            f"(esperados 6 ou 8 tokens, recebidos {len(tokens)})."
        )
    slot_index = _parse_non_negative_int(tokens[1], line_no, "aux", "slot_index")
    mode_id = _parse_non_negative_int(tokens[2], line_no, "aux", "mode_id")
    aux_index = _parse_non_negative_int(tokens[3], line_no, "aux", "aux_channel")
    range_start = _parse_non_negative_int(tokens[4], line_no, "aux", "range_start")
    range_end = _parse_non_negative_int(tokens[5], line_no, "aux", "range_end")
    aux_dir = 0
    if len(tokens) == 8:
        aux_dir = _parse_non_negative_int(tokens[6], line_no, "aux", "dir")
        if aux_dir not in (0, 1):
            raise FlightConfigNormalizationError(
                f"FAIL_CLOSED: [BF_PARSE_ERROR] linha {line_no}: valor inválido para `dir` "
                f"na diretiva `aux`: `{aux_dir}` (esperado 0 ou 1)."
            )
        _parse_non_negative_int(tokens[7], line_no, "aux", "logic")
    return slot_index, mode_id, aux_index, range_start, range_end, aux_dir


def _normalize_cell_voltage(raw: str, field_name: str) -> float:
    value = _parse_int(raw, field_name)
    return round(value / 100.0, 2)


def _parse_rust_gate_json(raw_stdout: str, context: str) -> dict[str, Any]:
    try:
        return _parse_strict_json_bundle(raw_stdout)
    except FlightConfigValidationError as exc:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: saída JSON estrita inválida de `arkhe-fpv-gate` ({context}): {exc}"
        ) from exc


def _run_rust_gate_subprocess(
    cmd: list[str],
    *,
    timeout_s: float,
    context: str,
) -> subprocess.CompletedProcess[str]:
    if not _is_number(timeout_s) or not math.isfinite(timeout_s) or timeout_s <= 0:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: timeout inválido para `arkhe-fpv-gate` ({context}): {timeout_s!r}."
        )
    try:
        return subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            check=False,
            timeout=float(timeout_s),
        )
    except subprocess.TimeoutExpired as exc:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: timeout ({timeout_s}s) ao executar `arkhe-fpv-gate` ({context})."
        ) from exc
    except OSError as exc:
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: falha ao executar subprocesso `arkhe-fpv-gate` ({context}): {exc}"
        ) from exc


def _verify_rust_parse_diff_parity(
    rust_parsed: dict[str, Any],
    profile: dict[str, Any],
    policy: dict[str, Any],
) -> None:
    """Confirma paridade semântica entre `ParsedBetaflightDiff` (Rust) e a projeção Python."""
    divergences: list[str] = []

    serial_ports = rust_parsed.get("serial_ports")
    if not isinstance(serial_ports, list):
        divergences.append("serial_ports ausente ou inválido na saída Rust")
    else:
        rust_uarts = sorted(
            port["uart_id"]
            for port in serial_ports
            if isinstance(port, dict)
            and _is_strict_int(port.get("uart_id"))
            and _is_strict_int(port.get("function_mask"))
            and (port["function_mask"] & _SERIAL_RX_FUNCTION_MASK) != 0
        )
        py_uarts = profile["receiver"].get("serial_rx_uarts", [])
        if rust_uarts != py_uarts:
            divergences.append(f"serial_rx_uarts rust={rust_uarts} != python={py_uarts}")

    rust_map = rust_parsed.get("channel_map")
    py_map_prefix = profile["receiver"].get("channel_map")
    py_map_aux = profile["receiver"].get("aux_channel_order")
    py_map = (
        f"{py_map_prefix}{py_map_aux}"
        if isinstance(py_map_prefix, str) and isinstance(py_map_aux, str)
        else None
    )
    if rust_map != py_map:
        divergences.append(f"channel_map rust={rust_map!r} != python={py_map!r}")

    settings = rust_parsed.get("settings")
    if not isinstance(settings, dict):
        divergences.append("settings ausente ou inválido na saída Rust")
    else:
        rust_proto = settings.get("serialrx_provider")
        py_proto = profile["receiver"].get("protocol")
        if rust_proto != py_proto:
            divergences.append(f"serialrx_provider rust={rust_proto!r} != python={py_proto!r}")

        rust_motor = settings.get("motor_pwm_protocol")
        py_motor = profile.get("motor_protocol")
        if rust_motor != py_motor:
            divergences.append(f"motor_pwm_protocol rust={rust_motor!r} != python={py_motor!r}")

        rust_failsafe = settings.get("failsafe_procedure")
        py_failsafe = profile["failsafe"].get("procedure")
        if rust_failsafe != py_failsafe:
            divergences.append(
                f"failsafe_procedure rust={rust_failsafe!r} != python={py_failsafe!r}"
            )

        py_battery = profile.get("battery", {})
        for setting_key, battery_key in (
            ("vbat_min_cell_voltage", "min_cell_voltage"),
            ("vbat_warning_cell_voltage", "warning_cell_voltage"),
        ):
            if setting_key in settings:
                rust_v = round(_parse_int(str(settings[setting_key]), setting_key) / 100.0, 2)
                py_v = py_battery.get(battery_key)
                if rust_v != py_v:
                    divergences.append(f"{setting_key} rust={rust_v!r} != python={py_v!r}")
            elif battery_key in py_battery:
                divergences.append(f"{setting_key} ausente no Rust mas presente no Python")

    aux_rules = rust_parsed.get("aux_rules")
    if not isinstance(aux_rules, list):
        divergences.append("aux_rules ausente ou inválido na saída Rust")
    else:
        aux_min_us, aux_max_us = policy["aux_active_range_us"]
        rust_active_arms = [
            rule
            for rule in aux_rules
            if isinstance(rule, dict)
            and rule.get("mode_id") == 0
            and _is_strict_int(rule.get("aux_channel"))
            and _is_strict_int(rule.get("range_start"))
            and _is_strict_int(rule.get("range_end"))
            and aux_min_us <= rule["range_start"] < rule["range_end"] <= aux_max_us
        ]
        py_arm = profile["modes"].get("arm")
        if len(rust_active_arms) == 1:
            rust_arm_rule = rust_active_arms[0]
            expected_arm = {
                "aux_channel": f"AUX{rust_arm_rule['aux_channel'] + 1}",
                "range_start": rust_arm_rule["range_start"],
                "range_end": rust_arm_rule["range_end"],
            }
            if py_arm != expected_arm:
                divergences.append(f"modes.arm rust={expected_arm!r} != python={py_arm!r}")
        elif len(rust_active_arms) == 0 and py_arm is not None:
            if aux_min_us <= py_arm["range_start"] < py_arm["range_end"] <= aux_max_us:
                divergences.append(f"modes.arm ausente no Rust mas ativo no Python: {py_arm!r}")
        elif len(rust_active_arms) > 1:
            divergences.append(
                f"múltiplos slots ARM ativos detectados no Rust ({len(rust_active_arms)})"
            )

    if divergences:
        joined = "; ".join(divergences)
        raise FlightConfigNormalizationError(
            f"FAIL_CLOSED: divergência semântica entre `arkhe-fpv-gate` e projetor Python: {joined}"
        )


def _delegate_betaflight_to_rust_gate(
    raw_text: str,
    profile: dict[str, Any],
    policy: dict[str, Any],
    *,
    rust_gate_bin: Path | None,
    timeout_s: float,
) -> None:
    """Delega parsing estrito (`--parse-diff-only`) e decisão normativa (`audit-flight`) ao `arkhe-fpv-gate`."""
    gate_bin = discover_arkhe_fpv_gate_bin(rust_gate_bin)
    if gate_bin is None or not os.access(gate_bin, os.X_OK):
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED: modo estrito ativo (`ARKHE_FPV_REQUIRE_RUST_GATE=1` / "
            "`--require-rust-gate`), mas o binário canônico `arkhe-fpv-gate` não foi "
            f"encontrado ou não é executável (caminho resolvido: {gate_bin!r})."
        )

    with tempfile.TemporaryDirectory(prefix="arkhe_fpv_gate_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        diff_path = tmp_dir / "diff_all.txt"
        diff_path.write_text(raw_text, encoding="utf-8")

        parse_proc = _run_rust_gate_subprocess(
            [
                str(gate_bin),
                "audit-flight",
                "--diff",
                str(diff_path),
                "--parse-diff-only",
                "--format",
                "json",
            ],
            timeout_s=timeout_s,
            context="parse-diff-only",
        )
        if parse_proc.returncode != 0:
            detail = (
                parse_proc.stderr.strip()
                or parse_proc.stdout.strip()
                or f"rc={parse_proc.returncode}"
            )
            raise FlightConfigNormalizationError(
                f"FAIL_CLOSED: `arkhe-fpv-gate --parse-diff-only` rejeitou `Betaflight diff all`: {detail}"
            )
        rust_parsed = _parse_rust_gate_json(parse_proc.stdout, context="parse-diff-only")
        _verify_rust_parse_diff_parity(rust_parsed, profile, policy)

        radio_path = tmp_dir / "canonical_radio.json"
        radio_path.write_text(
            json.dumps(_CANONICAL_ELRS_RADIO_PROFILE, indent=2, allow_nan=False),
            encoding="utf-8",
        )
        audit_proc = _run_rust_gate_subprocess(
            [
                str(gate_bin),
                "audit-flight",
                "--diff",
                str(diff_path),
                "--radio",
                str(radio_path),
                "--props-off-failsafe-verified",
                "true",
                "--no-dshot-bidir-support",
                "--format",
                "json",
            ],
            timeout_s=timeout_s,
            context="audit-flight",
        )
        if audit_proc.returncode != 0:
            failed_rules: list[str] = []
            if audit_proc.stdout.strip():
                audit_payload = _parse_rust_gate_json(audit_proc.stdout, context="audit-flight")
                raw_failed = audit_payload.get("failed_rule_ids")
                if isinstance(raw_failed, list):
                    failed_rules = [str(item) for item in raw_failed]
            detail = (
                f"failed_rule_ids={failed_rules}"
                if failed_rules
                else (audit_proc.stderr.strip() or f"rc={audit_proc.returncode}")
            )
            raise FlightConfigNormalizationError(
                f"FAIL_CLOSED: `arkhe-fpv-gate audit-flight` rejeitou `Betaflight diff all` "
                f"(rc={audit_proc.returncode}): {detail}"
            )

        audit_payload = _parse_rust_gate_json(audit_proc.stdout, context="audit-flight")
        if audit_payload.get("passed") is not True or audit_payload.get("failed_rule_ids"):
            raise FlightConfigNormalizationError(
                "FAIL_CLOSED: `arkhe-fpv-gate audit-flight` retornou veredito não aprovado "
                f"para `Betaflight diff all`: passed={audit_payload.get('passed')!r}, "
                f"failed_rule_ids={audit_payload.get('failed_rule_ids')!r}."
            )


def normalize_diff_all(
    raw_text: str,
    *,
    require_rust_gate: bool | None = None,
    rust_gate_bin: Path | None = None,
    rust_gate_timeout_s: float = DEFAULT_RUST_GATE_TIMEOUT_SECONDS,
) -> dict[str, Any]:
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
            "FAIL_CLOSED: [BF_PARSE_ERROR] BOM UTF-8 proibido em entrada `diff all`."
        )
    if not raw_text or not raw_text.strip():
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED: [BF_PARSE_ERROR] entrada `diff all` vazia."
        )
    if policy.get("require_unicode_nfc", True) and not unicodedata.is_normalized("NFC", raw_text):
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED: [BF_PARSE_ERROR] entrada `diff all` fora da forma normal Unicode NFC."
        )

    aux_min_us = int(policy["aux_active_range_us"][0])

    firmware: dict[str, Any] | None = None
    receiver: dict[str, Any] = {}
    failsafe: dict[str, Any] = {}
    modes: dict[str, Any] = {}
    aux_slots: dict[int, tuple[int, int, int, int, int]] = {}
    serial_ports: dict[int, int] = {}
    features_enabled: set[str] = set()
    features_disabled: set[str] = set()
    motor_protocol: str | None = None
    bf_serialrx_provider: str | None = None
    inav_serialrx_provider: str | None = None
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
            channel_map, aux_channel_order = _parse_map_directive(tokens, line_no)
            receiver["channel_map"] = channel_map
            receiver["aux_channel_order"] = aux_channel_order
        elif directive == "set":
            key, value = _parse_set_directive(stripped, line_no)
            if key == "serialrx_provider":
                normalized_provider = value.upper()
                bf_serialrx_provider = normalized_provider
                inav_serialrx_provider = normalized_provider
            elif key == "rx_serial_provider":
                # Alias exclusivo do iNav; Betaflight exige estritamente `serialrx_provider`
                # em paridade 1:1 com `arkhe-fpv-gate` (`BF_SERIALRX_PROVIDER`).
                inav_serialrx_provider = value.upper()
            elif key == "motor_pwm_protocol":
                motor_protocol = value.upper()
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
            slot_index, mode_id, aux_index, range_start, range_end, aux_dir = _parse_aux_directive(
                tokens, line_no
            )
            # BF-BYPASS-02: last-write-wins por slot_index.
            aux_slots[slot_index] = (mode_id, aux_index, range_start, range_end, aux_dir)
        elif directive == "feature":
            is_disabled, flag_name = _parse_feature_directive(tokens, line_no)
            if is_disabled:
                features_enabled.discard(flag_name)
                features_disabled.add(flag_name)
            else:
                features_disabled.discard(flag_name)
                features_enabled.add(flag_name)
        elif directive == "serial":
            port_id, function_mask = _parse_serial_directive(tokens, line_no)
            serial_ports[port_id] = function_mask

    if firmware is None:
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED: cabeçalho de firmware Betaflight/iNav ausente ou não reconhecido."
        )

    resolved_protocol = (
        bf_serialrx_provider if firmware["family"] == "Betaflight" else inav_serialrx_provider
    )
    if resolved_protocol is not None:
        receiver["protocol"] = resolved_protocol

    if "RX_SERIAL" in features_disabled:
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED: feature `RX_SERIAL` desabilitada explicitamente (`feature -RX_SERIAL`)."
        )
    if firmware["family"] == "Betaflight" and "RX_SERIAL" not in features_enabled:
        raise FlightConfigNormalizationError(
            "FAIL_CLOSED: feature `RX_SERIAL` obrigatória ausente em `Betaflight diff all` "
            "(`feature RX_SERIAL` / `BF_FEATURE_RX_SERIAL`)."
        )

    serial_rx_uarts = sorted(
        port_id
        for port_id, function_mask in serial_ports.items()
        if (function_mask & _SERIAL_RX_FUNCTION_MASK) != 0
    )
    if serial_rx_uarts or firmware["family"] == "Betaflight":
        receiver["serial_rx_uarts"] = serial_rx_uarts

    additional_modes: list[dict[str, Any]] = []
    for _slot_index, (mode_id, aux_index, range_start, range_end, aux_dir) in sorted(
        aux_slots.items()
    ):
        if range_start == aux_min_us and range_end == aux_min_us:
            continue
        aux_channel = f"AUX{aux_index + 1}"
        if mode_id == 0:
            if aux_dir != 0:
                raise FlightConfigNormalizationError(
                    f"FAIL_CLOSED: diretiva `aux` de ARM com inversão (`dir={aux_dir}`) é proibida."
                )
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

    source_format = "betaflight_diff_all" if firmware["family"] == "Betaflight" else "diff_all"
    profile: dict[str, Any] = {
        "schema_version": "arkhe.flight-config.fc-profile.v1",
        "source_format": source_format,
        "firmware": firmware,
        "receiver": receiver,
        "failsafe": failsafe,
        "modes": modes,
    }
    if motor_protocol is not None:
        profile["motor_protocol"] = motor_protocol
    if battery:
        profile["battery"] = battery

    if firmware["family"] == "Betaflight" and is_rust_gate_required(require_rust_gate):
        _delegate_betaflight_to_rust_gate(
            raw_text,
            profile,
            policy,
            rust_gate_bin=rust_gate_bin,
            timeout_s=rust_gate_timeout_s,
        )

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


def _is_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_strict_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_crossfield_invariants(fc_payload: Any, prefix: str = "") -> list[str]:
    """Valida invariantes cruzados de segurança não expressos diretamente em JSON Schema."""
    if not isinstance(fc_payload, dict):
        return []

    violations: list[str] = []

    battery = fc_payload.get("battery")
    if isinstance(battery, dict):
        min_v = battery.get("min_cell_voltage")
        warn_v = battery.get("warning_cell_voltage")
        if _is_number(min_v) and _is_number(warn_v) and warn_v < min_v:
            violations.append(
                f"{prefix}battery.warning_cell_voltage: "
                f"warning_cell_voltage ({warn_v}) deve ser >= min_cell_voltage ({min_v})"
            )

    modes = fc_payload.get("modes")
    if isinstance(modes, dict):
        arm = modes.get("arm")
        if isinstance(arm, dict):
            start = arm.get("range_start")
            end = arm.get("range_end")
            if isinstance(start, float):
                violations.append(
                    f"{prefix}modes.arm.range_start: "
                    f"range_start ({start}) deve ser inteiro estrito (float proibido)"
                )
            if isinstance(end, float):
                violations.append(
                    f"{prefix}modes.arm.range_end: "
                    f"range_end ({end}) deve ser inteiro estrito (float proibido)"
                )
            if _is_strict_int(start) and _is_strict_int(end):
                if start >= end:
                    violations.append(
                        f"{prefix}modes.arm.range_start: "
                        f"range_start ({start}) deve ser estritamente menor que range_end ({end})"
                    )
                elif start <= _ARM_STANDARD_LOW_US and end >= _ARM_STANDARD_HIGH_US:
                    violations.append(
                        f"{prefix}modes.arm: "
                        f"faixa ARM [{start}, {end}] cobre integralmente "
                        f"[{_ARM_STANDARD_LOW_US}, {_ARM_STANDARD_HIGH_US}] "
                        "(configuração always-armed proibida)"
                    )
                elif not (start >= _ARM_MARGIN_MIN_START_US or end <= _ARM_MARGIN_MAX_END_US):
                    violations.append(
                        f"{prefix}modes.arm: "
                        f"faixa ARM [{start}, {end}] não preserva margem desarmada obrigatória "
                        f"(exige range_start >= {_ARM_MARGIN_MIN_START_US} ou "
                        f"range_end <= {_ARM_MARGIN_MAX_END_US}; configuração always-armed proibida)"
                    )

        additional = modes.get("additional_modes")
        if isinstance(additional, list):
            for idx, entry in enumerate(additional):
                if not isinstance(entry, dict):
                    continue
                mode_name = entry.get("mode_name")
                if isinstance(mode_name, str) and mode_name.strip().upper() == "ARM":
                    violations.append(
                        f"{prefix}modes.additional_modes.{idx}.mode_name: "
                        "modo ARM duplicado em additional_modes é proibido "
                        "(ARM deve ser declarado exclusivamente em modes.arm)"
                    )
                start = entry.get("range_start")
                end = entry.get("range_end")
                if isinstance(start, float):
                    violations.append(
                        f"{prefix}modes.additional_modes.{idx}.range_start: "
                        f"range_start ({start}) deve ser inteiro estrito (float proibido)"
                    )
                if isinstance(end, float):
                    violations.append(
                        f"{prefix}modes.additional_modes.{idx}.range_end: "
                        f"range_end ({end}) deve ser inteiro estrito (float proibido)"
                    )
                if _is_strict_int(start) and _is_strict_int(end) and start >= end:
                    violations.append(
                        f"{prefix}modes.additional_modes.{idx}.range_start: "
                        f"range_start ({start}) deve ser estritamente menor que range_end ({end})"
                    )

    return violations


def _validate_bundle_arm_coupling(fc_payload: Any, radio_payload: Any) -> list[str]:
    """Valida o acoplamento fail-closed entre `flight_controller.modes.arm` e `radio.arm_switch`."""
    if not isinstance(fc_payload, dict) or not isinstance(radio_payload, dict):
        return []

    modes = fc_payload.get("modes")
    arm = modes.get("arm") if isinstance(modes, dict) else None
    arm_switch = radio_payload.get("arm_switch")
    if not isinstance(arm, dict) or not isinstance(arm_switch, dict):
        return []

    violations: list[str] = []

    fc_aux = arm.get("aux_channel")
    radio_aux = arm_switch.get("aux_channel")
    if isinstance(fc_aux, str) and isinstance(radio_aux, str) and fc_aux != radio_aux:
        violations.append(
            "bundle.arm_coupling: canal AUX divergente entre "
            f"flight_controller.modes.arm.aux_channel ({fc_aux}) e "
            f"radio.arm_switch.aux_channel ({radio_aux})"
        )

    range_start = arm.get("range_start")
    range_end = arm.get("range_end")
    disarmed_us = arm_switch.get("disarmed_us")
    armed_us = arm_switch.get("armed_us")

    for field_path, value in (
        ("flight_controller.modes.arm.range_start", range_start),
        ("flight_controller.modes.arm.range_end", range_end),
        ("radio.arm_switch.disarmed_us", disarmed_us),
        ("radio.arm_switch.armed_us", armed_us),
    ):
        if isinstance(value, float):
            violations.append(
                f"bundle.arm_coupling: {field_path} ({value}) deve ser inteiro estrito (float proibido)"
            )

    if _is_strict_int(range_start) and _is_strict_int(range_end) and range_start < range_end:
        if _is_strict_int(disarmed_us) and range_start <= disarmed_us <= range_end:
            violations.append(
                "bundle.arm_coupling: radio.arm_switch.disarmed_us "
                f"({disarmed_us} us) cai dentro da faixa ativa de ARM do FC "
                f"[{range_start}, {range_end}] (always-armed ou chave invertida proibida)"
            )
        if _is_strict_int(armed_us) and not (range_start <= armed_us <= range_end):
            violations.append(
                "bundle.arm_coupling: radio.arm_switch.armed_us "
                f"({armed_us} us) fora da faixa ativa de ARM do FC "
                f"[{range_start}, {range_end}] (posição armada inalcançável)"
            )

    return violations


@functools.lru_cache(maxsize=1)
def _build_strict_draft202012_validator() -> type[Any]:
    """Constrói `StrictDraft202012Validator` rejeitando `float` (inclusive `.0`) em `type: integer`."""
    import referencing.exceptions
    from jsonschema import Draft202012Validator, exceptions, validators

    strict_type_checker = Draft202012Validator.TYPE_CHECKER.redefine(
        "integer",
        lambda _checker, instance: _is_strict_int(instance),
    )
    draft_2020_12_id = Draft202012Validator.META_SCHEMA["$id"]

    def _strict_ref(validator: Any, ref: str, instance: Any, _schema: Any) -> Any:
        try:
            resolved = validator._resolver.lookup(ref)
        except referencing.exceptions.Unresolvable as err:
            raise exceptions._WrappedReferencingError(err) from err

        target = resolved.contents
        if isinstance(target, dict) and target.get("$schema") == draft_2020_12_id:
            target = {k: v for k, v in target.items() if k != "$schema"}
        yield from validator.descend(
            instance,
            target,
            resolver=resolved.resolver,
        )

    validator_cls = validators.extend(
        Draft202012Validator,
        validators={"$ref": _strict_ref},
        type_checker=strict_type_checker,
    )
    validator_cls.__name__ = "StrictDraft202012Validator"
    return validator_cls


try:
    StrictDraft202012Validator: Any = _build_strict_draft202012_validator()
    STRICT_INT_TYPE_CHECKER: Any = StrictDraft202012Validator.TYPE_CHECKER
except ImportError:  # pragma: no cover - permite uso sem jsonschema na normalização pura
    STRICT_INT_TYPE_CHECKER = None
    StrictDraft202012Validator = None


def validate_profile(
    payload: dict[str, Any],
    schema_filename: str = FC_PROFILE_SCHEMA,
    schemas_dir: Path = DEFAULT_SCHEMAS_DIR,
) -> list[str]:
    """Valida um payload JSON contra um schema fechado local e retorna lista de erros."""
    schemas_by_file, registry = load_offline_schema_registry(schemas_dir)
    if schema_filename not in schemas_by_file:
        raise FlightConfigValidationError(
            f"FAIL_CLOSED: schema `{schema_filename}` não encontrado em {schemas_dir}"
        )

    strict_validator_cls = (
        StrictDraft202012Validator
        if StrictDraft202012Validator is not None
        else _build_strict_draft202012_validator()
    )
    validator = strict_validator_cls(schemas_by_file[schema_filename], registry=registry)
    errors = sorted(validator.iter_errors(payload), key=lambda err: list(err.absolute_path))
    formatted: list[str] = []
    for err in errors:
        path = ".".join(str(part) for part in err.absolute_path) or "$"
        formatted.append(f"{path}: {err.message}")

    if schema_filename == FC_PROFILE_SCHEMA:
        formatted.extend(_validate_crossfield_invariants(payload))
    elif schema_filename == BUNDLE_SCHEMA and isinstance(payload, dict):
        formatted.extend(
            _validate_crossfield_invariants(
                payload.get("flight_controller"),
                prefix="flight_controller.",
            )
        )
        formatted.extend(
            _validate_bundle_arm_coupling(
                payload.get("flight_controller"),
                payload.get("radio"),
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


def _reject_json_constant(constant: str) -> Any:
    raise FlightConfigValidationError(
        f"FAIL_CLOSED: constante JSON não finita proibida: {constant}"
    )


def _parse_finite_json_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise FlightConfigValidationError(
            f"FAIL_CLOSED: constante float JSON não finita proibida: {raw}"
        )
    return value


def _validate_strict_unicode_nfc(value: str, context: str) -> None:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise FlightConfigValidationError(
            f"FAIL_CLOSED: {context} contém UTF-8 inválido ou surrogate proibido."
        ) from exc
    if not unicodedata.is_normalized("NFC", value):
        raise FlightConfigValidationError(
            f"FAIL_CLOSED: {context} fora da forma normal Unicode NFC."
        )


def _strict_json_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        _validate_strict_unicode_nfc(key, f"chave JSON `{key}`")
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise FlightConfigValidationError(
                "FAIL_CLOSED: chave JSON duplicada proibida no pacote de configuração de voo: "
                f"`{key}`."
            )
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def _validate_decoded_json_strings_nfc(node: Any, path: str = "$") -> None:
    if isinstance(node, str):
        _validate_strict_unicode_nfc(node, f"string JSON em `{path}`")
    elif isinstance(node, dict):
        for key, value in node.items():
            _validate_decoded_json_strings_nfc(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _validate_decoded_json_strings_nfc(item, f"{path}[{idx}]")


def _parse_strict_json_bundle(raw_text: str) -> dict[str, Any]:
    if raw_text.startswith("\ufeff"):
        raise FlightConfigValidationError(
            "FAIL_CLOSED: BOM UTF-8 proibido em pacote JSON de configuração de voo."
        )
    if not raw_text or not raw_text.strip():
        raise FlightConfigValidationError("FAIL_CLOSED: entrada de pacote JSON vazia.")
    _validate_strict_unicode_nfc(raw_text, "pacote JSON de configuração de voo")
    try:
        parsed = json.loads(
            raw_text,
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_json_float,
            object_pairs_hook=_strict_json_object_pairs_hook,
        )
    except json.JSONDecodeError as exc:
        raise FlightConfigValidationError(
            f"FAIL_CLOSED: JSON inválido no pacote de configuração de voo: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise FlightConfigValidationError(
            "FAIL_CLOSED: pacote de configuração de voo deve ser um objeto JSON."
        )
    _validate_decoded_json_strings_nfc(parsed)
    return parsed


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Normaliza `diff all` (Betaflight/iNav) para JSON fechado ou audita pacotes "
            "integrados de configuração de voo em modo fail-closed."
        )
    )
    parser.add_argument(
        "input_file",
        help="Caminho do arquivo `diff all` ou pacote JSON de entrada (ou `-` para stdin).",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Caminho opcional de saída JSON (padrão: stdout).",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--validate",
        action="store_true",
        help="Valida o JSON normalizado contra `flight-controller-profile.v1.schema.json`.",
    )
    mode_group.add_argument(
        "--validate-bundle",
        action="store_true",
        help=(
            "Valida um pacote JSON integrado contra `flight-profile-bundle.v1.schema.json` "
            "incluindo invariantes cruzados e acoplamento ARM FC↔Rádio."
        ),
    )
    parser.add_argument(
        "--schemas-dir",
        type=Path,
        default=DEFAULT_SCHEMAS_DIR,
        help="Diretório contendo os JSON Schemas normativos fechados.",
    )
    parser.add_argument(
        "--require-rust-gate",
        action="store_true",
        help=(
            "Ativa o modo estrito exigindo delegação normativa ao binário canônico "
            "`arkhe-fpv-gate` para `Betaflight diff all` (também ativável via "
            f"`{ENV_REQUIRE_RUST_GATE}=1`)."
        ),
    )
    parser.add_argument(
        "--arkhe-fpv-gate-bin",
        type=Path,
        default=None,
        help=(
            "Caminho explícito do binário `arkhe-fpv-gate` "
            f"(sobrescreve `{ENV_FPV_GATE_BIN}` e descoberta automática)."
        ),
    )
    parser.add_argument(
        "--rust-gate-timeout",
        type=float,
        default=DEFAULT_RUST_GATE_TIMEOUT_SECONDS,
        help="Timeout explícito em segundos para invocação do subprocesso `arkhe-fpv-gate`.",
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

        if args.validate_bundle:
            bundle_payload = _parse_strict_json_bundle(raw_text)
            validate_or_raise(
                bundle_payload,
                schema_filename=BUNDLE_SCHEMA,
                schemas_dir=args.schemas_dir,
            )
            rendered = json.dumps(bundle_payload, indent=2, ensure_ascii=False) + "\n"
        else:
            normalized = normalize_diff_all(
                raw_text,
                require_rust_gate=True if args.require_rust_gate else None,
                rust_gate_bin=args.arkhe_fpv_gate_bin,
                rust_gate_timeout_s=args.rust_gate_timeout,
            )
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
    except (
        OSError,
        UnicodeDecodeError,
        FlightConfigNormalizationError,
        FlightConfigValidationError,
    ) as exc:
        sys.stderr.write(f"{exc}\n")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
