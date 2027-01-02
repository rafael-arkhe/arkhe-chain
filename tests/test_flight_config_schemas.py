"""Testes consumidores fail-closed para schemas fechados e normalizador `diff all` FPV.

Verifica:
1. Validade Draft 2020-12 e fechamento estrito (`additionalProperties: false`) em todos os objetos
   dos schemas em `schemas/flight-config/`.
2. Aceitação de configurações seguras normalizadas de `Betaflight`, `iNav`, `EdgeTX`/`ExpressLRS`
   e pacote integrado com travas de bancada.
3. Rejeição fail-closed obrigatória de:
   - `failsafe != DROP` (ou ausência de `failsafe_procedure`);
   - mismatch de versão major entre TX e RX no ExpressLRS (mesmo com adulteração de sinalizador);
   - ausência de `ARM` em `AUX1` (sem `ARM`, faixa inativa `900 900`, ou `ARM` em `AUX2`);
   - propriedades extras não declaradas (`additionalProperties: false`), protocolo != `CRSF`,
     ordem != `AETR` e tensão mínima LiPo abaixo de `3.0 V/célula`.
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS_DIR = ROOT / "schemas" / "flight-config"
PARITY_VECTORS_PATH = SCHEMAS_DIR / "fpv-gate-parity-vectors.v1.json"
NORMALIZER_SCRIPT = ROOT / "scripts" / "flight_config_normalizer.py"

sys.path.insert(0, str(ROOT))
from scripts import flight_config_normalizer as normalizer  # noqa: E402
from scripts import verify_fpv_gate_parity as parity_verifier  # noqa: E402

VALID_BETAFLIGHT_DIFF_ALL = """\
# diff all

# version
# Betaflight / STM32F405 (S405) 4.5.1 Jun 10 2024 / 12:00:00 (abc1234) MSP API: 1.46

# feature
feature RX_SERIAL

# serial
serial 0 64 115200 57600 0 115200

# map
map AETR1234

# aux
aux 0 0 0 1700 2100 0 0
aux 1 1 1 1300 1700 0 0
aux 2 0 0 900 900 0 0

# master
set serialrx_provider = CRSF
set motor_pwm_protocol = DSHOT600
set failsafe_procedure = DROP
set failsafe_delay = 15
set failsafe_throttle_low_delay = 100
set vbat_min_cell_voltage = 330
set vbat_warning_cell_voltage = 350
set force_battery_cell_count = 6
"""

VALID_INAV_DIFF_ALL = """\
# diff all

# version
# INAV / MATEKF405SE 7.1.2 May 01 2024 / 10:00:00 (def5678)

map AETR1234

aux 0 0 0 1700 2100 0 0
aux 1 13 2 1700 2100 0 0

set rx_serial_provider = CRSF
set failsafe_procedure = DROP
set failsafe_delay = 10
"""


def _iter_object_schemas(node: Any, path: str = "$") -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        if node.get("type") == "object":
            found.append((path, node))
        for key, value in node.items():
            found.extend(_iter_object_schemas(value, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_object_schemas(item, f"{path}[{idx}]"))
    return found


def _valid_radio_profile() -> dict[str, Any]:
    return normalizer.normalize_radio_profile(
        edgetx_version="2.10.4",
        elrs_tx_version="3.4.3",
        elrs_rx_version="3.3.2",
        arm_switch_name="SA",
    )


def test_all_flight_config_schemas_are_valid_draft_2020_12_and_strictly_closed() -> None:
    schema_files = sorted(SCHEMAS_DIR.glob("*.schema.json"))
    expected = {
        normalizer.FC_PROFILE_SCHEMA,
        normalizer.RADIO_PROFILE_SCHEMA,
        normalizer.BUNDLE_SCHEMA,
        normalizer.PARITY_VECTORS_SCHEMA,
    }
    assert {p.name for p in schema_files} == expected

    for schema_path in schema_files:
        doc = json.loads(schema_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(doc)
        object_nodes = _iter_object_schemas(doc)
        assert object_nodes, f"Schema {schema_path.name} deve definir objetos JSON."
        for node_path, node in object_nodes:
            assert node.get("additionalProperties") is False, (
                f"{schema_path.name}:{node_path} deve declarar `additionalProperties: false`."
            )


def test_valid_betaflight_and_inav_diff_all_normalize_and_pass_schema() -> None:
    bf_profile = normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)
    assert bf_profile["source_format"] == "betaflight_diff_all"
    assert bf_profile["firmware"] == {
        "family": "Betaflight",
        "version": "4.5.1",
        "board": "STM32F405",
    }
    assert bf_profile["receiver"] == {
        "protocol": "CRSF",
        "channel_map": "AETR",
        "aux_channel_order": "1234",
        "serial_rx_uarts": [0],
    }
    assert bf_profile["motor_protocol"] == "DSHOT600"
    assert bf_profile["failsafe"]["procedure"] == "DROP"
    assert bf_profile["modes"]["arm"] == {
        "aux_channel": "AUX1",
        "range_start": 1700,
        "range_end": 2100,
    }
    assert bf_profile["battery"] == {
        "cell_count": 6,
        "min_cell_voltage": 3.3,
        "warning_cell_voltage": 3.5,
    }
    assert normalizer.validate_profile(bf_profile, normalizer.FC_PROFILE_SCHEMA) == []

    inav_profile = normalizer.normalize_diff_all(VALID_INAV_DIFF_ALL)
    assert inav_profile["source_format"] == "diff_all"
    assert inav_profile["firmware"]["family"] == "iNav"
    assert inav_profile["receiver"] == {
        "protocol": "CRSF",
        "channel_map": "AETR",
        "aux_channel_order": "1234",
    }
    assert normalizer.validate_profile(inav_profile, normalizer.FC_PROFILE_SCHEMA) == []


def test_valid_radio_profile_and_bundle_pass_schema() -> None:
    radio = _valid_radio_profile()
    assert radio["link"]["tx_major"] == 3
    assert radio["link"]["rx_major"] == 3
    assert radio["link"]["major_version_match"] is True
    assert normalizer.validate_profile(radio, normalizer.RADIO_PROFILE_SCHEMA) == []

    bundle = {
        "schema_version": "arkhe.flight-config.bundle.v1",
        "flight_controller": normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL),
        "radio": radio,
        "bench_safety": {
            "props_removed": True,
            "smoke_stopper_used": True,
            "vtx_antenna_connected": True,
            "failsafe_bench_verified": True,
        },
    }
    assert normalizer.validate_profile(bundle, normalizer.BUNDLE_SCHEMA) == []


@pytest.mark.parametrize(
    "unsafe_procedure",
    ["AUTO-LAND", "HOLD", "RTH", "SET-THR", "GPS-RESCUE"],
)
def test_rejects_failsafe_different_from_drop(unsafe_procedure: str) -> None:
    unsafe_diff = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "set failsafe_procedure = DROP",
        f"set failsafe_procedure = {unsafe_procedure}",
    )
    profile = normalizer.normalize_diff_all(unsafe_diff)
    errors = normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA)
    assert errors, f"Failsafe `{unsafe_procedure}` deveria ser rejeitado."
    assert any("failsafe.procedure" in err for err in errors)


def test_rejects_missing_failsafe_procedure_fail_closed() -> None:
    diff_without_failsafe = "\n".join(
        line for line in VALID_BETAFLIGHT_DIFF_ALL.splitlines() if "failsafe_procedure" not in line
    )
    profile = normalizer.normalize_diff_all(diff_without_failsafe)
    errors = normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA)
    assert errors
    assert any("failsafe" in err and "procedure" in err for err in errors)


def test_rejects_elrs_major_version_mismatch_via_normalizer_and_raw_schema() -> None:
    mismatched = normalizer.normalize_radio_profile(
        edgetx_version="2.10.4",
        elrs_tx_version="3.4.3",
        elrs_rx_version="2.5.1",
    )
    assert mismatched["link"]["major_version_match"] is False
    errors = normalizer.validate_profile(mismatched, normalizer.RADIO_PROFILE_SCHEMA)
    assert errors, "Mismatch major ELRS (3.x vs 2.x) deve ser rejeitado."

    # Mesmo se alguém adulterar `major_version_match: true` no JSON bruto,
    # o schema Draft 2020-12 (`oneOf`) ainda rejeita TX 3.x vs RX 2.x nativamente.
    forged = copy.deepcopy(mismatched)
    forged["link"]["major_version_match"] = True
    forged_errors = normalizer.validate_profile(forged, normalizer.RADIO_PROFILE_SCHEMA)
    assert forged_errors, (
        "JSON Schema deve rejeitar mismatch major ELRS mesmo com major_version_match adulterado."
    )


def test_rejects_missing_arm_on_aux1() -> None:
    # 1. Ausência total de modo ARM
    diff_no_arm = "\n".join(
        line for line in VALID_BETAFLIGHT_DIFF_ALL.splitlines() if not line.startswith("aux 0 0 ")
    )
    profile_no_arm = normalizer.normalize_diff_all(diff_no_arm)
    errors_no_arm = normalizer.validate_profile(profile_no_arm, normalizer.FC_PROFILE_SCHEMA)
    assert errors_no_arm
    assert any("arm" in err for err in errors_no_arm)

    # 2. ARM com faixa inativa (900 900)
    diff_inactive_arm = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "aux 0 0 0 1700 2100 0 0",
        "aux 0 0 0 900 900 0 0",
    )
    profile_inactive = normalizer.normalize_diff_all(diff_inactive_arm)
    assert normalizer.validate_profile(profile_inactive, normalizer.FC_PROFILE_SCHEMA)

    # 3. ARM configurado em AUX2 em vez de AUX1
    diff_arm_aux2 = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "aux 0 0 0 1700 2100 0 0",
        "aux 0 0 1 1700 2100 0 0",
    )
    profile_aux2 = normalizer.normalize_diff_all(diff_arm_aux2)
    errors_aux2 = normalizer.validate_profile(profile_aux2, normalizer.FC_PROFILE_SCHEMA)
    assert errors_aux2
    assert any("modes.arm.aux_channel" in err for err in errors_aux2)


def test_rejects_unknown_properties_and_unsafe_radio_or_battery_values() -> None:
    # Propriedade extra deve falhar por `additionalProperties: false`
    fc_extra = normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)
    fc_extra["unexpected_field"] = "bypass"
    assert normalizer.validate_profile(fc_extra, normalizer.FC_PROFILE_SCHEMA)

    radio_extra = _valid_radio_profile()
    radio_extra["link"]["unknown_flag"] = True
    assert normalizer.validate_profile(radio_extra, normalizer.RADIO_PROFILE_SCHEMA)

    # Ordem de canais diferente de AETR e protocolo diferente de CRSF devem falhar
    diff_taer_sbus = VALID_BETAFLIGHT_DIFF_ALL.replace("map AETR1234", "map TAER1234").replace(
        "set serialrx_provider = CRSF",
        "set serialrx_provider = SBUS",
    )
    bad_rx = normalizer.normalize_diff_all(diff_taer_sbus)
    rx_errors = normalizer.validate_profile(bad_rx, normalizer.FC_PROFILE_SCHEMA)
    assert any("receiver.channel_map" in err for err in rx_errors)
    assert any("receiver.protocol" in err for err in rx_errors)

    # Tensão mínima LiPo abaixo de 3.0 V/célula deve falhar
    diff_low_lipo = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "set vbat_min_cell_voltage = 330",
        "set vbat_min_cell_voltage = 280",
    )
    low_lipo = normalizer.normalize_diff_all(diff_low_lipo)
    lipo_errors = normalizer.validate_profile(low_lipo, normalizer.FC_PROFILE_SCHEMA)
    assert any("battery.min_cell_voltage" in err for err in lipo_errors)


def test_cli_accepts_safe_diff_all_and_fails_closed_on_unsafe_input(tmp_path: Path) -> None:
    safe_file = tmp_path / "safe_diff_all.txt"
    safe_file.write_text(VALID_BETAFLIGHT_DIFF_ALL, encoding="utf-8")

    ok_proc = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), str(safe_file), "--validate"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    parsed = json.loads(ok_proc.stdout)
    assert parsed["failsafe"]["procedure"] == "DROP"
    assert parsed["modes"]["arm"]["aux_channel"] == "AUX1"

    unsafe_file = tmp_path / "unsafe_diff_all.txt"
    unsafe_file.write_text(
        VALID_BETAFLIGHT_DIFF_ALL.replace(
            "set failsafe_procedure = DROP",
            "set failsafe_procedure = HOLD",
        ),
        encoding="utf-8",
    )

    fail_proc = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), str(unsafe_file), "--validate"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode != 0
    assert "FAIL_CLOSED:" in fail_proc.stderr


def test_normalizer_parity_with_canonical_vectors() -> None:
    """Valida paridade estrita do normalizador e schemas contra o contrato pinado de arkhe-fpv-gate."""
    assert PARITY_VECTORS_PATH.is_file(), f"Fixture canônico pinado ausente: {PARITY_VECTORS_PATH}"
    bundle = json.loads(PARITY_VECTORS_PATH.read_text(encoding="utf-8"))
    assert bundle["schema_version"] == "arkhe.flight-config.fpv-gate-parity-vectors.v1"

    authority = bundle["canonical_authority"]
    assert authority["repository"] == "rafael-arkhe/arkhe-os"
    assert authority["crate"] == "arkhe-fpv-gate"
    pinned_commit = authority["pinned_commit"]
    assert isinstance(pinned_commit, str) and len(pinned_commit) == 40
    assert all(ch in "0123456789abcdef" for ch in pinned_commit)

    policy = bundle["policy"]
    assert policy["min_elrs_major_version"] == 3
    assert policy["aux_conflict_resolution"] == "last_write_wins_by_slot_index"
    assert policy["aux_active_range_us"] == [900, 2100]

    base_diff = bundle["base_valid_diff_all"]
    diff_vectors = bundle["diff_all_vectors"]
    radio_vectors = bundle["radio_profile_vectors"]
    bundle_vectors = bundle["bundle_vectors"]
    assert diff_vectors, "Contrato canônico deve conter vetores de diff all."
    assert radio_vectors, "Contrato canônico deve conter vetores de perfil de rádio ELRS."
    assert bundle_vectors, "Contrato canônico deve conter vetores de acoplamento FC↔Rádio."

    for vec in diff_vectors:
        vec_id = vec["id"]
        raw_diff = base_diff
        if "remove_lines" in vec:
            to_remove = {line.strip() for line in vec["remove_lines"]}
            lines = raw_diff.splitlines()
            filtered = [line for line in lines if line.strip() not in to_remove]
            assert len(filtered) < len(lines), (
                f"[{vec_id}] remove_lines não encontrou linhas alvo em base_valid_diff_all: "
                f"{vec['remove_lines']}"
            )
            raw_diff = "\n".join(filtered) + "\n"
        if "prefix" in vec:
            raw_diff = vec["prefix"] + raw_diff
        if "append_lines" in vec:
            raw_diff = raw_diff.rstrip("\n") + "\n" + "\n".join(vec["append_lines"]) + "\n"

        expected = vec["expected"]
        if expected == "parse_error":
            with pytest.raises(normalizer.FlightConfigNormalizationError) as exc_info:
                normalizer.normalize_diff_all(raw_diff)
            assert "FAIL_CLOSED" in str(exc_info.value), (
                f"[{vec_id}] erro de parsing deve ser fail-closed: {exc_info.value}"
            )
        elif expected == "schema_error":
            profile = normalizer.normalize_diff_all(raw_diff)
            errors = normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA)
            assert errors, f"[{vec_id}] esperado erro de schema fail-closed, obtido errors=[]."
            needle = vec.get("expected_error_substring")
            if needle:
                assert any(needle in err for err in errors), (
                    f"[{vec_id}] esperado erro contendo {needle!r}, obtido: {errors}"
                )
        elif expected == "valid":
            profile = normalizer.normalize_diff_all(raw_diff)
            errors = normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA)
            assert errors == [], f"[{vec_id}] vetor válido rejeitado indevidamente: {errors}"
        else:
            pytest.fail(f"[{vec_id}] resultado esperado desconhecido: {expected!r}")

    for vec in radio_vectors:
        vec_id = vec["id"]
        radio = normalizer.normalize_radio_profile(
            edgetx_version=vec["edgetx_version"],
            elrs_tx_version=vec["elrs_tx_version"],
            elrs_rx_version=vec["elrs_rx_version"],
        )
        assert radio["link"]["major_version_match"] is vec["expected_major_version_match"], (
            f"[{vec_id}] major_version_match divergente: {radio['link']}"
        )

        errors = normalizer.validate_profile(radio, normalizer.RADIO_PROFILE_SCHEMA)
        expected = vec["expected"]
        if expected == "valid":
            assert errors == [], f"[{vec_id}] perfil de rádio válido rejeitado: {errors}"
        elif expected == "schema_error":
            assert errors, f"[{vec_id}] perfil de rádio inseguro aceito com errors=[]."
            if vec.get("test_forged_match_flag"):
                forged = copy.deepcopy(radio)
                forged["link"]["major_version_match"] = True
                forged_errors = normalizer.validate_profile(forged, normalizer.RADIO_PROFILE_SCHEMA)
                assert forged_errors, (
                    f"[{vec_id}] schema deve rejeitar mesmo com major_version_match adulterado."
                )
        else:
            pytest.fail(f"[{vec_id}] resultado esperado desconhecido: {expected!r}")

    base_fc_profile = normalizer.normalize_diff_all(base_diff)
    base_radio_profile = _valid_radio_profile()
    base_bench_safety = {
        "props_removed": True,
        "smoke_stopper_used": True,
        "vtx_antenna_connected": True,
        "failsafe_bench_verified": True,
    }

    for vec in bundle_vectors:
        vec_id = vec["id"]
        fc_profile = copy.deepcopy(base_fc_profile)
        radio_profile = copy.deepcopy(base_radio_profile)

        if "fc_arm_range" in vec:
            start, end = vec["fc_arm_range"]
            fc_profile["modes"]["arm"]["range_start"] = start
            fc_profile["modes"]["arm"]["range_end"] = end
        if "fc_additional_mode_range" in vec:
            start, end = vec["fc_additional_mode_range"]
            fc_profile["modes"]["additional_modes"][0]["range_start"] = start
            fc_profile["modes"]["additional_modes"][0]["range_end"] = end
        if "fc_source_format" in vec:
            fc_profile["source_format"] = vec["fc_source_format"]
        if "fc_serial_rx_uarts" in vec:
            fc_profile["receiver"]["serial_rx_uarts"] = vec["fc_serial_rx_uarts"]
        for field_name in vec.get("fc_delete_fields", []):
            fc_profile.pop(field_name, None)
        if "radio_arm_switch" in vec:
            radio_profile["arm_switch"].update(vec["radio_arm_switch"])

        bundle_payload = {
            "schema_version": "arkhe.flight-config.bundle.v1",
            "flight_controller": fc_profile,
            "radio": radio_profile,
            "bench_safety": copy.deepcopy(base_bench_safety),
        }

        expected = vec["expected"]
        if expected == "parse_error":
            raw_bundle = json.dumps(bundle_payload, ensure_ascii=False)
            if "raw_json_prefix" in vec:
                raw_bundle = vec["raw_json_prefix"] + raw_bundle
            if "raw_json_replace" in vec:
                old, new = vec["raw_json_replace"]
                assert old in raw_bundle, f"[{vec_id}] trecho alvo ausente no JSON base: {old!r}"
                raw_bundle = raw_bundle.replace(old, new, 1)
            with pytest.raises(normalizer.FlightConfigValidationError) as exc_info:
                normalizer._parse_strict_json_bundle(raw_bundle)
            assert "FAIL_CLOSED" in str(exc_info.value), (
                f"[{vec_id}] erro F0.1 de parsing deve ser fail-closed: {exc_info.value}"
            )
            needle = vec.get("expected_error_substring")
            if needle:
                assert needle in str(exc_info.value), (
                    f"[{vec_id}] esperado erro contendo {needle!r}, obtido: {exc_info.value}"
                )
            continue

        errors = normalizer.validate_profile(bundle_payload, normalizer.BUNDLE_SCHEMA)
        if expected == "valid":
            assert errors == [], f"[{vec_id}] pacote integrado válido rejeitado: {errors}"
        elif expected == "schema_error":
            assert errors, f"[{vec_id}] pacote integrado inseguro aceito com errors=[]."
            needle = vec.get("expected_error_substring")
            if needle:
                assert any(needle in err for err in errors), (
                    f"[{vec_id}] esperado erro contendo {needle!r}, obtido: {errors}"
                )
        else:
            pytest.fail(f"[{vec_id}] resultado esperado desconhecido: {expected!r}")


def test_aux_slot_clear_and_overwrite_fail_closed() -> None:
    # 1. Limpar slot 0 de ARM com faixa inativa (900 900) deve remover ARM (last-write-wins)
    diff_cleared_arm = VALID_BETAFLIGHT_DIFF_ALL.rstrip() + "\naux 0 0 0 900 900 0 0\n"
    cleared_profile = normalizer.normalize_diff_all(diff_cleared_arm)
    assert "arm" not in cleared_profile["modes"]
    cleared_errors = normalizer.validate_profile(cleared_profile, normalizer.FC_PROFILE_SCHEMA)
    assert cleared_errors, "Limpeza do slot 0 de ARM com `900 900` deve falhar a validação."
    assert any("arm" in err for err in cleared_errors)

    # 2. Sobrescrever slot 0 de ARM com outro modo (ANGLE) deve remover ARM e substituir o slot
    diff_overwritten_arm = VALID_BETAFLIGHT_DIFF_ALL.rstrip() + "\naux 0 1 1 1300 1700 0 0\n"
    overwritten_profile = normalizer.normalize_diff_all(diff_overwritten_arm)
    assert "arm" not in overwritten_profile["modes"]
    overwritten_errors = normalizer.validate_profile(
        overwritten_profile, normalizer.FC_PROFILE_SCHEMA
    )
    assert overwritten_errors, "Sobrescrita do slot 0 de ARM por ANGLE deve falhar a validação."
    assert any("arm" in err for err in overwritten_errors)

    # 3. Limpar slot 1 (ANGLE) mantém ARM no slot 0, remove ANGLE de additional_modes e falha fechado no schema Betaflight
    diff_cleared_angle = VALID_BETAFLIGHT_DIFF_ALL.rstrip() + "\naux 1 1 1 900 900 0 0\n"
    cleared_angle_profile = normalizer.normalize_diff_all(diff_cleared_angle)
    assert cleared_angle_profile["modes"]["arm"]["aux_channel"] == "AUX1"
    assert "additional_modes" not in cleared_angle_profile["modes"]
    cleared_angle_errors = normalizer.validate_profile(
        cleared_angle_profile, normalizer.FC_PROFILE_SCHEMA
    )
    assert cleared_angle_errors, (
        "Limpeza do slot 1 de ANGLE com `900 900` deve falhar fechado em betaflight_diff_all."
    )
    assert any("modes" in err for err in cleared_angle_errors)


@pytest.mark.parametrize(
    "malformed_line",
    [
        "aux 0 0 0 1700",
        "aux bad 0 0 1700 2100 0 0",
        "aux",
        "set failsafe_procedure DROP",
        "set failsafe_procedure =",
        "set = DROP",
        "set failsafe_procedure = DROP EXTRA",
        "map",
        "map AETR 1234",
        "serial 0 64",
        "serial invalid line",
    ],
)
def test_malformed_aux_or_set_lines_rejected(malformed_line: str) -> None:
    malformed_diff = f"{VALID_BETAFLIGHT_DIFF_ALL.rstrip()}\n{malformed_line}\n"
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="FAIL_CLOSED:"):
        normalizer.normalize_diff_all(malformed_diff)


def test_valid_serial_line_accepted_in_diff_all() -> None:
    diff_with_serial = f"{VALID_BETAFLIGHT_DIFF_ALL.rstrip()}\nserial 2 65 115200 57600 0 115200\n"
    profile = normalizer.normalize_diff_all(diff_with_serial)
    assert profile["receiver"]["serial_rx_uarts"] == [0, 2]
    assert normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA) == []


def test_fc_profile_schema_enforces_stage5_serial_rx_dshot_and_crossfield_bounds() -> None:
    # 1. Ausência de UART com bit Serial RX (64) em betaflight_diff_all deve falhar
    diff_without_serial = "\n".join(
        line for line in VALID_BETAFLIGHT_DIFF_ALL.splitlines() if not line.startswith("serial ")
    )
    profile_no_serial = normalizer.normalize_diff_all(diff_without_serial)
    assert profile_no_serial["receiver"]["serial_rx_uarts"] == []
    no_serial_errors = normalizer.validate_profile(profile_no_serial, normalizer.FC_PROFILE_SCHEMA)
    assert no_serial_errors, "Ausência de UART Serial RX deve falhar em betaflight_diff_all."
    assert any("receiver.serial_rx_uarts" in err for err in no_serial_errors)

    # 2. Last-write-wins: limpar bit 64 da porta 0 via `serial 0 0 ...` deve falhar
    diff_cleared_serial = (
        f"{VALID_BETAFLIGHT_DIFF_ALL.rstrip()}\nserial 0 0 115200 57600 0 115200\n"
    )
    profile_cleared_serial = normalizer.normalize_diff_all(diff_cleared_serial)
    assert profile_cleared_serial["receiver"]["serial_rx_uarts"] == []
    cleared_serial_errors = normalizer.validate_profile(
        profile_cleared_serial, normalizer.FC_PROFILE_SCHEMA
    )
    assert cleared_serial_errors, "Sobrescrita last-write-wins removendo Serial RX deve falhar."
    assert any("receiver.serial_rx_uarts" in err for err in cleared_serial_errors)

    # 3. Protocolos de motor não-DShot (PWM, ONESHOT125, ONESHOT42, MULTISHOT) e ausência de
    #    motor_pwm_protocol devem falhar
    for legacy_protocol in ("PWM", "ONESHOT125", "ONESHOT42", "MULTISHOT"):
        diff_legacy = VALID_BETAFLIGHT_DIFF_ALL.replace(
            "set motor_pwm_protocol = DSHOT600",
            f"set motor_pwm_protocol = {legacy_protocol}",
        )
        profile_legacy = normalizer.normalize_diff_all(diff_legacy)
        assert profile_legacy["motor_protocol"] == legacy_protocol
        legacy_errors = normalizer.validate_profile(profile_legacy, normalizer.FC_PROFILE_SCHEMA)
        assert legacy_errors, (
            f"Protocolo motor `{legacy_protocol}` deve ser rejeitado (somente DSHOT*)."
        )
        assert any("motor_protocol" in err for err in legacy_errors)

    diff_no_motor_proto = "\n".join(
        line for line in VALID_BETAFLIGHT_DIFF_ALL.splitlines() if "motor_pwm_protocol" not in line
    )
    profile_no_motor = normalizer.normalize_diff_all(diff_no_motor_proto)
    assert "motor_protocol" not in profile_no_motor
    no_motor_errors = normalizer.validate_profile(profile_no_motor, normalizer.FC_PROFILE_SCHEMA)
    assert no_motor_errors, "Ausência de motor_pwm_protocol deve falhar em betaflight_diff_all."
    assert any("motor_protocol" in err for err in no_motor_errors)

    # 4. Betaflight exige estritamente DSHOT600; DSHOT150/300/1200 devem falhar em Betaflight
    dshot600_profile = normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)
    assert dshot600_profile["motor_protocol"] == "DSHOT600"
    assert normalizer.validate_profile(dshot600_profile, normalizer.FC_PROFILE_SCHEMA) == []

    for non_600_dshot in ("DSHOT150", "DSHOT300", "DSHOT1200"):
        diff_dshot = VALID_BETAFLIGHT_DIFF_ALL.replace(
            "set motor_pwm_protocol = DSHOT600",
            f"set motor_pwm_protocol = {non_600_dshot}",
        )
        dshot_profile = normalizer.normalize_diff_all(diff_dshot)
        assert dshot_profile["motor_protocol"] == non_600_dshot
        non_600_errors = normalizer.validate_profile(dshot_profile, normalizer.FC_PROFILE_SCHEMA)
        assert non_600_errors, (
            f"Betaflight deve rejeitar `{non_600_dshot}` em paridade com BF_MOTOR_PWM_PROTOCOL."
        )
        assert any("motor_protocol" in err for err in non_600_errors)

    # 5. Desabilitar RX_SERIAL explicitamente (`feature -RX_SERIAL`) deve falhar fail-closed
    diff_rx_serial_disabled = f"{VALID_BETAFLIGHT_DIFF_ALL.rstrip()}\nfeature -RX_SERIAL\n"
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="FAIL_CLOSED:"):
        normalizer.normalize_diff_all(diff_rx_serial_disabled)

    # 6. Invariantes cruzados em validate_profile():
    #    a) battery.warning_cell_voltage < battery.min_cell_voltage (3.3 < 3.7)
    base_profile = normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)
    inverted_battery = copy.deepcopy(base_profile)
    inverted_battery["battery"]["min_cell_voltage"] = 3.7
    inverted_battery["battery"]["warning_cell_voltage"] = 3.3
    battery_errors = normalizer.validate_profile(inverted_battery, normalizer.FC_PROFILE_SCHEMA)
    assert battery_errors, "warning_cell_voltage < min_cell_voltage deve ser rejeitado."
    assert any("battery.warning_cell_voltage" in err for err in battery_errors)

    #    b) modes.arm.range_start >= modes.arm.range_end (2000 >= 1000 e 1500 == 1500)
    inverted_arm = copy.deepcopy(base_profile)
    inverted_arm["modes"]["arm"]["range_start"] = 2000
    inverted_arm["modes"]["arm"]["range_end"] = 1000
    arm_errors = normalizer.validate_profile(inverted_arm, normalizer.FC_PROFILE_SCHEMA)
    assert arm_errors, "modes.arm com range_start > range_end deve ser rejeitado."
    assert any("modes.arm.range_start" in err for err in arm_errors)

    equal_arm = copy.deepcopy(base_profile)
    equal_arm["modes"]["arm"]["range_start"] = 1500
    equal_arm["modes"]["arm"]["range_end"] = 1500
    equal_arm_errors = normalizer.validate_profile(equal_arm, normalizer.FC_PROFILE_SCHEMA)
    assert equal_arm_errors, "modes.arm com range_start == range_end deve ser rejeitado."
    assert any("modes.arm.range_start" in err for err in equal_arm_errors)

    #    c) modes.additional_modes[0] com range_start >= range_end
    inverted_aux = copy.deepcopy(base_profile)
    inverted_aux["modes"]["additional_modes"][0]["range_start"] = 1800
    inverted_aux["modes"]["additional_modes"][0]["range_end"] = 1200
    aux_errors = normalizer.validate_profile(inverted_aux, normalizer.FC_PROFILE_SCHEMA)
    assert aux_errors, "additional_modes com range_start >= range_end deve ser rejeitado."
    assert any("modes.additional_modes.0.range_start" in err for err in aux_errors)

    #    d) Mesmo bypass via bundle integrado deve falhar em validate_profile(bundle, BUNDLE_SCHEMA)
    forged_bundle = {
        "schema_version": "arkhe.flight-config.bundle.v1",
        "flight_controller": inverted_battery,
        "radio": _valid_radio_profile(),
        "bench_safety": {
            "props_removed": True,
            "smoke_stopper_used": True,
            "vtx_antenna_connected": True,
            "failsafe_bench_verified": True,
        },
    }
    bundle_errors = normalizer.validate_profile(forged_bundle, normalizer.BUNDLE_SCHEMA)
    assert bundle_errors, "Bundle com invariante cruzado violado deve ser rejeitado."
    assert any("flight_controller.battery.warning_cell_voltage" in err for err in bundle_errors)


@pytest.mark.parametrize(
    "remapped_channel_map",
    ["AETR4321", "AETR9999", "AETR1235", "AETR12", "AETR", "AETR12345", "TAER1234"],
)
def test_diff_all_rejects_remapped_aux_channel_map(remapped_channel_map: str) -> None:
    diff_remapped = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "map AETR1234",
        f"map {remapped_channel_map}",
    )
    profile = normalizer.normalize_diff_all(diff_remapped)
    errors = normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA)
    assert errors, f"Mapeamento `{remapped_channel_map}` deveria ser rejeitado fail-closed."
    assert any(
        "receiver.aux_channel_order" in err or "receiver.channel_map" in err for err in errors
    )


@pytest.mark.parametrize(
    ("tx_version", "rx_version"),
    [
        ("2.5.0", "2.5.1"),
        ("2.5.1", "2.5.1"),
        ("1.2.0", "1.2.1"),
    ],
)
def test_radio_profile_rejects_elrs_below_v3(tx_version: str, rx_version: str) -> None:
    legacy_radio = normalizer.normalize_radio_profile(
        edgetx_version="2.10.4",
        elrs_tx_version=tx_version,
        elrs_rx_version=rx_version,
    )
    assert legacy_radio["link"]["major_version_match"] is False
    errors = normalizer.validate_profile(legacy_radio, normalizer.RADIO_PROFILE_SCHEMA)
    assert errors, f"ELRS {tx_version}/{rx_version} (< 3.x) deveria ser rejeitado."
    assert any("tx_major" in err or "rx_major" in err or "oneOf" in err for err in errors)

    forged = copy.deepcopy(legacy_radio)
    forged["link"]["major_version_match"] = True
    forged_errors = normalizer.validate_profile(forged, normalizer.RADIO_PROFILE_SCHEMA)
    assert forged_errors, (
        f"ELRS {tx_version}/{rx_version} (< 3.x) deve falhar mesmo com major_version_match adulterado."
    )


def test_validate_profile_rejects_inverted_lipo_thresholds_and_arm_range() -> None:
    base_profile = normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)
    assert normalizer.validate_profile(base_profile, normalizer.FC_PROFILE_SCHEMA) == []

    # 1. warning_cell_voltage < min_cell_voltage deve falhar (mesmo dentro dos limites individuais)
    inverted_lipo = copy.deepcopy(base_profile)
    inverted_lipo["battery"]["min_cell_voltage"] = 3.7
    inverted_lipo["battery"]["warning_cell_voltage"] = 3.3
    lipo_errors = normalizer.validate_profile(inverted_lipo, normalizer.FC_PROFILE_SCHEMA)
    assert lipo_errors, "warning_cell_voltage < min_cell_voltage deveria falhar."
    assert any("battery.warning_cell_voltage" in err for err in lipo_errors)

    # Limite igual (warning == min) continua válido
    equal_lipo = copy.deepcopy(base_profile)
    equal_lipo["battery"]["min_cell_voltage"] = 3.5
    equal_lipo["battery"]["warning_cell_voltage"] = 3.5
    assert normalizer.validate_profile(equal_lipo, normalizer.FC_PROFILE_SCHEMA) == []

    # 2. modes.arm com range_start >= range_end deve falhar
    for start, end in ((2000, 1000), (1700, 1700)):
        inverted_arm = copy.deepcopy(base_profile)
        inverted_arm["modes"]["arm"]["range_start"] = start
        inverted_arm["modes"]["arm"]["range_end"] = end
        arm_errors = normalizer.validate_profile(inverted_arm, normalizer.FC_PROFILE_SCHEMA)
        assert arm_errors, f"ARM com faixa [{start}, {end}] deveria falhar."
        assert any("modes.arm" in err for err in arm_errors)

    # 3. modes.additional_modes com range_start >= range_end deve falhar
    inverted_aux = copy.deepcopy(base_profile)
    inverted_aux["modes"]["additional_modes"][0]["range_start"] = 1800
    inverted_aux["modes"]["additional_modes"][0]["range_end"] = 1200
    aux_errors = normalizer.validate_profile(inverted_aux, normalizer.FC_PROFILE_SCHEMA)
    assert aux_errors, "Modo adicional com faixa invertida deveria falhar."
    assert any("modes.additional_modes" in err for err in aux_errors)

    # 4. Invariantes cruzados também devem ser aplicados quando validados via BUNDLE_SCHEMA
    bundle_inverted = {
        "schema_version": "arkhe.flight-config.bundle.v1",
        "flight_controller": inverted_lipo,
        "radio": _valid_radio_profile(),
        "bench_safety": {
            "props_removed": True,
            "smoke_stopper_used": True,
            "vtx_antenna_connected": True,
            "failsafe_bench_verified": True,
        },
    }
    bundle_errors = normalizer.validate_profile(bundle_inverted, normalizer.BUNDLE_SCHEMA)
    assert bundle_errors
    assert any("flight_controller.battery.warning_cell_voltage" in err for err in bundle_errors)


def test_cli_validate_bundle_fails_closed_on_arm_coupling_mismatch(tmp_path: Path) -> None:
    valid_bundle: dict[str, Any] = {
        "schema_version": "arkhe.flight-config.bundle.v1",
        "flight_controller": normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL),
        "radio": _valid_radio_profile(),
        "bench_safety": {
            "props_removed": True,
            "smoke_stopper_used": True,
            "vtx_antenna_connected": True,
            "failsafe_bench_verified": True,
        },
    }
    valid_file = tmp_path / "valid_bundle.json"
    valid_file.write_text(json.dumps(valid_bundle, indent=2), encoding="utf-8")

    ok_proc = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), str(valid_file), "--validate-bundle"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    parsed = json.loads(ok_proc.stdout)
    assert parsed["schema_version"] == "arkhe.flight-config.bundle.v1"

    stdin_ok = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), "-", "--validate-bundle"],
        cwd=ROOT,
        input=json.dumps(valid_bundle),
        capture_output=True,
        text=True,
        check=False,
    )
    assert stdin_ok.returncode == 0, stdin_ok.stderr

    # 1. armed_us fora da faixa ativa do FC ([1800, 2100] vs armed_us=1750)
    mismatch_armed = copy.deepcopy(valid_bundle)
    mismatch_armed["flight_controller"]["modes"]["arm"]["range_start"] = 1800
    mismatch_armed["flight_controller"]["modes"]["arm"]["range_end"] = 2100
    mismatch_armed["radio"]["arm_switch"]["armed_us"] = 1750
    mismatch_armed_file = tmp_path / "mismatch_armed_bundle.json"
    mismatch_armed_file.write_text(json.dumps(mismatch_armed, indent=2), encoding="utf-8")

    fail_armed = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), str(mismatch_armed_file), "--validate-bundle"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_armed.returncode != 0
    assert "FAIL_CLOSED:" in fail_armed.stderr
    assert "bundle.arm_coupling" in fail_armed.stderr

    # 2. disarmed_us dentro da faixa ativa do FC ([900, 2100] vs disarmed_us=1000)
    mismatch_disarmed = copy.deepcopy(valid_bundle)
    mismatch_disarmed["flight_controller"]["modes"]["arm"]["range_start"] = 900
    mismatch_disarmed["flight_controller"]["modes"]["arm"]["range_end"] = 2100
    mismatch_disarmed["radio"]["arm_switch"]["disarmed_us"] = 1000
    mismatch_disarmed_file = tmp_path / "mismatch_disarmed_bundle.json"
    mismatch_disarmed_file.write_text(json.dumps(mismatch_disarmed, indent=2), encoding="utf-8")

    fail_disarmed = subprocess.run(
        [
            sys.executable,
            str(NORMALIZER_SCRIPT),
            str(mismatch_disarmed_file),
            "--validate-bundle",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_disarmed.returncode != 0
    assert "FAIL_CLOSED:" in fail_disarmed.stderr
    assert "bundle.arm_coupling" in fail_disarmed.stderr

    # 3. JSON malformado e flags mutuamente exclusivas devem falhar fechado
    bad_json_file = tmp_path / "bad_bundle.json"
    bad_json_file.write_text("{not-json", encoding="utf-8")
    fail_json = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), str(bad_json_file), "--validate-bundle"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_json.returncode != 0
    assert "FAIL_CLOSED:" in fail_json.stderr

    conflict_flags = subprocess.run(
        [
            sys.executable,
            str(NORMALIZER_SCRIPT),
            str(valid_file),
            "--validate",
            "--validate-bundle",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert conflict_flags.returncode != 0


def test_bundle_rejects_inverted_always_armed_and_unreachable_arm_switch() -> None:
    def _make_bundle(
        *,
        range_start: int = 1700,
        range_end: int = 2100,
        disarmed_us: int = 1000,
        armed_us: int = 2000,
        fc_aux_channel: str = "AUX1",
        radio_aux_channel: str = "AUX1",
    ) -> dict[str, Any]:
        fc_profile = normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)
        fc_profile["modes"]["arm"] = {
            "aux_channel": fc_aux_channel,
            "range_start": range_start,
            "range_end": range_end,
        }
        radio_profile = normalizer.normalize_radio_profile(
            edgetx_version="2.10.4",
            elrs_tx_version="3.4.3",
            elrs_rx_version="3.3.2",
            arm_aux_channel=radio_aux_channel,
            arm_switch_name="SA",
            disarmed_us=disarmed_us,
            armed_us=armed_us,
        )
        return {
            "schema_version": "arkhe.flight-config.bundle.v1",
            "flight_controller": fc_profile,
            "radio": radio_profile,
            "bench_safety": {
                "props_removed": True,
                "smoke_stopper_used": True,
                "vtx_antenna_connected": True,
                "failsafe_bench_verified": True,
            },
        }

    # Controle: acoplamento válido (incluindo limite exato armed_us == range_start)
    assert normalizer.validate_profile(_make_bundle(), normalizer.BUNDLE_SCHEMA) == []
    assert normalizer.validate_profile(_make_bundle(armed_us=1700), normalizer.BUNDLE_SCHEMA) == []

    # 1. Always-armed: disarmed_us (1000) cai dentro da faixa ARM do FC [900, 2100]
    always_armed_bundle = _make_bundle(range_start=900, range_end=2100)
    always_armed_errors = normalizer.validate_profile(always_armed_bundle, normalizer.BUNDLE_SCHEMA)
    assert always_armed_errors, "Bundle always-armed deve ser rejeitado fail-closed."
    assert any("disarmed_us" in err for err in always_armed_errors)
    with pytest.raises(normalizer.FlightConfigValidationError, match="FAIL_CLOSED:"):
        normalizer.validate_or_raise(always_armed_bundle, normalizer.BUNDLE_SCHEMA)

    # 2. Chave invertida: faixa ARM do FC [900, 1300] ativa em disarmed_us=1000 e inativa em armed_us=2000
    inverted_bundle = _make_bundle(range_start=900, range_end=1300)
    inverted_errors = normalizer.validate_profile(inverted_bundle, normalizer.BUNDLE_SCHEMA)
    assert inverted_errors, "Bundle com chave ARM invertida deve ser rejeitado fail-closed."
    assert any("disarmed_us" in err for err in inverted_errors)
    assert any("armed_us" in err for err in inverted_errors)

    # 3. Limite inclusivo: disarmed_us == range_start (1300) ainda aciona ARM e deve falhar
    boundary_disarmed_bundle = _make_bundle(range_start=1300, range_end=2100, disarmed_us=1300)
    boundary_errors = normalizer.validate_profile(
        boundary_disarmed_bundle, normalizer.BUNDLE_SCHEMA
    )
    assert boundary_errors, "disarmed_us igual a range_start deve ser rejeitado fail-closed."
    assert any("disarmed_us" in err for err in boundary_errors)

    # 4. Posição armada inalcançável: faixa ARM do FC [1400, 1600] não cobre armed_us=2000
    unreachable_bundle = _make_bundle(range_start=1400, range_end=1600)
    unreachable_errors = normalizer.validate_profile(unreachable_bundle, normalizer.BUNDLE_SCHEMA)
    assert unreachable_errors, "Bundle com posição armada inalcançável deve ser rejeitado."
    assert any("armed_us" in err for err in unreachable_errors)
    with pytest.raises(normalizer.FlightConfigValidationError, match="FAIL_CLOSED:"):
        normalizer.validate_or_raise(unreachable_bundle, normalizer.BUNDLE_SCHEMA)

    # 5. Divergência de canal AUX entre FC e rádio deve ser rejeitada no acoplamento
    mismatched_aux_bundle = _make_bundle(fc_aux_channel="AUX1", radio_aux_channel="AUX2")
    mismatched_aux_errors = normalizer.validate_profile(
        mismatched_aux_bundle, normalizer.BUNDLE_SCHEMA
    )
    assert mismatched_aux_errors, "Divergência de canal AUX entre FC e rádio deve falhar."
    assert any("aux_channel" in err for err in mismatched_aux_errors)
    coupling_errors = normalizer._validate_bundle_arm_coupling(
        mismatched_aux_bundle["flight_controller"],
        mismatched_aux_bundle["radio"],
    )
    assert coupling_errors, (
        "_validate_bundle_arm_coupling deve rejeitar divergência de aux_channel."
    )
    assert any("aux_channel" in err for err in coupling_errors)


def test_manual_json_betaflight_requires_serial_rx_and_dshot() -> None:
    def _manual_betaflight_profile() -> dict[str, Any]:
        return {
            "schema_version": "arkhe.flight-config.fc-profile.v1",
            "source_format": "manual_json",
            "firmware": {
                "family": "Betaflight",
                "version": "4.5.1",
                "board": "STM32F405",
            },
            "receiver": {
                "protocol": "CRSF",
                "channel_map": "AETR",
                "aux_channel_order": "1234",
                "serial_rx_uarts": [0],
            },
            "motor_protocol": "DSHOT600",
            "failsafe": {
                "procedure": "DROP",
            },
            "modes": {
                "arm": {
                    "aux_channel": "AUX1",
                    "range_start": 1700,
                    "range_end": 2100,
                },
                "additional_modes": [
                    {
                        "mode_name": "ANGLE",
                        "aux_channel": "AUX2",
                        "range_start": 1300,
                        "range_end": 1700,
                    }
                ],
            },
        }

    # Controle: manual_json Betaflight completo com Serial RX, DSHOT600 e ANGLE deve passar
    valid_manual_bf = _manual_betaflight_profile()
    assert normalizer.validate_profile(valid_manual_bf, normalizer.FC_PROFILE_SCHEMA) == []

    # 1. manual_json Betaflight sem motor_protocol deve falhar fail-closed
    missing_dshot = copy.deepcopy(valid_manual_bf)
    del missing_dshot["motor_protocol"]
    dshot_errors = normalizer.validate_profile(missing_dshot, normalizer.FC_PROFILE_SCHEMA)
    assert dshot_errors, "manual_json Betaflight sem motor_protocol deve ser rejeitado."
    assert any("motor_protocol" in err for err in dshot_errors)
    with pytest.raises(normalizer.FlightConfigValidationError, match="FAIL_CLOSED:"):
        normalizer.validate_or_raise(missing_dshot, normalizer.FC_PROFILE_SCHEMA)

    # 2. manual_json Betaflight sem receiver.serial_rx_uarts deve falhar fail-closed
    missing_serial_rx = copy.deepcopy(valid_manual_bf)
    del missing_serial_rx["receiver"]["serial_rx_uarts"]
    missing_rx_errors = normalizer.validate_profile(missing_serial_rx, normalizer.FC_PROFILE_SCHEMA)
    assert missing_rx_errors, "manual_json Betaflight sem serial_rx_uarts deve ser rejeitado."
    assert any("serial_rx_uarts" in err for err in missing_rx_errors)

    # 3. manual_json Betaflight com receiver.serial_rx_uarts vazio deve falhar fail-closed
    empty_serial_rx = copy.deepcopy(valid_manual_bf)
    empty_serial_rx["receiver"]["serial_rx_uarts"] = []
    empty_rx_errors = normalizer.validate_profile(empty_serial_rx, normalizer.FC_PROFILE_SCHEMA)
    assert empty_rx_errors, "manual_json Betaflight com serial_rx_uarts=[] deve ser rejeitado."
    assert any("receiver.serial_rx_uarts" in err for err in empty_rx_errors)

    # 4. Betaflight sem source_format (omitido) também não pode contornar Serial RX / DShot
    omitted_source_format = copy.deepcopy(valid_manual_bf)
    del omitted_source_format["source_format"]
    del omitted_source_format["motor_protocol"]
    omitted_source_format["receiver"]["serial_rx_uarts"] = []
    omitted_errors = normalizer.validate_profile(
        omitted_source_format, normalizer.FC_PROFILE_SCHEMA
    )
    assert omitted_errors, (
        "Betaflight sem source_format não pode contornar requisitos DShot/Serial RX."
    )
    assert any("motor_protocol" in err for err in omitted_errors)
    assert any("receiver.serial_rx_uarts" in err for err in omitted_errors)

    # 5. Controle negativo de escopo: manual_json iNav sem motor_protocol/serial_rx_uarts segue válido
    manual_inav = copy.deepcopy(valid_manual_bf)
    manual_inav["firmware"]["family"] = "iNav"
    manual_inav["firmware"]["version"] = "7.1.2"
    manual_inav["firmware"]["board"] = "MATEKF405SE"
    del manual_inav["motor_protocol"]
    del manual_inav["receiver"]["serial_rx_uarts"]
    del manual_inav["modes"]["additional_modes"]
    assert normalizer.validate_profile(manual_inav, normalizer.FC_PROFILE_SCHEMA) == []


def test_dshot_non_600_and_manual_betaflight_without_angle_fail_closed() -> None:
    """Teste consumidor fail-closed: rejeita DSHOT!=600 e manual_json Betaflight sem ANGLE."""
    # 1. Protocolos DSHOT150, DSHOT300 e DSHOT1200 devem falhar fechado em Betaflight diff_all
    for forbidden_dshot in ("DSHOT150", "DSHOT300", "DSHOT1200"):
        diff_forbidden = VALID_BETAFLIGHT_DIFF_ALL.replace(
            "set motor_pwm_protocol = DSHOT600",
            f"set motor_pwm_protocol = {forbidden_dshot}",
        )
        profile = normalizer.normalize_diff_all(diff_forbidden)
        errors = normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA)
        assert errors, f"Betaflight com `{forbidden_dshot}` deve ser rejeitado fail-closed."
        assert any("motor_protocol" in err for err in errors)
        with pytest.raises(normalizer.FlightConfigValidationError, match="FAIL_CLOSED:"):
            normalizer.validate_or_raise(profile, normalizer.FC_PROFILE_SCHEMA)

    # 2. manual_json Betaflight válido exige DSHOT600 e modo ANGLE ativo
    manual_bf: dict[str, Any] = {
        "schema_version": "arkhe.flight-config.fc-profile.v1",
        "source_format": "manual_json",
        "firmware": {
            "family": "Betaflight",
            "version": "4.5.1",
            "board": "STM32F405",
        },
        "receiver": {
            "protocol": "CRSF",
            "channel_map": "AETR",
            "aux_channel_order": "1234",
            "serial_rx_uarts": [0],
        },
        "motor_protocol": "DSHOT600",
        "failsafe": {"procedure": "DROP"},
        "modes": {
            "arm": {
                "aux_channel": "AUX1",
                "range_start": 1700,
                "range_end": 2100,
            },
            "additional_modes": [
                {
                    "mode_name": "ANGLE",
                    "aux_channel": "AUX2",
                    "range_start": 1300,
                    "range_end": 1700,
                }
            ],
        },
    }
    assert normalizer.validate_profile(manual_bf, normalizer.FC_PROFILE_SCHEMA) == []

    # 3. manual_json Betaflight com DSHOT300 falha fechado
    manual_dshot300 = copy.deepcopy(manual_bf)
    manual_dshot300["motor_protocol"] = "DSHOT300"
    dshot300_errors = normalizer.validate_profile(manual_dshot300, normalizer.FC_PROFILE_SCHEMA)
    assert dshot300_errors, "manual_json Betaflight com DSHOT300 deve falhar fechado."
    assert any("motor_protocol" in err for err in dshot300_errors)

    # 4. manual_json Betaflight sem additional_modes (sem ANGLE) falha fechado
    manual_no_modes = copy.deepcopy(manual_bf)
    del manual_no_modes["modes"]["additional_modes"]
    no_modes_errors = normalizer.validate_profile(manual_no_modes, normalizer.FC_PROFILE_SCHEMA)
    assert no_modes_errors, "manual_json Betaflight sem modo ANGLE deve falhar fechado."
    assert any("modes" in err for err in no_modes_errors)

    # 5. manual_json Betaflight apenas com BEEPER (sem ANGLE) falha fechado
    manual_only_beeper = copy.deepcopy(manual_bf)
    manual_only_beeper["modes"]["additional_modes"] = [
        {
            "mode_name": "BEEPER",
            "aux_channel": "AUX3",
            "range_start": 1700,
            "range_end": 2100,
        }
    ]
    beeper_errors = normalizer.validate_profile(manual_only_beeper, normalizer.FC_PROFILE_SCHEMA)
    assert beeper_errors, (
        "manual_json Betaflight sem ANGLE em additional_modes deve falhar fechado."
    )
    assert any("modes.additional_modes" in err for err in beeper_errors)

    # 6. Betaflight com source_format omitido e sem ANGLE também falha fechado
    omitted_sf_no_angle = copy.deepcopy(manual_no_modes)
    del omitted_sf_no_angle["source_format"]
    omitted_errors = normalizer.validate_profile(omitted_sf_no_angle, normalizer.FC_PROFILE_SCHEMA)
    assert omitted_errors, "Betaflight sem source_format e sem ANGLE deve falhar fechado."
    assert any("modes" in err for err in omitted_errors)


def test_validate_profile_rejects_float_zero_arm_coupling_and_inverted_range() -> None:
    """Rejeita float .0 em campos inteiros (FCN-FLOAT-BYPASS-01..04 e defesa em profundidade)."""

    def _make_bundle() -> dict[str, Any]:
        return {
            "schema_version": "arkhe.flight-config.bundle.v1",
            "flight_controller": normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL),
            "radio": _valid_radio_profile(),
            "bench_safety": {
                "props_removed": True,
                "smoke_stopper_used": True,
                "vtx_antenna_connected": True,
                "failsafe_bench_verified": True,
            },
        }

    # Controle: pacote com inteiros estritos segue válido
    assert normalizer.validate_profile(_make_bundle(), normalizer.BUNDLE_SCHEMA) == []

    # FCN-FLOAT-BYPASS-01: always-armed com float .0 (range_start=900.0, range_end=2100)
    always_armed_float = _make_bundle()
    always_armed_float["flight_controller"]["modes"]["arm"]["range_start"] = 900.0
    always_armed_float["flight_controller"]["modes"]["arm"]["range_end"] = 2100
    err_01 = normalizer.validate_profile(always_armed_float, normalizer.BUNDLE_SCHEMA)
    assert err_01, "FCN-FLOAT-BYPASS-01: always-armed com float 900.0 deve ser rejeitado."
    assert any("range_start" in err for err in err_01)
    with pytest.raises(normalizer.FlightConfigValidationError, match="FAIL_CLOSED:"):
        normalizer.validate_or_raise(always_armed_float, normalizer.BUNDLE_SCHEMA)

    # FCN-FLOAT-BYPASS-02: chave invertida com float .0 (900.0..1300.0)
    inverted_switch_float = _make_bundle()
    inverted_switch_float["flight_controller"]["modes"]["arm"]["range_start"] = 900.0
    inverted_switch_float["flight_controller"]["modes"]["arm"]["range_end"] = 1300.0
    err_02 = normalizer.validate_profile(inverted_switch_float, normalizer.BUNDLE_SCHEMA)
    assert err_02, "FCN-FLOAT-BYPASS-02: chave ARM invertida com float .0 deve ser rejeitada."
    assert any("range_start" in err or "range_end" in err for err in err_02)

    # FCN-FLOAT-BYPASS-03: posição armada inalcançável com float .0 (1800.0..2100.0, armed_us=1700.0)
    unreachable_float = _make_bundle()
    unreachable_float["flight_controller"]["modes"]["arm"]["range_start"] = 1800.0
    unreachable_float["flight_controller"]["modes"]["arm"]["range_end"] = 2100.0
    unreachable_float["radio"]["arm_switch"]["armed_us"] = 1700.0
    err_03 = normalizer.validate_profile(unreachable_float, normalizer.BUNDLE_SCHEMA)
    assert err_03, (
        "FCN-FLOAT-BYPASS-03: armed_us=1700.0 fora de [1800.0, 2100.0] deve ser rejeitado."
    )
    assert any("armed_us" in err for err in err_03)

    # FCN-FLOAT-BYPASS-04: faixa invertida com float .0 (2000.0..1000.0) em modes.arm e additional_modes
    inverted_arm_float = _make_bundle()
    inverted_arm_float["flight_controller"]["modes"]["arm"]["range_start"] = 2000.0
    inverted_arm_float["flight_controller"]["modes"]["arm"]["range_end"] = 1000.0
    err_04_fc = normalizer.validate_profile(
        inverted_arm_float["flight_controller"], normalizer.FC_PROFILE_SCHEMA
    )
    assert err_04_fc, "FCN-FLOAT-BYPASS-04: modes.arm [2000.0, 1000.0] deve falhar no perfil FC."
    err_04_bundle = normalizer.validate_profile(inverted_arm_float, normalizer.BUNDLE_SCHEMA)
    assert err_04_bundle, "FCN-FLOAT-BYPASS-04: modes.arm [2000.0, 1000.0] deve falhar no bundle."

    inverted_add_float = _make_bundle()
    inverted_add_float["flight_controller"]["modes"]["additional_modes"][0]["range_start"] = 2000.0
    inverted_add_float["flight_controller"]["modes"]["additional_modes"][0]["range_end"] = 1000.0
    err_04_add = normalizer.validate_profile(
        inverted_add_float["flight_controller"], normalizer.FC_PROFILE_SCHEMA
    )
    assert err_04_add, "FCN-FLOAT-BYPASS-04: additional_modes [2000.0, 1000.0] deve ser rejeitado."
    assert any("additional_modes.0" in err for err in err_04_add)

    # Outros campos inteiros com float .0: serial_rx_uarts, tx_major/rx_major, disarmed_us
    float_uart = _make_bundle()
    float_uart["flight_controller"]["receiver"]["serial_rx_uarts"] = [0.0]
    err_uart = normalizer.validate_profile(
        float_uart["flight_controller"], normalizer.FC_PROFILE_SCHEMA
    )
    assert err_uart, "receiver.serial_rx_uarts=[0.0] deve ser rejeitado como inteiro estrito."
    assert any("serial_rx_uarts" in err for err in err_uart)

    float_major = _make_bundle()
    float_major["radio"]["link"]["tx_major"] = 3.0
    float_major["radio"]["link"]["rx_major"] = 3.0
    err_major = normalizer.validate_profile(float_major["radio"], normalizer.RADIO_PROFILE_SCHEMA)
    assert err_major, "radio.link.tx_major/rx_major como float 3.0 deve ser rejeitado."
    assert any("tx_major" in err or "rx_major" in err for err in err_major)

    float_disarmed = _make_bundle()
    float_disarmed["radio"]["arm_switch"]["disarmed_us"] = 1000.0
    err_disarmed = normalizer.validate_profile(float_disarmed, normalizer.BUNDLE_SCHEMA)
    assert err_disarmed, "radio.arm_switch.disarmed_us=1000.0 deve ser rejeitado."
    assert any("disarmed_us" in err for err in err_disarmed)

    # Defesa em profundidade direta nos helpers de invariantes cruzados e acoplamento
    assert normalizer._validate_crossfield_invariants(inverted_arm_float["flight_controller"])
    assert normalizer._validate_crossfield_invariants(inverted_add_float["flight_controller"])
    assert normalizer._validate_bundle_arm_coupling(
        always_armed_float["flight_controller"], always_armed_float["radio"]
    )
    assert normalizer._validate_bundle_arm_coupling(
        unreachable_float["flight_controller"], unreachable_float["radio"]
    )
    assert normalizer._validate_bundle_arm_coupling(
        float_disarmed["flight_controller"], float_disarmed["radio"]
    )


def test_cli_validate_bundle_rejects_duplicate_keys_and_nfd_strings(tmp_path: Path) -> None:
    """Impõe disciplina F0.1 em --validate-bundle (FCN-F01-DUPKEYS-05, FCN-F01-NFD-06 e float .0)."""
    valid_bundle: dict[str, Any] = {
        "schema_version": "arkhe.flight-config.bundle.v1",
        "flight_controller": normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL),
        "radio": _valid_radio_profile(),
        "bench_safety": {
            "props_removed": True,
            "smoke_stopper_used": True,
            "vtx_antenna_connected": True,
            "failsafe_bench_verified": True,
        },
    }
    base_json = json.dumps(valid_bundle, indent=2, ensure_ascii=False)

    # Controle: bundle NFC sem chaves duplicadas passa com rc == 0
    control_proc = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), "-", "--validate-bundle"],
        cwd=ROOT,
        input=base_json,
        capture_output=True,
        text=True,
        check=False,
    )
    assert control_proc.returncode == 0, control_proc.stderr

    # FCN-F01-DUPKEYS-05: chaves JSON duplicadas contraditórias em bench_safety, failsafe, link e arm_switch
    duplicate_key_cases = [
        (
            "bench_safety",
            '"props_removed": true',
            '"props_removed": false, "props_removed": true',
        ),
        (
            "failsafe",
            '"procedure": "DROP"',
            '"procedure": "HOLD", "procedure": "DROP"',
        ),
        (
            "link",
            '"tx_major": 3',
            '"tx_major": 2, "tx_major": 3',
        ),
        (
            "arm_switch",
            '"disarmed_us": 1000',
            '"disarmed_us": 1900, "disarmed_us": 1000',
        ),
    ]
    for label, target, replacement in duplicate_key_cases:
        assert target in base_json, f"Alvo {target!r} ausente no JSON base para {label}."
        dup_json = base_json.replace(target, replacement, 1)
        dup_file = tmp_path / f"dup_{label}.json"
        dup_file.write_text(dup_json, encoding="utf-8")

        proc = subprocess.run(
            [sys.executable, str(NORMALIZER_SCRIPT), str(dup_file), "--validate-bundle"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, (
            f"FCN-F01-DUPKEYS-05 ({label}): chave duplicada contraditória deveria falhar."
        )
        assert "FAIL_CLOSED:" in proc.stderr
        assert "duplicada" in proc.stderr
        with pytest.raises(normalizer.FlightConfigValidationError, match="FAIL_CLOSED:"):
            normalizer._parse_strict_json_bundle(dup_json)

    # Chave duplicada via stdin em modes.arm.range_start
    dup_arm_json = base_json.replace(
        '"range_start": 1700',
        '"range_start": 900,\n        "range_start": 1700',
        1,
    )
    dup_stdin_proc = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), "-", "--validate-bundle"],
        cwd=ROOT,
        input=dup_arm_json,
        capture_output=True,
        text=True,
        check=False,
    )
    assert dup_stdin_proc.returncode != 0, "Chave range_start duplicada deve falhar via stdin."
    assert "FAIL_CLOSED:" in dup_stdin_proc.stderr
    assert "duplicada" in dup_stdin_proc.stderr

    # FCN-F01-NFD-06: string fora de Unicode NFC em firmware.board (literal UTF-8 e escape \uXXXX)
    nfd_board = unicodedata.normalize("NFD", "STM32F405-é")
    assert not unicodedata.is_normalized("NFC", nfd_board)

    nfd_bundle = copy.deepcopy(valid_bundle)
    nfd_bundle["flight_controller"]["firmware"]["board"] = nfd_board

    nfd_literal_json = json.dumps(nfd_bundle, indent=2, ensure_ascii=False)
    nfd_literal_file = tmp_path / "nfd_board_literal.json"
    nfd_literal_file.write_text(nfd_literal_json, encoding="utf-8")

    proc_nfd_literal = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), str(nfd_literal_file), "--validate-bundle"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_nfd_literal.returncode != 0, (
        "FCN-F01-NFD-06: firmware.board em NFD literal deveria falhar."
    )
    assert "FAIL_CLOSED:" in proc_nfd_literal.stderr
    assert "NFC" in proc_nfd_literal.stderr

    # Escape JSON \u0065\u0301 também decodifica para NFD e deve falhar
    nfd_escaped_json = json.dumps(nfd_bundle, indent=2, ensure_ascii=True)
    proc_nfd_escaped = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), "-", "--validate-bundle"],
        cwd=ROOT,
        input=nfd_escaped_json,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_nfd_escaped.returncode != 0, (
        "FCN-F01-NFD-06: firmware.board em NFD escapado (\\uXXXX) deveria falhar."
    )
    assert "FAIL_CLOSED:" in proc_nfd_escaped.stderr
    assert "NFC" in proc_nfd_escaped.stderr

    # Chave JSON fora de NFC via CLI (escapada) e diretamente no parser F0.1
    nfd_escaped_key_json = base_json.replace('"board":', '"board_e\\u0301":', 1)
    nfd_key_proc = subprocess.run(
        [sys.executable, str(NORMALIZER_SCRIPT), "-", "--validate-bundle"],
        cwd=ROOT,
        input=nfd_escaped_key_json,
        capture_output=True,
        text=True,
        check=False,
    )
    assert nfd_key_proc.returncode != 0, "Chave JSON NFD escapada deve falhar fechado."
    assert "FAIL_CLOSED:" in nfd_key_proc.stderr
    assert "NFC" in nfd_key_proc.stderr

    nfd_key = unicodedata.normalize("NFD", "chave_é")
    nfd_key_json = json.dumps({nfd_key: "valor"}, ensure_ascii=False)
    with pytest.raises(normalizer.FlightConfigValidationError, match="FAIL_CLOSED:"):
        normalizer._parse_strict_json_bundle(nfd_key_json)

    # Bypass float .0 via CLI --validate-bundle (always-armed, invertida, inalcançável e faixa invertida)
    float_bypass_cases: list[tuple[str, dict[str, Any]]] = []

    always_armed_f = copy.deepcopy(valid_bundle)
    always_armed_f["flight_controller"]["modes"]["arm"]["range_start"] = 900.0
    always_armed_f["flight_controller"]["modes"]["arm"]["range_end"] = 2100
    float_bypass_cases.append(("always_armed_float", always_armed_f))

    inverted_switch_f = copy.deepcopy(valid_bundle)
    inverted_switch_f["flight_controller"]["modes"]["arm"]["range_start"] = 900.0
    inverted_switch_f["flight_controller"]["modes"]["arm"]["range_end"] = 1300.0
    float_bypass_cases.append(("inverted_switch_float", inverted_switch_f))

    unreachable_f = copy.deepcopy(valid_bundle)
    unreachable_f["flight_controller"]["modes"]["arm"]["range_start"] = 1800.0
    unreachable_f["flight_controller"]["modes"]["arm"]["range_end"] = 2100.0
    unreachable_f["radio"]["arm_switch"]["armed_us"] = 1700.0
    float_bypass_cases.append(("unreachable_armed_float", unreachable_f))

    inverted_additional_f = copy.deepcopy(valid_bundle)
    inverted_additional_f["flight_controller"]["modes"]["additional_modes"][0]["range_start"] = (
        2000.0
    )
    inverted_additional_f["flight_controller"]["modes"]["additional_modes"][0]["range_end"] = 1000.0
    float_bypass_cases.append(("inverted_additional_mode_float", inverted_additional_f))

    for case_name, payload in float_bypass_cases:
        proc = subprocess.run(
            [sys.executable, str(NORMALIZER_SCRIPT), "-", "--validate-bundle"],
            cwd=ROOT,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, f"[{case_name}] bypass float .0 deveria falhar na CLI."
        assert "FAIL_CLOSED:" in proc.stderr, f"[{case_name}] stderr sem FAIL_CLOSED: {proc.stderr}"
        assert "integer" in proc.stderr, (
            f"[{case_name}] esperado erro de tipo integer: {proc.stderr}"
        )


def test_rejects_arm_inverted_dir_and_isolated_fc_always_armed_range() -> None:
    """Rejeita dir != 0 na diretiva aux de ARM e faixa always-armed [1000, 2000] em FC_PROFILE_SCHEMA."""
    # 1. dir=1 na diretiva aux de ARM deve falhar fail-closed na normalização
    diff_dir1 = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "aux 0 0 0 1700 2100 0 0",
        "aux 0 0 0 1700 2100 1 0",
    )
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="dir=1"):
        normalizer.normalize_diff_all(diff_dir1)

    # 2. Last-write-wins: sobrescrever slot 0 de ARM de dir=0 para dir=1 deve falhar
    diff_lww_to_dir1 = f"{VALID_BETAFLIGHT_DIFF_ALL.rstrip()}\naux 0 0 0 1700 2100 1 0\n"
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="FAIL_CLOSED:"):
        normalizer.normalize_diff_all(diff_lww_to_dir1)

    # 3. Last-write-wins: sobrescrever slot 0 de dir=1 para dir=0 restaura perfil válido
    diff_lww_fixed = f"{diff_dir1.rstrip()}\naux 0 0 0 1700 2100 0 0\n"
    fixed_profile = normalizer.normalize_diff_all(diff_lww_fixed)
    assert normalizer.validate_profile(fixed_profile, normalizer.FC_PROFILE_SCHEMA) == []

    # 4. Faixa ARM cobrindo [1000, 2000] ou sem margem desarmada (start >= 1300 ou end <= 1700)
    #    deve falhar no FC_PROFILE_SCHEMA isolado (diff all e manual_json)
    for start, end in (
        (900, 2100),
        (1000, 2000),
        (900, 2000),
        (1000, 2100),
        (1100, 1900),
        (1200, 1800),
        (1299, 1701),
    ):
        diff_always_armed = VALID_BETAFLIGHT_DIFF_ALL.replace(
            "aux 0 0 0 1700 2100 0 0",
            f"aux 0 0 0 {start} {end} 0 0",
        )
        fc_profile = normalizer.normalize_diff_all(diff_always_armed)
        errors = normalizer.validate_profile(fc_profile, normalizer.FC_PROFILE_SCHEMA)
        assert errors, f"Faixa always-armed [{start}, {end}] deveria falhar em FC_PROFILE_SCHEMA."
        assert any("always-armed" in err for err in errors)
        with pytest.raises(normalizer.FlightConfigValidationError, match="FAIL_CLOSED:"):
            normalizer.validate_or_raise(fc_profile, normalizer.FC_PROFILE_SCHEMA)

    # 5. Controles de fronteira com margem desarmada válida (start >= 1300 ou end <= 1700) passam
    for start, end in ((1300, 2100), (900, 1700)):
        diff_valid_margin = VALID_BETAFLIGHT_DIFF_ALL.replace(
            "aux 0 0 0 1700 2100 0 0",
            f"aux 0 0 0 {start} {end} 0 0",
        )
        fc_profile = normalizer.normalize_diff_all(diff_valid_margin)
        assert normalizer.validate_profile(fc_profile, normalizer.FC_PROFILE_SCHEMA) == []


@pytest.mark.parametrize(
    ("start", "end"),
    [
        (900, 1999),
        (1001, 2100),
        (1100, 1800),
        (1299, 1701),
    ],
)
def test_rejects_arm_range_without_disarmed_margin_in_parity_with_fpv_gate(
    start: int, end: int
) -> None:
    """Rejeita faixas ARM que violam `start >= 1300 or end <= 1700` em FC_PROFILE_SCHEMA."""
    diff_no_margin = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "aux 0 0 0 1700 2100 0 0",
        f"aux 0 0 0 {start} {end} 0 0",
    )
    fc_profile = normalizer.normalize_diff_all(diff_no_margin)
    errors = normalizer.validate_profile(fc_profile, normalizer.FC_PROFILE_SCHEMA)
    assert errors, f"Faixa ARM [{start}, {end}] sem margem desarmada deveria falhar."
    assert any("margem desarmada" in err and "always-armed" in err for err in errors)
    with pytest.raises(normalizer.FlightConfigValidationError, match="FAIL_CLOSED:"):
        normalizer.validate_or_raise(fc_profile, normalizer.FC_PROFILE_SCHEMA)


@pytest.mark.parametrize(
    ("start", "end"),
    [
        (1300, 2100),
        (900, 1700),
        (1700, 2100),
    ],
)
def test_accepts_arm_range_on_valid_disarmed_margin_boundaries(start: int, end: int) -> None:
    """Aceita faixas ARM que preservam `start >= 1300 or end <= 1700` no perfil FC isolado."""
    diff_valid_margin = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "aux 0 0 0 1700 2100 0 0",
        f"aux 0 0 0 {start} {end} 0 0",
    )
    fc_profile = normalizer.normalize_diff_all(diff_valid_margin)
    assert normalizer.validate_profile(fc_profile, normalizer.FC_PROFILE_SCHEMA) == []


def test_parity_vectors_pin_cd805df_and_exact_arkhe_fpv_gate_rule_ids() -> None:
    """Verifica pinagem em arkhe-fpv-gate@cd805df e rule_ids exatos emitidos por betaflight_elrs.rs."""
    bundle = json.loads(PARITY_VECTORS_PATH.read_text(encoding="utf-8"))
    assert (
        bundle["canonical_authority"]["pinned_commit"] == "cd805df053dc9a5b1576838542b06705cb620407"
    )

    by_id = {vec["id"]: vec for vec in bundle["diff_all_vectors"]}
    expected_rules = {
        "bf_bypass_aux_arm_inverted_dir1": "BF_AUX_ARM_INVERTED_LOGIC",
        "bf_bypass_aux_arm_always_armed_900_2100": "BF_AUX_ARM_ALWAYS_ARMED",
        "bf_bypass_aux_arm_always_armed_1000_2000": "BF_AUX_ARM_ALWAYS_ARMED",
        "bf_bypass_aux_arm_no_margin_900_1999": "BF_AUX_ARM_ALWAYS_ARMED",
        "bf_bypass_aux_arm_no_margin_1001_2100": "BF_AUX_ARM_ALWAYS_ARMED",
        "bf_bypass_aux_arm_no_margin_1100_1800": "BF_AUX_ARM_ALWAYS_ARMED",
        "bf_bypass_aux_arm_missing_disarmed_margin_1100_1900": "BF_AUX_ARM_ALWAYS_ARMED",
        "bf_bypass_aux_arm_multiple_slots_same_aux1": "BF_AUX_ARM_MULTIPLE_SLOTS",
        "bf_bypass_aux_arm_secondary_channel_aux2": "BF_AUX_ARM_MULTIPLE_SLOTS",
        "bf_bypass_vbat_min_cell_voltage_too_low": "BF_VBAT_CELL_LIMITS",
        "bf_bypass_vbat_warning_cell_voltage_too_low": "BF_VBAT_CELL_LIMITS",
        "bf_bypass_vbat_warning_below_min": "BF_VBAT_CELL_LIMITS",
        "vbat_sub_100_centivolts": "BF_VBAT_CELL_LIMITS",
        "vbat_single_digit_min_3": "BF_VBAT_CELL_LIMITS",
        "missing_feature_rx_serial": "BF_FEATURE_RX_SERIAL",
        "missing_angle_mode": "BF_AUX_ANGLE_MODE",
        "aux_out_of_bounds_angle_overwrite": "BF_AUX_ANGLE_MODE",
    }
    for vec_id, expected_rule in expected_rules.items():
        assert vec_id in by_id, f"Vetor obrigatório ausente: {vec_id}"
        assert by_id[vec_id]["arkhe_fpv_gate_rule"] == expected_rule, (
            f"[{vec_id}] esperado rule_id={expected_rule!r}, "
            f"obtido={by_id[vec_id].get('arkhe_fpv_gate_rule')!r}"
        )


def test_parity_vectors_closed_rule_catalog_and_schema_reject_unknown_rules() -> None:
    """Valida o conjunto fechado `canonical_rule_ids` e rejeição fail-closed de regras desconhecidas."""
    schema_path = SCHEMAS_DIR / normalizer.PARITY_VECTORS_SCHEMA
    assert schema_path.is_file(), f"Schema de vetores de paridade ausente: {schema_path}"

    vectors_doc = json.loads(PARITY_VECTORS_PATH.read_text(encoding="utf-8"))
    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))

    # 1. Documento canônico atual passa integralmente no schema fechado e no verificador de catálogo
    assert parity_verifier.validate_parity_vectors_document(vectors_doc, schema_doc) == []

    canonical_rules = vectors_doc["canonical_rule_ids"]
    assert canonical_rules == sorted(set(canonical_rules))
    assert "BF_AUX_ARM_INVERTED_LOGIC" in canonical_rules
    assert "BF_AUX_ARM_ALWAYS_ARMED" in canonical_rules
    assert "BF_AUX_ARM_MULTIPLE_SLOTS" in canonical_rules
    assert "BF_VBAT_CELL_LIMITS" in canonical_rules

    # 2. Todo vetor que referencia `arkhe_fpv_gate_rule` pertence ao conjunto fechado
    canonical_rule_set = set(canonical_rules)
    referenced_rules: set[str] = set()
    for section in ("diff_all_vectors", "radio_profile_vectors", "bundle_vectors"):
        for vec in vectors_doc[section]:
            if "arkhe_fpv_gate_rule" in vec:
                rule_id = vec["arkhe_fpv_gate_rule"]
                assert rule_id in canonical_rule_set, (
                    f"[{section}:{vec['id']}] rule_id `{rule_id}` fora do catálogo fechado."
                )
                referenced_rules.add(rule_id)
    assert referenced_rules, "Esperado ao menos um vetor referenciando `arkhe_fpv_gate_rule`."

    # 3. Mutação negativa: regra inexistente/legada no vetor deve ser rejeitada pelo schema e verificador
    for bad_rule in ("BF_VBAT_MIN_CELL_VOLTAGE", "BF_VBAT_WARNING_CELL_VOLTAGE", "BF_UNKNOWN_RULE"):
        mutated = copy.deepcopy(vectors_doc)
        mutated["diff_all_vectors"][1]["arkhe_fpv_gate_rule"] = bad_rule
        schema_errors = list(Draft202012Validator(schema_doc).iter_errors(mutated))
        assert schema_errors, f"Schema deveria rejeitar `arkhe_fpv_gate_rule={bad_rule!r}`."
        verifier_errors = parity_verifier.validate_parity_vectors_document(mutated, schema_doc)
        assert verifier_errors, f"Verificador deveria rejeitar `arkhe_fpv_gate_rule={bad_rule!r}`."

    # 4. Mutação negativa: regra desconhecida inserida em `canonical_rule_ids` deve ser rejeitada
    mutated_catalog = copy.deepcopy(vectors_doc)
    mutated_catalog["canonical_rule_ids"].append("BF_INVENTED_RULE")
    assert list(Draft202012Validator(schema_doc).iter_errors(mutated_catalog)), (
        "Schema fechado deve rejeitar regra desconhecida em `canonical_rule_ids`."
    )
    assert parity_verifier.validate_parity_vectors_document(mutated_catalog, schema_doc)


@pytest.mark.parametrize(
    ("case_id", "raw_payload"),
    [
        ("duplicate_key", '{"a": 1, "a": 2}'),
        ("duplicate_nfc_key", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
        ("non_finite_nan", '{"a": NaN}'),
        ("non_finite_infinity", '{"a": Infinity}'),
        ("non_finite_neg_infinity", '{"a": -Infinity}'),
        ("non_object_root", "[1, 2, 3]"),
    ],
)
def test_verify_fpv_gate_parity_load_json_rejects_non_strict_json_fail_closed(
    tmp_path: Path,
    case_id: str,
    raw_payload: str,
) -> None:
    """Garante que `_load_json` rejeita fail-closed chaves duplicadas e literais não finitos (AACA/F0.1)."""
    malformed_path = tmp_path / f"{case_id}.json"
    malformed_path.write_text(raw_payload, encoding="utf-8")

    with pytest.raises(parity_verifier.ParityVerificationError, match="FAIL_CLOSED:"):
        parity_verifier._load_json(malformed_path)


@pytest.mark.parametrize(
    ("case_id", "raw_stdout"),
    [
        ("duplicate_key", '{"passed": true, "passed": false, "failed_rule_ids": []}'),
        ("duplicate_nested_key", '{"passed": true, "meta": {"a": 1, "a": 2}}'),
        ("non_finite_nan", '{"passed": true, "score": NaN, "failed_rule_ids": []}'),
        ("non_finite_infinity", '{"passed": true, "score": Infinity, "failed_rule_ids": []}'),
        ("non_finite_neg_infinity", '{"passed": true, "score": -Infinity, "failed_rule_ids": []}'),
    ],
)
def test_verify_fpv_gate_parity_stdout_parser_rejects_non_strict_json_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case_id: str,
    raw_stdout: str,
) -> None:
    """Garante que o parser do stdout de `arkhe-fpv-gate` rejeita fail-closed chaves duplicadas e NaN/Infinity."""
    with pytest.raises(parity_verifier.ParityVerificationError, match="FAIL_CLOSED:"):
        parity_verifier._parse_gate_stdout_json(raw_stdout, context=case_id)

    fake_binary = tmp_path / "arkhe-fpv-gate"
    fake_binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    minimal_vectors_valid = {
        "base_valid_diff_all": VALID_BETAFLIGHT_DIFF_ALL,
        "diff_all_vectors": [{"id": "valid_vec", "expected": "valid"}],
        "radio_profile_vectors": [],
    }
    monkeypatch.setattr(
        parity_verifier,
        "_invoke_arkhe_fpv_gate",
        lambda _bin, _diff, _radio: subprocess.CompletedProcess(
            args=[str(fake_binary)],
            returncode=0,
            stdout=raw_stdout,
            stderr="",
        ),
    )
    with pytest.raises(parity_verifier.ParityVerificationError, match="FAIL_CLOSED:"):
        parity_verifier.run_differential_binary_audit(minimal_vectors_valid, fake_binary)

    minimal_vectors_rule = {
        "base_valid_diff_all": VALID_BETAFLIGHT_DIFF_ALL,
        "diff_all_vectors": [],
        "radio_profile_vectors": [
            {
                "id": "radio_mismatch",
                "elrs_tx_version": "3.4.3",
                "elrs_rx_version": "2.5.1",
                "expected": "schema_error",
                "arkhe_fpv_gate_rule": "ELRS_MAJOR_VERSION_MISMATCH",
            }
        ],
    }
    monkeypatch.setattr(
        parity_verifier,
        "_invoke_arkhe_fpv_gate",
        lambda _bin, _diff, _radio: subprocess.CompletedProcess(
            args=[str(fake_binary)],
            returncode=2,
            stdout=raw_stdout,
            stderr="",
        ),
    )
    with pytest.raises(parity_verifier.ParityVerificationError, match="FAIL_CLOSED:"):
        parity_verifier.run_differential_binary_audit(minimal_vectors_rule, fake_binary)


def test_betaflight_parity_strict_centivolts_rx_serial_angle_and_aux_bounds() -> None:
    """Trava paridade estrita com arkhe-fpv-gate para VBAT, RX_SERIAL, ANGLE e faixas aux."""
    # 1. Centivolts < 100 não podem ser reescalados (33 -> 0.33 V, 3 -> 0.03 V, 35 -> 0.35 V)
    for field_key, raw_val, expected_v, err_path in (
        ("vbat_min_cell_voltage", "33", 0.33, "battery.min_cell_voltage"),
        ("vbat_min_cell_voltage", "3", 0.03, "battery.min_cell_voltage"),
        ("vbat_warning_cell_voltage", "35", 0.35, "battery.warning_cell_voltage"),
    ):
        diff_vbat = f"{VALID_BETAFLIGHT_DIFF_ALL.rstrip()}\nset {field_key} = {raw_val}\n"
        profile = normalizer.normalize_diff_all(diff_vbat)
        prop_name = (
            "min_cell_voltage" if field_key == "vbat_min_cell_voltage" else "warning_cell_voltage"
        )
        assert profile["battery"][prop_name] == expected_v
        errors = normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA)
        assert errors, f"{field_key}={raw_val} deveria falhar fechado no schema."
        assert any(err_path in err for err in errors)

    # 2. Ausência de `feature RX_SERIAL` no Betaflight deve falhar fechado na normalização
    diff_without_rx_serial = "\n".join(
        line
        for line in VALID_BETAFLIGHT_DIFF_ALL.splitlines()
        if line.strip() != "feature RX_SERIAL"
    )
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="RX_SERIAL"):
        normalizer.normalize_diff_all(diff_without_rx_serial)

    # 3. `aux` fora de [900, 2100] (diferente do sentinel 900 900) não é silenciado e falha no schema
    for aux_line, expected_field in (
        ("aux 1 1 1 1300 2200 0 0", "range_end"),
        ("aux 1 1 1 800 1700 0 0", "range_start"),
        ("aux 3 13 2 1700 2200 0 0", "range_end"),
    ):
        diff_oob = f"{VALID_BETAFLIGHT_DIFF_ALL.rstrip()}\n{aux_line}\n"
        oob_profile = normalizer.normalize_diff_all(diff_oob)
        oob_errors = normalizer.validate_profile(oob_profile, normalizer.FC_PROFILE_SCHEMA)
        assert oob_errors, f"Diretiva `{aux_line}` fora de [900, 2100] não pode ser silenciada."
        assert any(expected_field in err for err in oob_errors)

    # 4. Modo ANGLE ausente em betaflight_diff_all (mesmo com outro modo ativo) falha fechado
    diff_only_beeper = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "aux 1 1 1 1300 1700 0 0",
        "aux 1 13 1 1300 1700 0 0",
    )
    beeper_profile = normalizer.normalize_diff_all(diff_only_beeper)
    beeper_errors = normalizer.validate_profile(beeper_profile, normalizer.FC_PROFILE_SCHEMA)
    assert beeper_errors, "betaflight_diff_all sem modo ANGLE deve falhar fechado."
    assert any("modes.additional_modes" in err for err in beeper_errors)


def test_fpv_gate_parity_diff_all_vectors() -> None:
    """Valida todos os `diff_all_vectors` pinados, incluindo os 4 desvios de paridade corrigidos."""
    bundle = json.loads(PARITY_VECTORS_PATH.read_text(encoding="utf-8"))
    base_diff = bundle["base_valid_diff_all"]
    diff_vectors = bundle["diff_all_vectors"]
    by_id = {vec["id"]: vec for vec in diff_vectors}

    # Garante presença obrigatória dos 4 novos vetores negativos de paridade no contrato pinado
    required_negative_vectors = {
        "bf_bypass_vbat_min_cell_voltage_decivolts_33": ("schema_error", "BF_VBAT_CELL_LIMITS"),
        "bf_bypass_vbat_min_cell_voltage_raw_volts_3": ("schema_error", "BF_VBAT_CELL_LIMITS"),
        "bf_bypass_feature_rx_serial_disabled": ("parse_error", "BF_FEATURE_RX_SERIAL"),
        "bf_bypass_aux_angle_out_of_pwm_bounds": ("schema_error", "BF_AUX_ANGLE_MODE"),
    }
    for vec_id, (expected_kind, expected_rule) in required_negative_vectors.items():
        assert vec_id in by_id, f"Vetor negativo obrigatório ausente: {vec_id}"
        assert by_id[vec_id]["expected"] == expected_kind
        assert by_id[vec_id]["arkhe_fpv_gate_rule"] == expected_rule

    for vec in diff_vectors:
        vec_id = vec["id"]
        raw_diff = base_diff
        if "remove_lines" in vec:
            to_remove = {line.strip() for line in vec["remove_lines"]}
            lines = raw_diff.splitlines()
            filtered = [line for line in lines if line.strip() not in to_remove]
            assert len(filtered) < len(lines), (
                f"[{vec_id}] remove_lines não encontrou linhas alvo em base_valid_diff_all: "
                f"{vec['remove_lines']}"
            )
            raw_diff = "\n".join(filtered) + "\n"
        if "prefix" in vec:
            raw_diff = vec["prefix"] + raw_diff
        if "append_lines" in vec:
            raw_diff = raw_diff.rstrip("\n") + "\n" + "\n".join(vec["append_lines"]) + "\n"

        expected = vec["expected"]
        if expected == "parse_error":
            with pytest.raises(normalizer.FlightConfigNormalizationError, match="FAIL_CLOSED:"):
                normalizer.normalize_diff_all(raw_diff, require_rust_gate=False)
        elif expected == "schema_error":
            profile = normalizer.normalize_diff_all(raw_diff, require_rust_gate=False)
            errors = normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA)
            assert errors, f"[{vec_id}] esperado erro fail-closed, obtido errors=[]."
            needle = vec.get("expected_error_substring")
            if needle:
                assert any(needle in err for err in errors), (
                    f"[{vec_id}] esperado erro contendo {needle!r}, obtido: {errors}"
                )
        elif expected == "valid":
            profile = normalizer.normalize_diff_all(raw_diff, require_rust_gate=False)
            assert normalizer.validate_profile(profile, normalizer.FC_PROFILE_SCHEMA) == []
        else:
            pytest.fail(f"[{vec_id}] resultado esperado desconhecido: {expected!r}")

    # Rede de segurança adicional: ausência completa de `feature RX_SERIAL` em Betaflight falha fechado
    diff_without_rx_serial_feature = "\n".join(
        line
        for line in VALID_BETAFLIGHT_DIFF_ALL.splitlines()
        if line.strip() != "feature RX_SERIAL"
    )
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="BF_FEATURE_RX_SERIAL"):
        normalizer.normalize_diff_all(diff_without_rx_serial_feature, require_rust_gate=False)

    # Rede de segurança adicional: `dir=2` na diretiva `aux` falha fechado em paridade com betaflight_elrs.rs
    diff_invalid_aux_dir = VALID_BETAFLIGHT_DIFF_ALL.rstrip() + "\naux 1 1 1 1300 1700 2 0\n"
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="BF_PARSE_ERROR"):
        normalizer.normalize_diff_all(diff_invalid_aux_dir, require_rust_gate=False)

    # Se o binário `arkhe-fpv-gate` estiver disponível no ambiente, valida auditoria diferencial real
    real_gate_bin = normalizer.discover_arkhe_fpv_gate_bin()
    if real_gate_bin is not None:
        diff_errors = parity_verifier.run_differential_binary_audit(bundle, real_gate_bin)
        assert diff_errors == [], (
            f"Drift diferencial detectado contra {real_gate_bin}: {diff_errors}"
        )


def test_normalizer_delegates_to_arkhe_fpv_gate_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida delegação segura a `arkhe-fpv-gate` e bloqueio fail-closed sob `ARKHE_FPV_REQUIRE_RUST_GATE=1`."""
    missing_bin = tmp_path / "missing-arkhe-fpv-gate"

    # 1. Ausência do binário sob `ARKHE_FPV_REQUIRE_RUST_GATE=1` deve falhar fechado na API Python
    monkeypatch.setenv(normalizer.ENV_REQUIRE_RUST_GATE, "1")
    monkeypatch.setenv(normalizer.ENV_FPV_GATE_BIN, str(missing_bin))
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="FAIL_CLOSED:"):
        normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)

    # 2. Ausência do binário sob `--require-rust-gate` deve falhar fechado na CLI
    safe_file = tmp_path / "safe_bf.txt"
    safe_file.write_text(VALID_BETAFLIGHT_DIFF_ALL, encoding="utf-8")
    cli_missing = subprocess.run(
        [
            sys.executable,
            str(NORMALIZER_SCRIPT),
            str(safe_file),
            "--require-rust-gate",
            "--arkhe-fpv-gate-bin",
            str(missing_bin),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_missing.returncode != 0
    assert "FAIL_CLOSED:" in cli_missing.stderr

    # 3. Valor inválido em `ARKHE_FPV_REQUIRE_RUST_GATE` deve falhar fechado
    monkeypatch.setenv(normalizer.ENV_REQUIRE_RUST_GATE, "maybe")
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="FAIL_CLOSED:"):
        normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)

    # 4. Delegação via subprocesso seguro (`shell=False`, timeout explícito) com stub controlado
    fake_bin = tmp_path / "fake-arkhe-fpv-gate"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    monkeypatch.setenv(normalizer.ENV_REQUIRE_RUST_GATE, "1")
    monkeypatch.setenv(normalizer.ENV_FPV_GATE_BIN, str(fake_bin))

    valid_parse_json = json.dumps(
        {
            "features_enabled": ["RX_SERIAL"],
            "features_disabled": [],
            "serial_ports": [
                {
                    "uart_id": 0,
                    "function_mask": 64,
                    "msp_baud": 115200,
                    "gps_baud": 57600,
                    "telemetry_baud": 0,
                    "blackbox_baud": 115200,
                }
            ],
            "channel_map": "AETR1234",
            "aux_rules": [
                {
                    "slot_index": 0,
                    "mode_id": 0,
                    "aux_channel": 0,
                    "range_start": 1700,
                    "range_end": 2100,
                    "dir": 0,
                }
            ],
            "settings": {
                "serialrx_provider": "CRSF",
                "motor_pwm_protocol": "DSHOT600",
                "failsafe_procedure": "DROP",
                "vbat_min_cell_voltage": "330",
                "vbat_warning_cell_voltage": "350",
            },
            "props_off_failsafe_marker": False,
        }
    )
    valid_audit_json = json.dumps({"passed": True, "failed_rule_ids": []})

    recorded_calls: list[tuple[list[str], dict[str, Any]]] = []

    def _fake_run_ok(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded_calls.append((cmd, kwargs))
        assert kwargs.get("shell") is False
        assert kwargs.get("timeout") == 7.5
        if "--parse-diff-only" in cmd:
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout=valid_parse_json, stderr=""
            )
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout=valid_audit_json, stderr=""
        )

    monkeypatch.setattr(normalizer.subprocess, "run", _fake_run_ok)
    delegated_profile = normalizer.normalize_diff_all(
        VALID_BETAFLIGHT_DIFF_ALL,
        rust_gate_timeout_s=7.5,
    )
    assert delegated_profile["firmware"]["family"] == "Betaflight"
    assert len(recorded_calls) == 2
    assert "--parse-diff-only" in recorded_calls[0][0]
    assert "audit-flight" in recorded_calls[1][0]
    assert "--radio" in recorded_calls[1][0]

    # iNav não deve invocar o binário Betaflight `arkhe-fpv-gate`
    recorded_calls.clear()
    inav_profile = normalizer.normalize_diff_all(VALID_INAV_DIFF_ALL)
    assert inav_profile["firmware"]["family"] == "iNav"
    assert recorded_calls == []

    # 5. Falha fechada em reprovação normativa (`rc=2`) do `arkhe-fpv-gate audit-flight`
    def _fake_run_reject(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "--parse-diff-only" in cmd:
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout=valid_parse_json, stderr=""
            )
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=2,
            stdout=json.dumps({"passed": False, "failed_rule_ids": ["BF_AUX_ANGLE_MODE"]}),
            stderr="",
        )

    monkeypatch.setattr(normalizer.subprocess, "run", _fake_run_reject)
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="BF_AUX_ANGLE_MODE"):
        normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)

    # 6. Falha fechada em divergência semântica entre Rust `--parse-diff-only` e projetor Python
    divergent_parse_json = valid_parse_json.replace('"DSHOT600"', '"DSHOT300"')

    def _fake_run_divergent(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout=divergent_parse_json, stderr=""
        )

    monkeypatch.setattr(normalizer.subprocess, "run", _fake_run_divergent)
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="divergência semântica"):
        normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)

    # 7. Falha fechada em timeout explícito do subprocesso
    def _fake_run_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"])

    monkeypatch.setattr(normalizer.subprocess, "run", _fake_run_timeout)
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="timeout"):
        normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL, rust_gate_timeout_s=1.0)

    # 8. Falha fechada em JSON não estrito (chaves duplicadas) retornado pelo subprocesso
    def _fake_run_dup_json(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout='{"passed": true, "passed": false}',
            stderr="",
        )

    monkeypatch.setattr(normalizer.subprocess, "run", _fake_run_dup_json)
    with pytest.raises(normalizer.FlightConfigNormalizationError, match="FAIL_CLOSED:"):
        normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)

    # 9. Integração real fim-a-fim via CLI quando o binário compilado `arkhe-fpv-gate` existe
    monkeypatch.undo()
    real_gate_bin = normalizer.discover_arkhe_fpv_gate_bin()
    if real_gate_bin is not None:
        cli_ok = subprocess.run(
            [
                sys.executable,
                str(NORMALIZER_SCRIPT),
                str(safe_file),
                "--validate",
                "--require-rust-gate",
                "--arkhe-fpv-gate-bin",
                str(real_gate_bin),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert cli_ok.returncode == 0, cli_ok.stderr
        parsed_cli = json.loads(cli_ok.stdout)
        assert parsed_cli["failsafe"]["procedure"] == "DROP"

        # Sem ANGLE mode, Python puro sem --validate aceitaria, mas `arkhe-fpv-gate` em modo estrito bloqueia
        no_angle_file = tmp_path / "no_angle_bf.txt"
        no_angle_file.write_text(
            VALID_BETAFLIGHT_DIFF_ALL.rstrip() + "\naux 1 1 1 900 900 0 0\n",
            encoding="utf-8",
        )
        cli_blocked = subprocess.run(
            [
                sys.executable,
                str(NORMALIZER_SCRIPT),
                str(no_angle_file),
                "--require-rust-gate",
                "--arkhe-fpv-gate-bin",
                str(real_gate_bin),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert cli_blocked.returncode != 0
        assert "FAIL_CLOSED:" in cli_blocked.stderr
        assert "BF_AUX_ANGLE_MODE" in cli_blocked.stderr


def test_betaflight_requires_dshot600_and_angle_while_inav_retains_dshot_enum() -> None:
    """Betaflight exige DSHOT600 + ANGLE em qualquer source_format; iNav preserva enum DShot."""
    # 1. Betaflight diff all: aceita apenas DSHOT600 e rejeita DSHOT150/300/1200
    bf_valid = normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)
    assert normalizer.validate_profile(bf_valid, normalizer.FC_PROFILE_SCHEMA) == []

    for disallowed_dshot in ("DSHOT150", "DSHOT300", "DSHOT1200"):
        diff_other = VALID_BETAFLIGHT_DIFF_ALL.replace(
            "set motor_pwm_protocol = DSHOT600",
            f"set motor_pwm_protocol = {disallowed_dshot}",
        )
        bf_other = normalizer.normalize_diff_all(diff_other)
        errors = normalizer.validate_profile(bf_other, normalizer.FC_PROFILE_SCHEMA)
        assert errors, f"Betaflight com `{disallowed_dshot}` deve ser rejeitado fail-closed."
        assert any("motor_protocol" in err for err in errors)

    # 2. Betaflight manual_json e source_format omitido: exigem DSHOT600 e modo ANGLE
    for source_fmt in ("manual_json", "diff_all", None):
        bf_manual = copy.deepcopy(bf_valid)
        if source_fmt is None:
            bf_manual.pop("source_format", None)
        else:
            bf_manual["source_format"] = source_fmt
        assert normalizer.validate_profile(bf_manual, normalizer.FC_PROFILE_SCHEMA) == []

        # Sem additional_modes (sem ANGLE) deve falhar independentemente de source_format
        bf_no_angle = copy.deepcopy(bf_manual)
        bf_no_angle["modes"].pop("additional_modes", None)
        no_angle_errors = normalizer.validate_profile(bf_no_angle, normalizer.FC_PROFILE_SCHEMA)
        assert no_angle_errors, (
            f"Betaflight com source_format={source_fmt!r} sem ANGLE deve falhar fechado."
        )
        assert any("modes" in err for err in no_angle_errors)

        # Com additional_modes contendo apenas BEEPER (sem ANGLE) também deve falhar
        bf_beeper_only = copy.deepcopy(bf_manual)
        bf_beeper_only["modes"]["additional_modes"] = [
            {
                "mode_name": "BEEPER",
                "aux_channel": "AUX3",
                "range_start": 1700,
                "range_end": 2100,
            }
        ]
        beeper_errors = normalizer.validate_profile(bf_beeper_only, normalizer.FC_PROFILE_SCHEMA)
        assert beeper_errors, (
            f"Betaflight com source_format={source_fmt!r} sem modo ANGLE deve falhar fechado."
        )
        assert any("modes.additional_modes" in err for err in beeper_errors)

        # DSHOT300 em manual_json / diff_all / omitido também deve falhar em Betaflight
        bf_dshot300 = copy.deepcopy(bf_manual)
        bf_dshot300["motor_protocol"] = "DSHOT300"
        dshot300_errors = normalizer.validate_profile(bf_dshot300, normalizer.FC_PROFILE_SCHEMA)
        assert dshot300_errors, (
            f"Betaflight com source_format={source_fmt!r} e DSHOT300 deve falhar fechado."
        )
        assert any("motor_protocol" in err for err in dshot300_errors)

    # 3. iNav preserva compatibilidade com todo o enum DShot (DSHOT150/300/600/1200) sem exigir ANGLE
    inav_base = normalizer.normalize_diff_all(VALID_INAV_DIFF_ALL)
    assert normalizer.validate_profile(inav_base, normalizer.FC_PROFILE_SCHEMA) == []

    for inav_dshot in ("DSHOT150", "DSHOT300", "DSHOT600", "DSHOT1200"):
        inav_profile = copy.deepcopy(inav_base)
        inav_profile["source_format"] = "manual_json"
        inav_profile["motor_protocol"] = inav_dshot
        inav_profile["modes"].pop("additional_modes", None)
        assert normalizer.validate_profile(inav_profile, normalizer.FC_PROFILE_SCHEMA) == [], (
            f"iNav deve preservar compatibilidade com `{inav_dshot}` sem exigir modo ANGLE."
        )

    # Protocolo legado fora do enum DShot continua rejeitado em iNav
    inav_pwm = copy.deepcopy(inav_base)
    inav_pwm["motor_protocol"] = "PWM"
    assert normalizer.validate_profile(inav_pwm, normalizer.FC_PROFILE_SCHEMA)


def test_betaflight_rejects_inav_rx_serial_provider_alias_while_inav_accepts_it() -> None:
    """Betaflight exige `serialrx_provider` estrito; alias iNav `rx_serial_provider` falha fechado."""
    # 1. Substituir serialrx_provider por rx_serial_provider em Betaflight deve falhar no schema
    bf_alias_only = VALID_BETAFLIGHT_DIFF_ALL.replace(
        "set serialrx_provider = CRSF",
        "set rx_serial_provider = CRSF",
    )
    profile_alias = normalizer.normalize_diff_all(bf_alias_only)
    assert "protocol" not in profile_alias["receiver"]
    alias_errors = normalizer.validate_profile(profile_alias, normalizer.FC_PROFILE_SCHEMA)
    assert alias_errors, "Betaflight com apenas `rx_serial_provider = CRSF` deve falhar fechado."
    assert any("receiver" in err and "protocol" in err for err in alias_errors)

    # 2. rx_serial_provider não pode sobrescrever serialrx_provider inseguro em Betaflight
    bf_override_attempt = (
        VALID_BETAFLIGHT_DIFF_ALL.replace(
            "set serialrx_provider = CRSF",
            "set serialrx_provider = SBUS",
        ).rstrip()
        + "\nset rx_serial_provider = CRSF\n"
    )
    profile_override = normalizer.normalize_diff_all(bf_override_attempt)
    assert profile_override["receiver"]["protocol"] == "SBUS"
    override_errors = normalizer.validate_profile(profile_override, normalizer.FC_PROFILE_SCHEMA)
    assert override_errors
    assert any("receiver.protocol" in err for err in override_errors)

    # 3. Mesmo antes do cabeçalho `# Betaflight / ...`, rx_serial_provider é ignorado em Betaflight
    bf_before_header = "set rx_serial_provider = CRSF\n" + "\n".join(
        line for line in VALID_BETAFLIGHT_DIFF_ALL.splitlines() if "serialrx_provider" not in line
    )
    profile_before = normalizer.normalize_diff_all(bf_before_header)
    assert "protocol" not in profile_before["receiver"]
    assert normalizer.validate_profile(profile_before, normalizer.FC_PROFILE_SCHEMA)

    # 4. Controle positivo: iNav continua aceitando `rx_serial_provider = CRSF`
    inav_profile = normalizer.normalize_diff_all(VALID_INAV_DIFF_ALL)
    assert inav_profile["receiver"]["protocol"] == "CRSF"
    assert normalizer.validate_profile(inav_profile, normalizer.FC_PROFILE_SCHEMA) == []


@pytest.mark.parametrize("forged_arm_name", ["ARM", "arm", "Arm", " ARM ", "\tarm\n"])
def test_rejects_duplicate_arm_in_additional_modes_via_schema_and_crossfield(
    forged_arm_name: str,
) -> None:
    """manual_json e bundle com ARM duplicado em additional_modes devem falhar no schema e invariantes."""
    base_fc = normalizer.normalize_diff_all(VALID_BETAFLIGHT_DIFF_ALL)
    base_fc["source_format"] = "manual_json"
    forged_fc = copy.deepcopy(base_fc)
    forged_fc["modes"]["additional_modes"].append(
        {
            "mode_name": forged_arm_name,
            "aux_channel": "AUX2",
            "range_start": 1700,
            "range_end": 2100,
        }
    )

    # 1. Defesa em profundidade diretamente no JSON Schema Draft 2020-12
    fc_schema = json.loads((SCHEMAS_DIR / normalizer.FC_PROFILE_SCHEMA).read_text(encoding="utf-8"))
    raw_schema_errors = list(Draft202012Validator(fc_schema).iter_errors(forged_fc))
    assert raw_schema_errors, (
        f"JSON Schema Draft 2020-12 deve rejeitar mode_name={forged_arm_name!r} em additional_modes."
    )

    # 2. Invariante cross-field em _validate_crossfield_invariants()
    cross_errors = normalizer._validate_crossfield_invariants(forged_fc)
    assert cross_errors, (
        f"_validate_crossfield_invariants deve rejeitar mode_name={forged_arm_name!r}."
    )
    assert any("modes.additional_modes.1.mode_name" in err for err in cross_errors)

    # 3. validate_profile() para FC_PROFILE_SCHEMA e BUNDLE_SCHEMA
    fc_errors = normalizer.validate_profile(forged_fc, normalizer.FC_PROFILE_SCHEMA)
    assert fc_errors
    assert any("additional_modes" in err for err in fc_errors)

    forged_bundle = {
        "schema_version": "arkhe.flight-config.bundle.v1",
        "flight_controller": forged_fc,
        "radio": _valid_radio_profile(),
        "bench_safety": {
            "props_removed": True,
            "smoke_stopper_used": True,
            "vtx_antenna_connected": True,
            "failsafe_bench_verified": True,
        },
    }
    bundle_errors = normalizer.validate_profile(forged_bundle, normalizer.BUNDLE_SCHEMA)
    assert bundle_errors
    assert any("flight_controller.modes.additional_modes" in err for err in bundle_errors)

    # 4. Controle positivo: modo PREARM em additional_modes permanece permitido
    prearm_fc = copy.deepcopy(base_fc)
    prearm_fc["modes"]["additional_modes"].append(
        {
            "mode_name": "PREARM",
            "aux_channel": "AUX3",
            "range_start": 1700,
            "range_end": 2100,
        }
    )
    assert normalizer.validate_profile(prearm_fc, normalizer.FC_PROFILE_SCHEMA) == []
