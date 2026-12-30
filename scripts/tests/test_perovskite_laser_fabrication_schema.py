"""Suíte stdlib-only para validar schemas/perovskite-laser-fabrication-v0.1.schema.json.

Verifica em modo fail-closed:
- Estrutura normativa Draft 2020-12, $id, additionalProperties=false em raiz e subobjetos,
  e barreira obrigatória authority_eligible.const == false.
- Separação epistêmica entre LITERATURE_REFERENCE, ANALYTICAL_MODEL, NUMERICAL_SIMULATION
  e EXPERIMENTAL_MEASUREMENT (incluindo vínculo estrito com hardware_backed, instrument_id,
  calibration_timestamp, literature_doi e characterization_methods).
- Coerência física de regimes de laser (pulsado vs continuous_wave) e limites de parâmetros.
- Validação cruzada opcional com jsonschema.Draft202012Validator quando disponível no ambiente.
"""

from __future__ import annotations

import copy
import json
import math
import re
import unittest
from pathlib import Path
from typing import Any

try:
    import jsonschema  # type: ignore[import-untyped]
except ImportError:
    jsonschema = None

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / "schemas" / "perovskite-laser-fabrication-v0.1.schema.json"

RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DOI_RE = re.compile(r"^10\.\d{4,9}/\S+$")
RECORD_ID_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_object_keys(
    obj: Any, schema_obj: dict[str, Any], path: str, errors: list[str]
) -> bool:
    if not isinstance(obj, dict):
        errors.append(f"{path}: esperado objeto JSON")
        return False
    required = schema_obj.get("required", [])
    props = schema_obj.get("properties", {})
    for key in required:
        if key not in obj:
            errors.append(f"{path}.{key}: campo obrigatório ausente")
    if schema_obj.get("additionalProperties") is False:
        for key in obj:
            if key not in props:
                errors.append(f"{path}.{key}: campo adicional não permitido")
    return True


def validate_perovskite_record_stdlib(
    record: dict[str, Any], schema: dict[str, Any]
) -> list[str]:
    """Validador stdlib-only fail-closed espelhando todas as regras do schema v0.1."""
    errors: list[str] = []
    if not _validate_object_keys(record, schema, "$", errors):
        return errors

    props = schema["properties"]

    if record.get("schema_version") != props["schema_version"]["const"]:
        errors.append("$.schema_version: deve ser '0.1.0'")

    record_id = record.get("record_id")
    if not isinstance(record_id, str) or not RECORD_ID_RE.match(record_id):
        errors.append("$.record_id: identificador inválido")

    recorded_at = record.get("recorded_at_utc")
    if not isinstance(recorded_at, str) or not RFC3339_RE.match(recorded_at):
        errors.append("$.recorded_at_utc: timestamp RFC 3339 inválido")

    epistemic_layer = record.get("epistemic_layer")
    allowed_layers = set(props["epistemic_layer"]["enum"])
    if epistemic_layer not in allowed_layers:
        errors.append(f"$.epistemic_layer: valor inválido {epistemic_layer!r}")

    if record.get("authority_eligible") is not False:
        errors.append("$.authority_eligible: deve ser estritamente False")

    hardware_backed = record.get("hardware_backed")
    if not isinstance(hardware_backed, bool):
        errors.append("$.hardware_backed: deve ser booleano")

    # material
    material = record.get("material")
    mat_schema = props["material"]
    if _validate_object_keys(material, mat_schema, "$.material", errors):
        mat_props = mat_schema["properties"]
        comp = material.get("composition")
        if not isinstance(comp, str) or not comp.strip():
            errors.append("$.material.composition: string não vazia obrigatória")
        if material.get("stoichiometry_class") not in set(mat_props["stoichiometry_class"]["enum"]):
            errors.append("$.material.stoichiometry_class: enum inválido")
        if material.get("host_matrix") not in set(mat_props["host_matrix"]["enum"]):
            errors.append("$.material.host_matrix: enum inválido")
        sub = material.get("substrate_material")
        if not isinstance(sub, str) or not sub.strip():
            errors.append("$.material.substrate_material: string não vazia obrigatória")
        thick = material.get("precursor_thickness_nm")
        if thick is not None and (not _is_number(thick) or thick <= 0):
            errors.append("$.material.precursor_thickness_nm: deve ser > 0 ou null")
        if not isinstance(material.get("encapsulation_applied"), bool):
            errors.append("$.material.encapsulation_applied: deve ser booleano")

    # laser_parameters
    laser = record.get("laser_parameters")
    laser_schema = props["laser_parameters"]
    if _validate_object_keys(laser, laser_schema, "$.laser_parameters", errors):
        laser_props = laser_schema["properties"]
        regime = laser.get("laser_regime")
        if regime not in set(laser_props["laser_regime"]["enum"]):
            errors.append("$.laser_parameters.laser_regime: enum inválido")
        wl = laser.get("wavelength_nm")
        if not _is_number(wl) or not (150 <= wl <= 15000):
            errors.append("$.laser_parameters.wavelength_nm: fora de [150, 15000]")
        for nullable_pos in ("pulse_duration_fs", "repetition_rate_khz", "pulse_energy_nj"):
            val = laser.get(nullable_pos)
            if val is not None and (not _is_number(val) or val <= 0):
                errors.append(f"$.laser_parameters.{nullable_pos}: deve ser > 0 ou null")
        avg_p = laser.get("average_power_mw")
        if not _is_number(avg_p) or avg_p <= 0:
            errors.append("$.laser_parameters.average_power_mw: deve ser > 0")
        fluence = laser.get("fluence_j_cm2")
        if not _is_number(fluence) or fluence <= 0:
            errors.append("$.laser_parameters.fluence_j_cm2: deve ser > 0")
        scan = laser.get("scan_speed_mm_s")
        if not _is_number(scan) or scan < 0:
            errors.append("$.laser_parameters.scan_speed_mm_s: deve ser >= 0")
        na = laser.get("numerical_aperture")
        if not _is_number(na) or not (0 < na <= 1.7):
            errors.append("$.laser_parameters.numerical_aperture: fora de (0, 1.7]")
        passes = laser.get("passes")
        if not _is_int(passes) or passes < 1:
            errors.append("$.laser_parameters.passes: inteiro >= 1 obrigatório")

        # Conditional laser regime invariants
        if regime == "continuous_wave":
            for pulsed_field in ("pulse_duration_fs", "repetition_rate_khz", "pulse_energy_nj"):
                if laser.get(pulsed_field) is not None:
                    errors.append(
                        f"$.laser_parameters.{pulsed_field}: deve ser null em continuous_wave"
                    )
        elif regime in {"femtosecond", "picosecond", "nanosecond"}:
            for pulsed_field in ("pulse_duration_fs", "repetition_rate_khz", "pulse_energy_nj"):
                val = laser.get(pulsed_field)
                if not _is_number(val) or val <= 0:
                    errors.append(
                        f"$.laser_parameters.{pulsed_field}: número > 0 obrigatório em regime {regime}"
                    )

    # environment
    env = record.get("environment")
    env_schema = props["environment"]
    if _validate_object_keys(env, env_schema, "$.environment", errors):
        env_props = env_schema["properties"]
        if env.get("atmosphere") not in set(env_props["atmosphere"]["enum"]):
            errors.append("$.environment.atmosphere: enum inválido")
        temp = env.get("temperature_k")
        if not _is_number(temp) or not (1.0 <= temp <= 1200.0):
            errors.append("$.environment.temperature_k: fora de [1.0, 1200.0]")
        rh = env.get("relative_humidity_pct")
        if rh is not None and (not _is_number(rh) or not (0.0 <= rh <= 100.0)):
            errors.append("$.environment.relative_humidity_pct: fora de [0.0, 100.0]")

    # characterization
    char = record.get("characterization")
    char_schema = props["characterization"]
    if _validate_object_keys(char, char_schema, "$.characterization", errors):
        char_props = char_schema["properties"]
        if char.get("structure_type") not in set(char_props["structure_type"]["enum"]):
            errors.append("$.characterization.structure_type: enum inválido")
        fsize = char.get("feature_size_nm")
        if not _is_number(fsize) or fsize <= 0:
            errors.append("$.characterization.feature_size_nm: deve ser > 0")
        pl_peak = char.get("photoluminescence_peak_nm")
        if pl_peak is not None and (not _is_number(pl_peak) or not (200 <= pl_peak <= 3000)):
            errors.append("$.characterization.photoluminescence_peak_nm: fora de [200, 3000]")
        pl_fwhm = char.get("photoluminescence_fwhm_nm")
        if pl_fwhm is not None and (not _is_number(pl_fwhm) or pl_fwhm <= 0):
            errors.append("$.characterization.photoluminescence_fwhm_nm: deve ser > 0")
        plqy = char.get("plqy_fraction")
        if plqy is not None and (not _is_number(plqy) or not (0.0 <= plqy <= 1.0)):
            errors.append("$.characterization.plqy_fraction: fora de [0.0, 1.0]")
        lt = char.get("lasing_threshold_uj_cm2")
        if lt is not None and (not _is_number(lt) or lt <= 0):
            errors.append("$.characterization.lasing_threshold_uj_cm2: deve ser > 0")
        qf = char.get("q_factor")
        if qf is not None and (not _is_number(qf) or qf <= 0):
            errors.append("$.characterization.q_factor: deve ser > 0")
        methods = char.get("characterization_methods")
        allowed_methods = set(char_props["characterization_methods"]["items"]["enum"])
        if (
            not isinstance(methods, list)
            or len(methods) < 1
            or len(set(methods)) != len(methods)
            or any(m not in allowed_methods for m in methods)
        ):
            errors.append("$.characterization.characterization_methods: lista inválida")

    # provenance
    prov = record.get("provenance")
    prov_schema = props["provenance"]
    if _validate_object_keys(prov, prov_schema, "$.provenance", errors):
        op = prov.get("operator_or_source")
        if not isinstance(op, str) or not op.strip():
            errors.append("$.provenance.operator_or_source: string não vazia obrigatória")
        inst = prov.get("instrument_id")
        if inst is not None and (not isinstance(inst, str) or not inst.strip()):
            errors.append("$.provenance.instrument_id: deve ser string não vazia ou null")
        cal = prov.get("calibration_timestamp")
        if cal is not None and (not isinstance(cal, str) or not RFC3339_RE.match(cal)):
            errors.append("$.provenance.calibration_timestamp: timestamp RFC 3339 inválido")
        sha = prov.get("recipe_sha256")
        if not isinstance(sha, str) or not SHA256_HEX_RE.match(sha):
            errors.append("$.provenance.recipe_sha256: SHA-256 hex minúsculo (64 chars) obrigatório")
        doi = prov.get("literature_doi")
        if doi is not None and (not isinstance(doi, str) or not DOI_RE.match(doi)):
            errors.append("$.provenance.literature_doi: formato DOI inválido")
        if "notes" in prov and not isinstance(prov["notes"], str):
            errors.append("$.provenance.notes: deve ser string")

    # Conditional epistemic invariants
    if epistemic_layer == "EXPERIMENTAL_MEASUREMENT":
        if hardware_backed is not True:
            errors.append("$.hardware_backed: deve ser True em EXPERIMENTAL_MEASUREMENT")
        if isinstance(prov, dict):
            if not isinstance(prov.get("instrument_id"), str) or not prov["instrument_id"].strip():
                errors.append(
                    "$.provenance.instrument_id: obrigatório em EXPERIMENTAL_MEASUREMENT"
                )
            if not isinstance(prov.get("calibration_timestamp"), str):
                errors.append(
                    "$.provenance.calibration_timestamp: obrigatório em EXPERIMENTAL_MEASUREMENT"
                )
        if isinstance(char, dict) and isinstance(char.get("characterization_methods"), list):
            if "none" in char["characterization_methods"]:
                errors.append(
                    "$.characterization.characterization_methods: 'none' proibido em EXPERIMENTAL_MEASUREMENT"
                )
    elif epistemic_layer in {"LITERATURE_REFERENCE", "ANALYTICAL_MODEL", "NUMERICAL_SIMULATION"}:
        if hardware_backed is not False:
            errors.append(f"$.hardware_backed: deve ser False em {epistemic_layer}")
        if epistemic_layer == "LITERATURE_REFERENCE" and isinstance(prov, dict):
            doi = prov.get("literature_doi")
            if not isinstance(doi, str) or not DOI_RE.match(doi):
                errors.append("$.provenance.literature_doi: DOI obrigatório em LITERATURE_REFERENCE")

    return errors


def _make_experimental_record() -> dict[str, Any]:
    return {
        "schema_version": "0.1.0",
        "record_id": "PEROV-LASER-EXP-001",
        "recorded_at_utc": "2026-12-30T10:00:00Z",
        "epistemic_layer": "EXPERIMENTAL_MEASUREMENT",
        "authority_eligible": False,
        "hardware_backed": True,
        "material": {
            "composition": "CsPbBr3",
            "stoichiometry_class": "all_inorganic_halide",
            "host_matrix": "glass_matrix",
            "substrate_material": "borosilicate_glass",
            "precursor_thickness_nm": None,
            "encapsulation_applied": True,
        },
        "laser_parameters": {
            "laser_regime": "femtosecond",
            "wavelength_nm": 1030.0,
            "pulse_duration_fs": 250.0,
            "repetition_rate_khz": 200.0,
            "pulse_energy_nj": 180.0,
            "average_power_mw": 36.0,
            "fluence_j_cm2": 1.45,
            "scan_speed_mm_s": 0.5,
            "numerical_aperture": 0.65,
            "passes": 1,
        },
        "environment": {
            "atmosphere": "ambient_air",
            "temperature_k": 295.15,
            "relative_humidity_pct": 42.0,
        },
        "characterization": {
            "structure_type": "nanocrystal_array",
            "feature_size_nm": 450.0,
            "photoluminescence_peak_nm": 518.5,
            "photoluminescence_fwhm_nm": 19.2,
            "plqy_fraction": 0.72,
            "lasing_threshold_uj_cm2": 45.0,
            "q_factor": 1200.0,
            "characterization_methods": ["PL_spectroscopy", "confocal_microscopy", "SEM"],
        },
        "provenance": {
            "operator_or_source": "nanophotonics-bench-01",
            "instrument_id": "femto-yb-kGW-1030-A",
            "calibration_timestamp": "2026-12-29T18:30:00Z",
            "recipe_sha256": "a" * 64,
            "literature_doi": None,
            "notes": "Escrita direta em matriz vítrea dopada com CsPbBr3.",
        },
    }


def _make_literature_record() -> dict[str, Any]:
    rec = _make_experimental_record()
    rec["record_id"] = "PEROV-LASER-LIT-001"
    rec["epistemic_layer"] = "LITERATURE_REFERENCE"
    rec["hardware_backed"] = False
    rec["provenance"]["operator_or_source"] = "literature-extraction"
    rec["provenance"]["instrument_id"] = None
    rec["provenance"]["calibration_timestamp"] = None
    rec["provenance"]["literature_doi"] = "10.1126/science.abj2691"
    return rec


def _make_cw_analytical_record() -> dict[str, Any]:
    rec = _make_experimental_record()
    rec["record_id"] = "PEROV-LASER-ANA-001"
    rec["epistemic_layer"] = "ANALYTICAL_MODEL"
    rec["hardware_backed"] = False
    rec["laser_parameters"]["laser_regime"] = "continuous_wave"
    rec["laser_parameters"]["wavelength_nm"] = 405.0
    rec["laser_parameters"]["pulse_duration_fs"] = None
    rec["laser_parameters"]["repetition_rate_khz"] = None
    rec["laser_parameters"]["pulse_energy_nj"] = None
    rec["characterization"]["characterization_methods"] = ["none"]
    rec["provenance"]["instrument_id"] = None
    rec["provenance"]["calibration_timestamp"] = None
    return rec


class PerovskiteLaserFabricationSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema_text = SCHEMA_PATH.read_text(encoding="utf-8")
        cls.schema = json.loads(cls.schema_text)
        cls.validator = (
            jsonschema.Draft202012Validator(cls.schema) if jsonschema is not None else None
        )

    def _assert_valid(self, record: dict[str, Any]) -> None:
        stdlib_errors = validate_perovskite_record_stdlib(record, self.schema)
        self.assertEqual(stdlib_errors, [], msg=f"Validador stdlib rejeitou payload válido: {stdlib_errors}")
        if self.validator is not None:
            js_errors = list(self.validator.iter_errors(record))
            self.assertEqual(js_errors, [], msg=f"jsonschema rejeitou payload válido: {js_errors}")

    def _assert_invalid(self, record: dict[str, Any], label: str) -> None:
        stdlib_errors = validate_perovskite_record_stdlib(record, self.schema)
        self.assertTrue(
            len(stdlib_errors) > 0,
            msg=f"Validador stdlib deveria rejeitar caso inválido: {label}",
        )
        if self.validator is not None:
            js_errors = list(self.validator.iter_errors(record))
            self.assertTrue(
                len(js_errors) > 0,
                msg=f"jsonschema deveria rejeitar caso inválido: {label}",
            )

    def test_schema_metadata_and_fail_closed_structure(self) -> None:
        self.assertEqual(self.schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(
            self.schema["$id"],
            "https://arkhe.dev/schemas/perovskite-laser-fabrication-v0.1.schema.json",
        )
        self.assertEqual(self.schema["type"], "object")
        self.assertIs(self.schema["additionalProperties"], False)
        self.assertIs(self.schema["properties"]["authority_eligible"]["const"], False)
        self.assertEqual(self.schema["properties"]["schema_version"]["const"], "0.1.0")
        for nested in ("material", "laser_parameters", "environment", "characterization", "provenance"):
            self.assertIs(
                self.schema["properties"][nested]["additionalProperties"],
                False,
                msg=f"additionalProperties deve ser false em {nested}",
            )
        if jsonschema is not None:
            jsonschema.Draft202012Validator.check_schema(self.schema)

    def test_valid_records_across_epistemic_layers_and_regimes(self) -> None:
        self._assert_valid(_make_experimental_record())
        self._assert_valid(_make_literature_record())
        self._assert_valid(_make_cw_analytical_record())

        sim = _make_cw_analytical_record()
        sim["record_id"] = "PEROV-LASER-SIM-001"
        sim["epistemic_layer"] = "NUMERICAL_SIMULATION"
        sim["characterization"]["characterization_methods"] = ["FDTD_simulation"]
        self._assert_valid(sim)

    def test_rejects_authority_elevation_and_unknown_properties(self) -> None:
        bad_auth = _make_experimental_record()
        bad_auth["authority_eligible"] = True
        self._assert_invalid(bad_auth, "authority_eligible=True")

        missing_auth = _make_experimental_record()
        del missing_auth["authority_eligible"]
        self._assert_invalid(missing_auth, "missing authority_eligible")

        extra_root = _make_experimental_record()
        extra_root["unexpected_field"] = "smuggled"
        self._assert_invalid(extra_root, "extra root property")

        extra_nested = _make_experimental_record()
        extra_nested["laser_parameters"]["extra_param"] = 123
        self._assert_invalid(extra_nested, "extra nested property")

    def test_rejects_epistemic_conflation(self) -> None:
        analytical_hw = _make_cw_analytical_record()
        analytical_hw["hardware_backed"] = True
        self._assert_invalid(analytical_hw, "ANALYTICAL_MODEL with hardware_backed=True")

        exp_no_hw = _make_experimental_record()
        exp_no_hw["hardware_backed"] = False
        self._assert_invalid(exp_no_hw, "EXPERIMENTAL_MEASUREMENT with hardware_backed=False")

        exp_no_cal = _make_experimental_record()
        exp_no_cal["provenance"]["calibration_timestamp"] = None
        self._assert_invalid(exp_no_cal, "EXPERIMENTAL_MEASUREMENT without calibration_timestamp")

        exp_no_inst = _make_experimental_record()
        exp_no_inst["provenance"]["instrument_id"] = None
        self._assert_invalid(exp_no_inst, "EXPERIMENTAL_MEASUREMENT without instrument_id")

        exp_none_method = _make_experimental_record()
        exp_none_method["characterization"]["characterization_methods"] = ["none"]
        self._assert_invalid(exp_none_method, "EXPERIMENTAL_MEASUREMENT with characterization_methods=['none']")

        lit_no_doi = _make_literature_record()
        lit_no_doi["provenance"]["literature_doi"] = None
        self._assert_invalid(lit_no_doi, "LITERATURE_REFERENCE without literature_doi")

        lit_bad_doi = _make_literature_record()
        lit_bad_doi["provenance"]["literature_doi"] = "not-a-doi"
        self._assert_invalid(lit_bad_doi, "LITERATURE_REFERENCE with invalid DOI")

    def test_rejects_laser_regime_and_physical_bounds_violations(self) -> None:
        pulsed_null = _make_experimental_record()
        pulsed_null["laser_parameters"]["pulse_duration_fs"] = None
        self._assert_invalid(pulsed_null, "femtosecond regime with pulse_duration_fs=None")

        cw_pulsed = _make_cw_analytical_record()
        cw_pulsed["laser_parameters"]["pulse_duration_fs"] = 100.0
        self._assert_invalid(cw_pulsed, "continuous_wave regime with non-null pulse_duration_fs")

        bad_plqy = _make_experimental_record()
        bad_plqy["characterization"]["plqy_fraction"] = 1.25
        self._assert_invalid(bad_plqy, "plqy_fraction > 1.0")

        bad_sha = _make_experimental_record()
        bad_sha["provenance"]["recipe_sha256"] = "ABCDEF"
        self._assert_invalid(bad_sha, "invalid recipe_sha256")

        bad_ts = copy.deepcopy(_make_experimental_record())
        bad_ts["recorded_at_utc"] = "2026-12-30 10:00:00"
        self._assert_invalid(bad_ts, "non-RFC3339 recorded_at_utc")


if __name__ == "__main__":
    unittest.main()
