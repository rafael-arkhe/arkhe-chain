"""Suíte consumidora e negativa (fail-closed) do verificador de tomografia TEM 4x4.

Valida:
- Conformidade estrita de ``schemas/tem-entanglement-tomography-v0.1.schema.json`` (Draft 2020-12).
- Separação epistêmica entre fidelidade bruta, fidelidade corrigida por modelo,
  critério PPT e extensões prospectivas.
- Cálculo exato de autovalores de ``rho`` e ``rho^{T_B}`` via ``numpy.linalg.eigvalsh``
  em estados de Bell, família de Werner (limiar analítico ``p = 1/3``) e ensemble MCMC
  com 200 amostras físicas parametrizadas por Cholesky.
- Bloqueios fail-closed contra matrizes não-hermitianas, traço != 1, não-PSD, NaN/Inf,
  lavagem epistêmica e alegações falsas de emaranhamento ou fidelidade.
- Ausência absoluta de ``assert`` em código de produção (seguro sob ``python -O``).
- Consumo real por ``reality_compiler.ir_contracts.RealityIRGraph`` com ``RealityIR.Quantum``.
"""

from __future__ import annotations

import ast
import copy
import json
import math
import sys
from pathlib import Path
from typing import Any

import jsonschema
import numpy as np
import pytest
from arkhe_validators import tem_entanglement_tomography as tem

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = REPO_ROOT / "schemas" / "tem-entanglement-tomography-v0.1.schema.json"
MODULE_PATH = (
    REPO_ROOT
    / "python"
    / "arkhe-validators"
    / "src"
    / "arkhe_validators"
    / "tem_entanglement_tomography.py"
)


def _density_matrix_to_sample(
    rho: np.ndarray, *, sample_id: str | None = None, weight: float | None = None
) -> dict[str, Any]:
    sample: dict[str, Any] = {
        "real": [[float(v) for v in row] for row in rho.real],
        "imag": [[float(v) for v in row] for row in rho.imag],
    }
    if sample_id is not None:
        sample["sample_id"] = sample_id
    if weight is not None:
        sample["weight"] = weight
    return sample


def _werner_state(p: float, target_state: str = "bell_phi_plus") -> np.ndarray:
    ket = tem.resolve_target_state_vector({"target_state": target_state})
    bell_proj = np.outer(ket, ket.conj())
    return p * bell_proj + (1.0 - p) * np.eye(4, dtype=np.complex128) / 4.0


def _sample_cholesky_perturbed_werner(
    *, p_center: float, n_samples: int, seed: int, jitter: float = 0.015
) -> list[np.ndarray]:
    """Gera amostras físicas (Hermitiana, Tr=1, PSD) via fatoração de Cholesky perturbada."""
    rng = np.random.default_rng(seed)
    base = _werner_state(p_center, "bell_phi_plus")
    chol = np.linalg.cholesky(base + 1e-12 * np.eye(4, dtype=np.complex128))
    samples: list[np.ndarray] = []
    for _ in range(n_samples):
        noise = jitter * (rng.normal(size=(4, 4)) + 1.0j * rng.normal(size=(4, 4)))
        lower = chol + np.tril(noise)
        rho = lower @ lower.conj().T
        rho = rho / np.trace(rho)
        rho = 0.5 * (rho + rho.conj().T)
        samples.append(rho)
    return samples


def _build_consistent_record(
    matrices: list[np.ndarray],
    *,
    experiment_id: str = "tem-henke-2026-run-01",
    data_origin: str = "experiment",
    target_state: str = "bell_phi_plus",
    subsystem: str = "B",
    include_corrected: bool = True,
    include_prospective: bool = True,
    weights: list[float] | None = None,
) -> dict[str, Any]:
    ket = tem.resolve_target_state_vector({"target_state": target_state})
    eig_tol = 1e-9
    min_eigs: list[float] = []
    negs: list[float] = []
    fids: list[float] = []
    npt_flags: list[float] = []
    w_list = weights if weights is not None else [1.0] * len(matrices)

    for rho in matrices:
        _, min_eig, neg, _, is_npt = tem.compute_ppt_spectrum(
            rho, subsystem=subsystem, eigenvalue_tolerance=eig_tol
        )
        min_eigs.append(min_eig)
        negs.append(neg)
        fids.append(tem.compute_pure_state_fidelity(rho, ket))
        npt_flags.append(1.0 if is_npt else 0.0)

    w_arr = np.asarray(w_list, dtype=np.float64)
    w_norm = w_arr / np.sum(w_arr)

    def _stats(arr: list[float]) -> tuple[float, float, float, float]:
        v = np.asarray(arr, dtype=np.float64)
        mean = float(np.sum(w_norm * v))
        std = math.sqrt(max(0.0, float(np.sum(w_norm * (v - mean) ** 2))))
        order = np.argsort(v)
        cdf = np.cumsum(w_norm[order])
        cdf = cdf / cdf[-1]
        low_idx = min(max(int(np.searchsorted(cdf, 0.025, side="left")), 0), len(order) - 1)
        high_idx = min(max(int(np.searchsorted(cdf, 0.975, side="left")), 0), len(order) - 1)
        low = float(v[order][low_idx])
        high = float(v[order][high_idx])
        return mean, std, low, high

    min_eig_mean, _, min_eig_low, min_eig_high = _stats(min_eigs)
    neg_mean, _, neg_low, neg_high = _stats(negs)
    fid_mean, fid_std, fid_low, fid_high = _stats(fids)
    ent_prob = float(np.sum(w_norm * np.asarray(npt_flags, dtype=np.float64)))
    claimed_entangled = bool(
        min_eig_mean < -eig_tol and min_eig_high < -eig_tol and ent_prob >= 0.95
    )

    is_synthetic = data_origin != "experiment"
    raw_category = "MODEL" if is_synthetic else "OBSERVATION"

    corrected_fidelity: dict[str, Any] | None = None
    if include_corrected:
        corr_val = min(0.99, fid_mean + 0.12)
        corrected_fidelity = {
            "epistemic_category": "INFERENCE",
            "correction_model_id": "tem-accidental-coincidence-deconv-v1",
            "correction_assumptions": [
                "Subtração estacionária de coincidências acidentais fora da janela temporal.",
                "Eficiência quântica constante do detector fotônico no espectro de interesse.",
            ],
            "value": corr_val,
            "uncertainty": max(fid_std, 0.01),
            "ci_lower": max(0.0, corr_val - 0.03),
            "ci_upper": min(1.0, corr_val + 0.03),
        }

    prospective_extensions: list[dict[str, Any]] = []
    if include_prospective:
        prospective_extensions = [
            {
                "extension_id": "cluster-state-scaling-n4",
                "title": "Escalonamento prospectivo para estados cluster elétron–multifóton",
                "description": (
                    "Extensão teórica para interação sequencial de elétron livre com "
                    "múltiplas cavidades fotônicas; não demonstrada nesta tomografia 4x4."
                ),
                "epistemic_category": "HYPOTHESIS",
                "maturity": "SPECIFICATION_READY",
                "empirical_claim_allowed": False,
            }
        ]

    sample_entries = [
        _density_matrix_to_sample(
            rho,
            sample_id=f"s-{idx:04d}",
            weight=w_list[idx] if weights is not None else None,
        )
        for idx, rho in enumerate(matrices)
    ]

    return {
        "schema_version": "0.1.0",
        "experiment_id": experiment_id,
        "platform": "tem_free_electron_photon",
        "hilbert_space": {
            "subsystem_a": "free_electron_qubit",
            "subsystem_b": "photon_qubit",
            "dim_a": 2,
            "dim_b": 2,
            "dimension": 4,
        },
        "authority_eligible": False,
        "provenance": {
            "data_origin": data_origin,
            "is_synthetic": is_synthetic,
            "recorded_at": "2026-12-30T10:00:00Z",
            "source_reference": "doi:10.1038/s41567-026-tem-entanglement-baseline",
            "dataset_sha256": "a" * 64,
            "operator_id": "arkhe-tem-audit-pipeline",
        },
        "raw_fidelity": {
            "epistemic_category": raw_category,
            "target_state": target_state,
            "value": fid_mean,
            "uncertainty": fid_std,
            "ci_lower": fid_low,
            "ci_upper": fid_high,
        },
        "corrected_fidelity": corrected_fidelity,
        "ppt_criterion": {
            "epistemic_category": "INFERENCE",
            "partial_transpose_subsystem": subsystem,
            "min_eigenvalue_mean": min_eig_mean,
            "min_eigenvalue_ci_lower": min_eig_low,
            "min_eigenvalue_ci_upper": min_eig_high,
            "negativity_mean": neg_mean,
            "negativity_ci_lower": neg_low,
            "negativity_ci_upper": neg_high,
            "entanglement_probability": ent_prob,
            "claimed_entangled": claimed_entangled,
            "eigenvalue_tolerance": eig_tol,
        },
        "mcmc_reconstruction": {
            "sampler": "cholesky_mcmc",
            "seed": 20260401,
            "num_chains": 4,
            "burn_in": 1000,
            "num_samples_total": max(len(matrices), 1000),
            "ess_min": 420.5,
            "r_hat_max": 1.01,
            "samples": sample_entries,
        },
        "prospective_extensions": prospective_extensions,
    }


def test_schema_draft_2020_12_is_valid() -> None:
    assert SCHEMA_PATH.is_file(), f"Schema ausente em {SCHEMA_PATH}"
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema["properties"]["authority_eligible"]["const"] is False


def test_zero_production_assert_statements_in_verifier_module() -> None:
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(MODULE_PATH))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert not assert_nodes, (
        f"Código de produção não pode conter assert (vulnerável a python -O): {assert_nodes}"
    )


@pytest.mark.parametrize(
    "bell_name",
    ["bell_phi_plus", "bell_phi_minus", "bell_psi_plus", "bell_psi_minus"],
)
def test_bell_states_exact_ppt_eigenvalues_and_negativity(bell_name: str) -> None:
    rho = _werner_state(1.0, target_state=bell_name)
    eigs_b, min_eig_b, neg_b, log_neg_b, is_npt_b = tem.compute_ppt_spectrum(rho, subsystem="B")
    eigs_a, min_eig_a, neg_a, log_neg_a, is_npt_a = tem.compute_ppt_spectrum(rho, subsystem="A")

    assert np.allclose(eigs_b, (-0.5, 0.5, 0.5, 0.5), atol=1e-12)
    assert np.allclose(eigs_a, eigs_b, atol=1e-12)
    assert math.isclose(min_eig_b, -0.5, abs_tol=1e-12)
    assert math.isclose(min_eig_a, -0.5, abs_tol=1e-12)
    assert math.isclose(neg_b, 0.5, abs_tol=1e-12)
    assert math.isclose(neg_a, 0.5, abs_tol=1e-12)
    assert math.isclose(log_neg_b, 1.0, abs_tol=1e-12)
    assert math.isclose(log_neg_a, 1.0, abs_tol=1e-12)
    assert is_npt_b is True
    assert is_npt_a is True


@pytest.mark.parametrize(
    ("p", "expected_npt"),
    [
        (0.0, False),
        (0.25, False),
        (1.0 / 3.0, False),
        (0.35, True),
        (0.75, True),
        (1.0, True),
    ],
)
def test_werner_state_analytical_ppt_threshold(p: float, expected_npt: bool) -> None:
    rho = _werner_state(p, target_state="bell_phi_plus")
    _, min_eig, neg, _, is_npt = tem.compute_ppt_spectrum(
        rho, subsystem="B", eigenvalue_tolerance=1e-9
    )
    expected_min_eig = (1.0 - 3.0 * p) / 4.0
    expected_neg = max(0.0, -expected_min_eig)
    assert math.isclose(min_eig, expected_min_eig, abs_tol=1e-12)
    assert math.isclose(neg, expected_neg, abs_tol=1e-12)
    assert is_npt is expected_npt


def test_high_dimensional_mcmc_ensemble_audit_and_reality_ir_quantum_graph() -> None:
    samples = _sample_cholesky_perturbed_werner(p_center=0.72, n_samples=200, seed=42, jitter=0.012)
    record = _build_consistent_record(samples, data_origin="experiment")
    report = tem.audit_tem_tomography_record(record, schema_path=SCHEMA_PATH)

    assert report.num_audited_samples == 200
    assert report.authority_eligible is False
    assert report.ppt_entangled_certified is True
    assert report.min_pt_eigenvalue_mean < -0.25
    assert report.min_pt_eigenvalue_ci_upper < 0.0
    assert report.negativity_mean > 0.25
    assert report.entanglement_probability == 1.0
    assert report.declared_corrected_fidelity is not None
    assert report.declared_corrected_fidelity["value"] > report.computed_raw_fidelity_mean

    exported = tem.to_reality_ir_quantum_report(report)
    graph_dict = exported["reality_ir_graph"]
    assert graph_dict["schema"] == "RealityIR.v0.1"
    assert graph_dict["active_extensions"] == ["RealityIR.Core", "RealityIR.Quantum"]
    categories_by_symbol = {n["symbol_type"]: n["category"] for n in graph_dict["nodes"]}
    assert categories_by_symbol == {
        "TemRawDensityTomography": "OBSERVATION",
        "TemPptEntanglementAudit": "INFERENCE",
        "TemCorrectedFidelityModel": "INFERENCE",
        "TemProspectiveExtension": "HYPOTHESIS",
    }

    # Teste consumidor real: construir RealityIRGraph em python/reality_compiler
    python_dir = str(REPO_ROOT / "python")
    if python_dir not in sys.path:
        sys.path.insert(0, python_dir)
    from reality_compiler.ir_contracts import RealityExtension, RealityIRGraph

    ir_graph = tem.build_reality_ir_quantum_graph(report)
    assert isinstance(ir_graph, RealityIRGraph)
    assert RealityExtension.QUANTUM in ir_graph.active_extensions
    assert len(ir_graph.canonical_digest_sha256) == 64
    jcs_1 = ir_graph.to_canonical_jcs()
    jcs_2 = tem.build_reality_ir_quantum_graph(report).to_canonical_jcs()
    assert jcs_1 == jcs_2
    prov = ir_graph.to_prov_dm()
    assert f"rc:graph/{ir_graph.graph_id}" in prov["entity"]


def test_simulated_origin_uses_model_category_without_epistemic_laundering() -> None:
    samples = [_werner_state(0.20, "bell_phi_plus") for _ in range(5)]
    record = _build_consistent_record(
        samples,
        experiment_id="tem-sim-separable-01",
        data_origin="simulation",
        include_corrected=False,
    )
    report = tem.audit_tem_tomography_record(record, schema_path=SCHEMA_PATH)
    assert report.ppt_entangled_certified is False
    assert report.is_synthetic is True

    python_dir = str(REPO_ROOT / "python")
    if python_dir not in sys.path:
        sys.path.insert(0, python_dir)
    from reality_compiler.ir_contracts import EpistemicCategory

    ir_graph = tem.build_reality_ir_quantum_graph(report)
    raw_nodes = [n for n in ir_graph.nodes if n.symbol_type == "TemRawDensityTomography"]
    assert len(raw_nodes) == 1
    assert raw_nodes[0].category is EpistemicCategory.MODEL


def test_weighted_mcmc_samples_and_custom_target_state() -> None:
    rho_ent = _werner_state(0.85, "bell_psi_minus")
    rho_sep = _werner_state(0.25, "bell_psi_minus")
    ket = tem.resolve_target_state_vector({"target_state": "bell_psi_minus"})
    record = _build_consistent_record(
        [rho_ent, rho_sep],
        experiment_id="tem-weighted-custom-01",
        data_origin="experiment",
        target_state="bell_psi_minus",
        weights=[99.0, 1.0],
        include_corrected=False,
        include_prospective=False,
    )
    record["raw_fidelity"]["target_state"] = "custom_pure_state"
    record["raw_fidelity"]["custom_target_state_amplitudes"] = {
        "real": [float(v) for v in ket.real],
        "imag": [float(v) for v in ket.imag],
    }
    report = tem.audit_tem_tomography_record(record, schema_path=SCHEMA_PATH)
    assert report.entanglement_probability == pytest.approx(0.99, abs=1e-12)
    assert report.ppt_entangled_certified is True


def test_rejects_non_hermitian_density_matrix() -> None:
    rho = _werner_state(0.8, "bell_phi_plus")
    record = _build_consistent_record([rho])
    record["mcmc_reconstruction"]["samples"][0]["real"][0][3] += 0.05
    with pytest.raises(tem.TemPhysicalityError, match="hermiticidade"):
        tem.audit_tem_tomography_record(record, schema_path=SCHEMA_PATH)


def test_rejects_non_unit_trace_density_matrix() -> None:
    rho = _werner_state(0.8, "bell_phi_plus")
    record = _build_consistent_record([rho])
    record["mcmc_reconstruction"]["samples"][0]["real"][0][0] += 0.1
    with pytest.raises(tem.TemPhysicalityError, match="traço unitário"):
        tem.audit_tem_tomography_record(record, schema_path=SCHEMA_PATH)


def test_rejects_non_psd_density_matrix() -> None:
    rho = np.diag([1.2, -0.2, 0.0, 0.0]).astype(np.complex128)
    record = _build_consistent_record([_werner_state(0.8, "bell_phi_plus")])
    record["mcmc_reconstruction"]["samples"][0] = _density_matrix_to_sample(rho)
    with pytest.raises(tem.TemPhysicalityError, match="semidefinida positiva"):
        tem.audit_tem_tomography_record(record, schema_path=SCHEMA_PATH)


def test_rejects_nan_in_density_matrix() -> None:
    record = _build_consistent_record([_werner_state(0.8, "bell_phi_plus")])
    record["mcmc_reconstruction"]["samples"][0]["real"][0][0] = float("nan")
    with pytest.raises((tem.TemPhysicalityError, tem.TemSchemaViolationError)):
        tem.audit_tem_tomography_record(record, validate_json_schema=False)


def test_rejects_authority_eligible_true() -> None:
    record = _build_consistent_record([_werner_state(0.8, "bell_phi_plus")])
    record["authority_eligible"] = True
    with pytest.raises(tem.TemSchemaViolationError):
        tem.audit_tem_tomography_record(record, schema_path=SCHEMA_PATH)
    with pytest.raises(tem.TemEpistemicViolationError):
        tem.audit_tem_tomography_record(record, validate_json_schema=False)


def test_rejects_epistemic_laundering_in_corrected_and_prospective() -> None:
    base = _build_consistent_record([_werner_state(0.8, "bell_phi_plus")])

    bad_corr = copy.deepcopy(base)
    bad_corr["corrected_fidelity"]["epistemic_category"] = "OBSERVATION"
    with pytest.raises(tem.TemSchemaViolationError):
        tem.audit_tem_tomography_record(bad_corr, schema_path=SCHEMA_PATH)
    with pytest.raises(tem.TemEpistemicViolationError):
        tem.audit_tem_tomography_record(bad_corr, validate_json_schema=False)

    bad_prosp = copy.deepcopy(base)
    bad_prosp["prospective_extensions"][0]["epistemic_category"] = "EVIDENCE"
    with pytest.raises(tem.TemSchemaViolationError):
        tem.audit_tem_tomography_record(bad_prosp, schema_path=SCHEMA_PATH)
    with pytest.raises(tem.TemEpistemicViolationError):
        tem.audit_tem_tomography_record(bad_prosp, validate_json_schema=False)

    bad_prosp_claim = copy.deepcopy(base)
    bad_prosp_claim["prospective_extensions"][0]["empirical_claim_allowed"] = True
    with pytest.raises(tem.TemSchemaViolationError):
        tem.audit_tem_tomography_record(bad_prosp_claim, schema_path=SCHEMA_PATH)

    bad_synth = copy.deepcopy(base)
    bad_synth["provenance"]["data_origin"] = "simulation"
    bad_synth["provenance"]["is_synthetic"] = True
    # Mantém raw_fidelity.epistemic_category == "OBSERVATION" -> lavagem epistêmica
    with pytest.raises(tem.TemSchemaViolationError):
        tem.audit_tem_tomography_record(bad_synth, schema_path=SCHEMA_PATH)
    with pytest.raises(tem.TemEpistemicViolationError):
        tem.audit_tem_tomography_record(bad_synth, validate_json_schema=False)


def test_rejects_falsified_ppt_and_fidelity_claims() -> None:
    sep_record = _build_consistent_record([_werner_state(0.25, "bell_phi_plus")])
    assert sep_record["ppt_criterion"]["claimed_entangled"] is False

    falsified_ent = copy.deepcopy(sep_record)
    falsified_ent["ppt_criterion"]["claimed_entangled"] = True
    with pytest.raises(tem.TemConsistencyError, match="claimed_entangled"):
        tem.audit_tem_tomography_record(falsified_ent, schema_path=SCHEMA_PATH)

    falsified_fid = copy.deepcopy(sep_record)
    falsified_fid["raw_fidelity"]["value"] = 0.95
    falsified_fid["raw_fidelity"]["ci_lower"] = 0.90
    falsified_fid["raw_fidelity"]["ci_upper"] = 0.99
    with pytest.raises(tem.TemConsistencyError, match="raw_fidelity.value"):
        tem.audit_tem_tomography_record(falsified_fid, schema_path=SCHEMA_PATH)

    falsified_eig = copy.deepcopy(sep_record)
    falsified_eig["ppt_criterion"]["min_eigenvalue_mean"] = -0.25
    falsified_eig["ppt_criterion"]["min_eigenvalue_ci_lower"] = -0.30
    falsified_eig["ppt_criterion"]["min_eigenvalue_ci_upper"] = -0.20
    with pytest.raises(tem.TemConsistencyError, match="min_eigenvalue_mean"):
        tem.audit_tem_tomography_record(falsified_eig, schema_path=SCHEMA_PATH)


def test_cli_fail_closed_and_success(tmp_path: Path) -> None:
    valid_record = _build_consistent_record([_werner_state(0.8, "bell_phi_plus")])
    in_ok = tmp_path / "valid.json"
    out_ok = tmp_path / "report.json"
    in_ok.write_text(json.dumps(valid_record), encoding="utf-8")

    rc_ok = tem.main([str(in_ok), "--output", str(out_ok), "--schema", str(SCHEMA_PATH)])
    assert rc_ok == 0
    report_json = json.loads(out_ok.read_text(encoding="utf-8"))
    assert report_json["audit_summary"]["ppt_entangled_certified"] is True
    assert report_json["reality_ir_graph"]["active_extensions"] == [
        "RealityIR.Core",
        "RealityIR.Quantum",
    ]

    invalid_record = copy.deepcopy(valid_record)
    invalid_record["authority_eligible"] = True
    in_bad = tmp_path / "invalid.json"
    in_bad.write_text(json.dumps(invalid_record), encoding="utf-8")
    rc_bad = tem.main([str(in_bad), "--schema", str(SCHEMA_PATH)])
    assert rc_bad == 2
