"""Suíte consumidora e de regressão do auditor multiescala EMW (`.s2p` / CSV CST-FEM).

Valida:
- Guardrail 1: rejeição fail-closed de passividade violada ($|S_{11}|^2 + |S_{21}|^2 > 1$)
  e marcação explícita de origem simulada no envelope ``RealityIR.Physical``;
- Parsing Touchstone `.s2p` (`RI`, `MA`, `DB`, unidades `HZ`/`KHZ`/`MHZ`/`GHZ`, multi-linha);
- Parsing CSV CST/FEM (`s11_re`/`s11_im`, `s11_mag`, `s11_db`/`rl_db`, delimitadores `;` e `,`);
- Cálculo exato de $A(\\omega) \\in [0, 1]$, RL (dB), RAB (GHz) com interpolação linear;
- Checagem do limite físico de Rozanov e propagação de incerteza em 3 escalas;
- Disciplina epistêmica (anti-laundering) e validação SHACL / PROV-DM / RO-Crate 1.3.
"""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.emw_multiscale_auditor import (  # noqa: E402
    EmwAuditError,
    EmwMultiscaleAuditor,
    EmwMultiscaleAuditorProtocol,
    EmwSourceFormat,
    EnvironmentalQualificationStatus,
    MultiscaleEmwSpec,
    OperationalQualificationError,
    PassivityViolationError,
    RozanovViolationError,
    SpecimenMatrix,
    TestMatrixType,
    TouchstoneAuditResult,
    TouchstoneParseError,
)
from reality_compiler.ir_contracts import (  # noqa: E402
    DataOrigin,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    EpistemicParser,
    RealityExtension,
)


def _default_spec(
    *,
    design_id: str = "fe3o4-c-foam-v1",
    thickness_mm: float = 2.5,
    static_permeability: float = 1.0,
    pec_backed: bool = True,
) -> MultiscaleEmwSpec:
    return MultiscaleEmwSpec(
        design_id=design_id,
        atomic_electronic_model="dft-fe3o4-dipole-conduction",
        microstructure_model="porous-carbon-aerogel-3d",
        thickness_mm=thickness_mm,
        static_permeability=static_permeability,
        pec_backed=pec_backed,
        uncertainty_atomic=0.015,
        uncertainty_microstructural=0.020,
        uncertainty_macroscopic=0.010,
    )


# ---------------------------------------------------------------------------
# Guardrail 1 — Teste consumidor obrigatório
# ---------------------------------------------------------------------------


def test_s2p_auditor_rejects_non_passive_and_tags_simulation_origin() -> None:
    """Rejeita fail-closed dados `.s2p` não-passivos e marca origem simulada em `RealityIR.Physical`."""
    auditor = EmwMultiscaleAuditor()
    assert isinstance(auditor, EmwMultiscaleAuditorProtocol)
    spec = _default_spec()

    # 1) Arquivo .s2p com violação de passividade (|S11|^2 + |S21|^2 = 0.8^2 + 0.7^2 = 1.13 > 1)
    non_passive_s2p = """
! VNA calibration drift test (non-passive)
# GHZ S MA R 50
8.0   0.20  0.0   0.00  0.0   0.00  0.0   0.20  0.0
10.0  0.80  0.0   0.70  0.0   0.70  0.0   0.80  0.0
12.0  0.15  0.0   0.00  0.0   0.00  0.0   0.15  0.0
"""
    with pytest.raises(PassivityViolationError, match="passividade"):
        auditor.audit_touchstone_s2p(
            non_passive_s2p,
            spec,
            source_id="vna-keysight-pna-01",
            observed_at_utc="2026-12-30T10:00:00Z",
        )

    # Modo diagnóstico (fail_closed=False) ainda registra passive=False e maturidade FALSIFIED
    diag_result = auditor.audit_touchstone_s2p(
        non_passive_s2p,
        spec,
        source_id="vna-keysight-pna-01",
        observed_at_utc="2026-12-30T10:00:00Z",
        fail_closed=False,
    )
    assert diag_result.passive is False
    assert diag_result.max_passivity_sum == pytest.approx(1.13, rel=1e-6)
    assert diag_result.reality_ir_node.maturity is EpistemicMaturity.FALSIFIED
    assert any("passividade" in v.lower() for v in diag_result.violations)

    # 2) Tabela CSV exportada de CST/FEM deve ser marcada como simulação (nunca OBSERVATION/EVIDENCE)
    cst_csv = """
# Exported from CST Studio Suite 2026 (FEM solver)
freq_ghz,s11_re,s11_im
8.0,0.50,0.00
9.0,0.20,0.00
10.0,0.10,0.00
11.0,0.20,0.00
12.0,0.50,0.00
"""
    sim_result = auditor.audit_cst_fem_csv(
        cst_csv,
        spec,
        source_id="cst-studio-run-42",
        observed_at_utc="2026-12-30T10:05:00Z",
    )
    assert isinstance(sim_result, TouchstoneAuditResult)
    assert sim_result.source_format is EmwSourceFormat.CST_FEM_CSV
    assert sim_result.origin is DataOrigin.SIMULATION
    assert sim_result.is_synthetic is True
    assert sim_result.epistemic_category is EpistemicCategory.MODEL
    assert sim_result.passive is True
    assert sim_result.reality_ir_node.extension is RealityExtension.PHYSICAL
    assert sim_result.reality_ir_node.origin is DataOrigin.SIMULATION
    assert sim_result.reality_ir_node.is_synthetic is True
    assert sim_result.reality_ir_node.category is EpistemicCategory.MODEL

    payload = json.loads(sim_result.reality_ir_node.payload_jcs)
    assert payload["origin"] == "simulation"
    assert payload["is_synthetic"] is True

    # Tentativa de lavagem epistêmica (promover simulação CST/FEM a OBSERVATION ou EVIDENCE) falha fail-closed
    parser = EpistemicParser()
    with pytest.raises(EpistemicLaunderingError):
        parser.promote_node(sim_result.reality_ir_node, EpistemicCategory.OBSERVATION)
    with pytest.raises(EpistemicLaunderingError):
        parser.promote_node(sim_result.reality_ir_node, EpistemicCategory.EVIDENCE)

    # Tentativa direta de declarar CSV CST/FEM com origem empírica falha fail-closed
    with pytest.raises(EpistemicLaunderingError):
        auditor.audit_cst_fem_csv(
            cst_csv,
            spec,
            source_id="cst-launder-attempt",
            origin=DataOrigin.EXPERIMENT,
        )

    # .s2p com comentário indicando CST/FEM também é automaticamente marcado como simulação
    sim_s2p = """
! Generated by CST Studio Suite FEM simulation
# GHZ S MA R 50
8.0   0.40  0.0   0.00  0.0   0.00  0.0   0.40  0.0
10.0  0.15  0.0   0.00  0.0   0.00  0.0   0.15  0.0
12.0  0.40  0.0   0.00  0.0   0.00  0.0   0.40  0.0
"""
    sim_s2p_result = auditor.audit_touchstone_s2p(
        sim_s2p,
        spec,
        source_id="cst-touchstone-export",
        observed_at_utc="2026-12-30T10:10:00Z",
    )
    assert sim_s2p_result.origin is DataOrigin.SIMULATION
    assert sim_s2p_result.is_synthetic is True
    assert sim_s2p_result.epistemic_category is EpistemicCategory.MODEL


# ---------------------------------------------------------------------------
# Cálculo de A(ω), RL (dB), RAB (GHz), incerteza multiescala e envelope VNA
# ---------------------------------------------------------------------------


def test_vna_s2p_ri_db_ma_metrics_and_reality_ir_physical_envelope() -> None:
    """Verifica A(ω), RL (dB), RAB (GHz) com interpolação linear e envelope VNA empírico."""
    auditor = EmwMultiscaleAuditor()
    spec = _default_spec(thickness_mm=3.0)

    # S11 em dB: -6 dB em 8 GHz, -10 dB em 9 GHz, -20 dB em 10 GHz, -10 dB em 11 GHz, -6 dB em 12 GHz
    # S21 = -100 dB (~0, PEC-backed)
    # RAB para RL <= -10 dB deve ser exatamente 11.0 - 9.0 = 2.0 GHz
    vna_s2p_db = """
! Measured on calibrated Keysight N5227B VNA
# GHZ S DB R 50
8.0   -6.0   0.0  -100.0  0.0  -100.0  0.0   -6.0   0.0
9.0  -10.0 -30.0  -100.0  0.0  -100.0  0.0  -10.0 -30.0
10.0 -20.0 -90.0  -100.0  0.0  -100.0  0.0  -20.0 -90.0
11.0 -10.0  45.0  -100.0  0.0  -100.0  0.0  -10.0  45.0
12.0  -6.0  10.0  -100.0  0.0  -100.0  0.0   -6.0  10.0
"""
    result = auditor.audit_touchstone_s2p(
        vna_s2p_db,
        spec,
        source_id="vna-n5227b-lab01",
        observed_at_utc="2026-12-30T11:00:00Z",
    )

    assert result.source_format is EmwSourceFormat.TOUCHSTONE_S2P
    assert result.origin is DataOrigin.EXPERIMENT
    assert result.is_synthetic is False
    assert result.epistemic_category is EpistemicCategory.OBSERVATION
    assert result.passive is True
    assert result.rozanov.compliant is True
    assert result.violations == ()

    # Métricas exatas
    assert result.rab_ghz == pytest.approx(2.0, abs=1e-9)
    assert result.min_return_loss_db == pytest.approx(-20.0, abs=1e-6)
    # Em 10 GHz: |S11| = 0.1 -> A(w) = 1 - 0.01 = 0.99
    assert result.max_absorption == pytest.approx(0.99, abs=1e-6)
    # Em 8 GHz: -6 dB -> |S11|^2 = 10^(-6/10) ≈ 0.25118864 -> A(w) ≈ 0.74881136
    assert result.min_absorption == pytest.approx(1.0 - 10.0 ** (-0.6), abs=1e-6)
    for sample in result.samples:
        assert 0.0 <= sample.absorption <= 1.0

    # Propagação de incerteza em quadratura nas 3 camadas: sqrt(0.015^2 + 0.020^2 + 0.010^2)
    expected_unc = math.sqrt(0.015**2 + 0.020**2 + 0.010**2)
    assert result.combined_uncertainty == pytest.approx(expected_unc, rel=1e-12)

    # Envelope RealityIR.Physical + PROV-DM + RO-Crate 1.3
    assert result.reality_ir_node.extension is RealityExtension.PHYSICAL
    assert result.reality_ir_node.observation_digest_sha256 is not None
    assert result.envelope_digest_sha256 == result.reality_ir_graph.canonical_digest_sha256
    prov = result.reality_ir_graph.to_prov_dm()
    assert f"rc:node/{result.reality_ir_node.node_id}" in prov["entity"]
    crate = result.reality_ir_graph.to_ro_crate_1_3()
    assert crate["@context"] == "https://w3id.org/ro/crate/1.3/context"


def test_rab_linear_interpolation_and_ri_multiline_s2p() -> None:
    """Valida formato RI com quebra de linha, unidade MHz e interpolação linear do RAB."""
    auditor = EmwMultiscaleAuditor()
    spec = _default_spec(thickness_mm=4.0)

    # Em 8000 MHz (8 GHz): |S11|=10^(-5/20) -> RL=-5 dB
    # Em 10000 MHz (10 GHz): |S11|=10^(-15/20) -> RL=-15 dB (cruzamento -10 dB em 9 GHz)
    # Em 12000 MHz (12 GHz): |S11|=10^(-5/20) -> RL=-5 dB (cruzamento -10 dB em 11 GHz)
    # RAB interpolado = 11 - 9 = 2.0 GHz
    s5 = 10.0 ** (-5.0 / 20.0)
    s15 = 10.0 ** (-15.0 / 20.0)
    ri_s2p = f"""
# MHZ S RI R 50
8000.0  {s5:.8f} 0.0  0.0 0.0
        0.0 0.0  {s5:.8f} 0.0
10000.0 0.0 {s15:.8f} 0.0 0.0
        0.0 0.0  0.0 {s15:.8f}
12000.0 {s5:.8f} 0.0  0.0 0.0
        0.0 0.0  {s5:.8f} 0.0
"""
    result = auditor.audit_touchstone_s2p(
        ri_s2p,
        spec,
        source_id="vna-ri-multiline",
        observed_at_utc="2026-12-30T11:15:00Z",
    )
    assert result.passive is True
    assert result.rab_ghz == pytest.approx(2.0, abs=1e-6)
    assert result.samples[0].frequency_ghz == pytest.approx(8.0)
    assert result.samples[-1].frequency_ghz == pytest.approx(12.0)


# ---------------------------------------------------------------------------
# Checagem do limite físico de Rozanov
# ---------------------------------------------------------------------------


def test_rozanov_limit_detects_impossible_ultrathin_broadband_absorber() -> None:
    """Detecta violação do limite físico de Rozanov para absorvedor ultrafino de banda larga."""
    auditor = EmwMultiscaleAuditor()
    # Absorvedor não-magnético (mu_s=1) de apenas 0.2 mm afirmando RL = -20 dB de 2 GHz a 18 GHz:
    # lambda_min = 0.016655 m (18 GHz), lambda_max = 0.149896 m (2 GHz)
    # integral ≈ (-ln(0.1)) * (0.149896 - 0.016655) ≈ 2.302585 * 0.133241 ≈ 0.3068 m
    # bound = 2 * pi^2 * 1.0 * 0.0002 m ≈ 0.003948 m (espessura mínima teórica ≈ 15.5 mm >> 0.2 mm)
    thin_spec = _default_spec(
        design_id="impossible-ultrathin-0.2mm",
        thickness_mm=0.2,
        static_permeability=1.0,
        pec_backed=True,
    )
    broadband_csv = """
freq_ghz;rl_db
2.0;-20.0
6.0;-20.0
10.0;-20.0
14.0;-20.0
18.0;-20.0
"""
    result = auditor.audit_cst_fem_csv(
        broadband_csv,
        thin_spec,
        source_id="cst-impossible-claim",
        observed_at_utc="2026-12-30T11:30:00Z",
    )
    assert result.passive is True
    assert result.rozanov.compliant is False
    assert result.rozanov.utilization_ratio > 50.0
    assert result.rozanov.min_thickness_mm > 15.0
    assert result.reality_ir_node.maturity is EpistemicMaturity.FALSIFIED
    assert any("rozanov" in v.lower() for v in result.violations)

    # Com enforce_rozanov_fail_closed=True, deve lançar RozanovViolationError
    with pytest.raises(RozanovViolationError, match="Rozanov"):
        auditor.audit_cst_fem_csv(
            broadband_csv,
            thin_spec,
            source_id="cst-impossible-claim",
            observed_at_utc="2026-12-30T11:30:00Z",
            enforce_rozanov_fail_closed=True,
        )

    # Com espessura fisicamente suficiente (20 mm), o mesmo espectro cumpre o limite de Rozanov
    thick_spec = _default_spec(
        design_id="feasible-broadband-20mm",
        thickness_mm=20.0,
        static_permeability=1.0,
        pec_backed=True,
    )
    ok_result = auditor.audit_cst_fem_csv(
        broadband_csv,
        thick_spec,
        source_id="cst-feasible-design",
        observed_at_utc="2026-12-30T11:35:00Z",
        enforce_rozanov_fail_closed=True,
    )
    assert ok_result.rozanov.compliant is True
    assert ok_result.rozanov.utilization_ratio < 1.0
    assert ok_result.reality_ir_node.maturity is EpistemicMaturity.VERIFIED_IN_SCOPE


# ---------------------------------------------------------------------------
# API de arquivos em disco e casos negativos de parsing / validação
# ---------------------------------------------------------------------------


def test_file_audit_apis_for_s2p_and_csv(tmp_path: Path) -> None:
    """Valida leitura direta de arquivos `.s2p` e `.csv` em disco."""
    auditor = EmwMultiscaleAuditor()
    spec = _default_spec(thickness_mm=3.5)

    s2p_file = tmp_path / "absorber_vna.s2p"
    s2p_file.write_text(
        "# GHZ S MA R 50\n"
        "9.0 0.25 0.0 0.0 0.0 0.0 0.0 0.25 0.0\n"
        "10.0 0.10 0.0 0.0 0.0 0.0 0.0 0.10 0.0\n"
        "11.0 0.25 0.0 0.0 0.0 0.0 0.0 0.25 0.0\n",
        encoding="utf-8",
    )
    csv_file = tmp_path / "absorber_cst.csv"
    csv_file.write_text(
        "Frequency (GHz),|S11|,|S21|\n9.0,0.25,0.0\n10.0,0.10,0.0\n11.0,0.25,0.0\n",
        encoding="utf-8",
    )

    s2p_res = auditor.audit_touchstone_file(s2p_file, spec, observed_at_utc="2026-12-30T12:00:00Z")
    csv_res = auditor.audit_csv_file(csv_file, spec, observed_at_utc="2026-12-30T12:00:00Z")

    assert s2p_res.origin is DataOrigin.EXPERIMENT
    assert csv_res.origin is DataOrigin.SIMULATION
    assert s2p_res.rab_ghz == pytest.approx(csv_res.rab_ghz, rel=1e-9)
    assert s2p_res.max_absorption == pytest.approx(0.99, abs=1e-9)


def test_parse_and_spec_validation_fail_closed() -> None:
    """Entradas malformadas, NaN/Inf, parâmetros não-S e specs inválidos falham fail-closed."""
    auditor = EmwMultiscaleAuditor()
    spec = _default_spec()

    with pytest.raises(EmwAuditError):
        MultiscaleEmwSpec(design_id="bad-thickness", thickness_mm=0.0)
    with pytest.raises(EmwAuditError):
        MultiscaleEmwSpec(design_id="bad-mu", thickness_mm=2.0, static_permeability=0.5)

    # Parâmetro Z em vez de S
    with pytest.raises(TouchstoneParseError, match="parâmetros S"):
        auditor.audit_touchstone_s2p(
            "# GHZ Z RI R 50\n10.0 0.1 0.0 0.0 0.0 0.0 0.0 0.1 0.0\n",
            spec,
            source_id="bad-param",
        )

    # NaN rejeitado
    with pytest.raises(TouchstoneParseError, match="não-finito"):
        auditor.audit_touchstone_s2p(
            "# GHZ S MA R 50\n10.0 NaN 0.0 0.0 0.0 0.0 0.0 0.1 0.0\n",
            spec,
            source_id="nan-sample",
        )

    # Magnitude negativa em MA rejeitada
    with pytest.raises(TouchstoneParseError, match="Magnitude negativa"):
        auditor.audit_touchstone_s2p(
            "# GHZ S MA R 50\n10.0 -0.2 0.0 0.0 0.0 0.0 0.0 0.1 0.0\n",
            spec,
            source_id="neg-mag",
        )

    # Frequência duplicada em CSV rejeitada
    with pytest.raises(TouchstoneParseError, match="duplicada"):
        auditor.audit_cst_fem_csv(
            "freq_ghz,s11_mag\n10.0,0.2\n10.0,0.3\n",
            spec,
            source_id="dup-freq",
        )

    # Amostra não-PEC sem S21 no CSV rejeitada
    non_pec_spec = _default_spec(pec_backed=False)
    with pytest.raises(TouchstoneParseError, match="S21"):
        auditor.audit_cst_fem_csv(
            "freq_ghz,s11_mag\n10.0,0.2\n11.0,0.2\n",
            non_pec_spec,
            source_id="missing-s21",
        )


# ---------------------------------------------------------------------------
# Guardrail 1 (EMW-I05 / Frente 8 FCN@CAs) — VNA em parafina != qualificação operacional
# ---------------------------------------------------------------------------


def test_fcn_cas_paraffin_vna_blocks_operational_coating_promotion() -> None:
    """Guardrail EMW-I05: bloqueia promoção de VNA em parafina (FCN@CAs) a revestimento estrutural qualificado."""
    auditor = EmwMultiscaleAuditor()

    fcn_cas_paraffin_s2p = """
! Measured on coaxial VNA: FCN@CAs dispersed in paraffin matrix (doi:10.1016/j.jallcom.2026.193449)
# GHZ S DB R 50
8.0   -8.0   0.0  -100.0  0.0  -100.0  0.0   -8.0   0.0
10.0 -22.0 -45.0  -100.0  0.0  -100.0  0.0  -22.0 -45.0
12.0  -8.0  15.0  -100.0  0.0  -100.0  0.0   -8.0  15.0
"""

    # 1) Uso legítimo de bancada em parafina (claim_operational_qualification=False):
    # aceito como observação experimental, porém com operational_qualification_authorized=False.
    bench_spec = MultiscaleEmwSpec(
        design_id="fcn-cas-paraffin-vna-frente8",
        atomic_electronic_model="multimetal-fcn-carbon-aerogel-dft",
        microstructure_model="paraffin-dispersed-aerogel-coaxial-ring",
        thickness_mm=2.5,
        static_permeability=1.0,
        pec_backed=True,
        test_matrix_type=TestMatrixType.PARAFFIN_LAB_COMPOSITE,
        claim_operational_qualification=False,
    )
    bench_result = auditor.audit_touchstone_s2p(
        fcn_cas_paraffin_s2p,
        bench_spec,
        source_id="vna-coaxial-fcn-cas-paraffin",
        observed_at_utc="2026-12-30T14:00:00Z",
    )
    assert bench_result.origin is DataOrigin.EXPERIMENT
    assert bench_result.epistemic_category is EpistemicCategory.OBSERVATION
    assert bench_result.test_matrix_type is TestMatrixType.PARAFFIN_LAB_COMPOSITE
    assert bench_result.operational_qualification_authorized is False
    assert bench_result.reality_ir_node.maturity is EpistemicMaturity.VERIFIED_IN_SCOPE

    bench_payload = json.loads(bench_result.reality_ir_node.payload_jcs)
    assert bench_payload["epistemic_governance"]["invariant_id"] == "EMW-I05"
    assert bench_payload["epistemic_governance"]["test_matrix_type"] == "paraffin_lab_composite"
    assert bench_payload["epistemic_governance"]["operational_qualification_authorized"] is False

    # 2) Tentativa de promover amostra FCN@CAs em parafina a qualificação operacional falha fail-closed,
    # mesmo declarando todas as flags ambientais como True.
    full_env = EnvironmentalQualificationStatus(
        thermal_cycling_qualified=True,
        humidity_qualified=True,
        oxidation_resistance_qualified=True,
        industrial_tolerance_qualified=True,
    )
    promoted_paraffin_spec = MultiscaleEmwSpec(
        design_id="fcn-cas-paraffin-promoted",
        atomic_electronic_model="multimetal-fcn-carbon-aerogel-dft",
        microstructure_model="paraffin-dispersed-aerogel-coaxial-ring",
        thickness_mm=2.5,
        test_matrix_type=TestMatrixType.PARAFFIN_LAB_COMPOSITE,
        environmental_qualification=full_env,
        claim_operational_qualification=True,
    )
    with pytest.raises(OperationalQualificationError, match="EMW-I05"):
        auditor.audit_touchstone_s2p(
            fcn_cas_paraffin_s2p,
            promoted_paraffin_spec,
            source_id="vna-coaxial-fcn-cas-paraffin",
            observed_at_utc="2026-12-30T14:05:00Z",
        )

    # Modo diagnóstico (fail_closed=False) registra FALSIFIED e operational_qualification_authorized=False
    diag_result = auditor.audit_touchstone_s2p(
        fcn_cas_paraffin_s2p,
        promoted_paraffin_spec,
        source_id="vna-coaxial-fcn-cas-paraffin",
        observed_at_utc="2026-12-30T14:05:00Z",
        fail_closed=False,
    )
    assert diag_result.operational_qualification_authorized is False
    assert diag_result.reality_ir_node.maturity is EpistemicMaturity.FALSIFIED
    assert any("EMW-I05" in v for v in diag_result.violations)

    # 3) Anti-spoofing: .s2p com comentário de parafina/FCN@CAs ainda é bloqueado mesmo se
    # test_matrix_type for declarado como STRUCTURAL_COATING_QUALIFIED.
    spoofed_structural_spec = MultiscaleEmwSpec(
        design_id="fcn-cas-spoofed-structural",
        atomic_electronic_model="multimetal-fcn-carbon-aerogel-dft",
        microstructure_model="structural-coating-claim",
        thickness_mm=2.5,
        test_matrix_type=TestMatrixType.STRUCTURAL_COATING_QUALIFIED,
        environmental_qualification=full_env,
        claim_operational_qualification=True,
    )
    with pytest.raises(OperationalQualificationError, match="parafina"):
        auditor.audit_touchstone_s2p(
            fcn_cas_paraffin_s2p,
            spoofed_structural_spec,
            source_id="vna-spoofed-structural",
            observed_at_utc="2026-12-30T14:10:00Z",
        )

    # 4) Revestimento estrutural sem qualificação ambiental completa é bloqueado fail-closed.
    structural_vna_s2p = """
! Measured on calibrated Keysight N5227B VNA: structural aerospace coating panel
# GHZ S DB R 50
8.0   -8.0   0.0  -100.0  0.0  -100.0  0.0   -8.0   0.0
10.0 -22.0 -45.0  -100.0  0.0  -100.0  0.0  -22.0 -45.0
12.0  -8.0  15.0  -100.0  0.0  -100.0  0.0   -8.0  15.0
"""
    incomplete_env_spec = MultiscaleEmwSpec(
        design_id="structural-coating-missing-oxidation",
        atomic_electronic_model="sic-c-ceramic-matrix",
        microstructure_model="qualified-panel-laminate",
        thickness_mm=2.5,
        test_matrix_type=TestMatrixType.STRUCTURAL_COATING_QUALIFIED,
        environmental_qualification=EnvironmentalQualificationStatus(
            thermal_cycling_qualified=True,
            humidity_qualified=True,
            oxidation_resistance_qualified=False,
            industrial_tolerance_qualified=True,
        ),
        claim_operational_qualification=True,
    )
    with pytest.raises(OperationalQualificationError, match="oxidation_resistance_qualified"):
        auditor.audit_touchstone_s2p(
            structural_vna_s2p,
            incomplete_env_spec,
            source_id="vna-structural-incomplete",
            observed_at_utc="2026-12-30T14:15:00Z",
        )

    # 5) Simulação CST/FEM nunca pode ser promovida a qualificação operacional, mesmo com
    # STRUCTURAL_COATING_QUALIFIED e flags ambientais completas.
    cst_csv = "freq_ghz,s11_mag\n8.0,0.40\n10.0,0.10\n12.0,0.40\n"
    with pytest.raises(OperationalQualificationError, match="EMW-I05"):
        auditor.audit_cst_fem_csv(
            cst_csv,
            spoofed_structural_spec,
            source_id="cst-structural-attempt",
            observed_at_utc="2026-12-30T14:20:00Z",
        )

    # 6) Revestimento estrutural empírico com todas as 4 qualificações ambientais aprovadas passa.
    qualified_result = auditor.audit_touchstone_s2p(
        structural_vna_s2p,
        spoofed_structural_spec,
        source_id="vna-structural-qualified-panel",
        observed_at_utc="2026-12-30T14:25:00Z",
    )
    assert qualified_result.test_matrix_type is TestMatrixType.STRUCTURAL_COATING_QUALIFIED
    assert qualified_result.operational_qualification_authorized is True
    assert qualified_result.reality_ir_node.maturity is EpistemicMaturity.VERIFIED_IN_SCOPE
    qualified_payload = json.loads(qualified_result.reality_ir_node.payload_jcs)
    assert qualified_payload["epistemic_governance"]["operational_qualification_authorized"] is True


def test_fcn_cas_paraffin_specimen_matrix_and_epistemic_node_metadata() -> None:
    """EMW-I05: valida aliases depreciados specimen_matrix/operational_qualification_claimed e fronteira MT50apLf6HA."""
    auditor = EmwMultiscaleAuditor()

    # Dados VNA de bancada representativos de FCN@CAs (Wu et al., J. Alloys Compd. 2027,
    # doi:10.1016/j.jallcom.2026.193449) disperso em matriz de parafina (banda X, 2.5 mm).
    fcn_cas_vna_s2p = """
! VNA coaxial line measurement of FCN@CAs dispersed in paraffin wax (doi:10.1016/j.jallcom.2026.193449)
# GHZ S DB R 50
8.0   -8.0   0.0  -100.0  0.0  -100.0  0.0   -8.0   0.0
10.0 -22.0 -45.0  -100.0  0.0  -100.0  0.0  -22.0 -45.0
12.0  -9.0  15.0  -100.0  0.0  -100.0  0.0   -9.0  15.0
"""
    structural_panel_vna_s2p = """
! Measured on calibrated Keysight N5227B VNA: structural aerospace coating panel
# GHZ S DB R 50
8.0   -8.0   0.0  -100.0  0.0  -100.0  0.0   -8.0   0.0
10.0 -22.0 -45.0  -100.0  0.0  -100.0  0.0  -22.0 -45.0
12.0  -9.0  15.0  -100.0  0.0  -100.0  0.0   -9.0  15.0
"""

    # 1) Medição VNA de bancada em parafina via aliases depreciados emite DeprecationWarning,
    # converge para test_matrix_type=PARAFFIN_LAB_COMPOSITE e trava operational_qualification_authorized=False.
    with pytest.warns(DeprecationWarning, match="depreciado"):
        paraffin_bench_spec = MultiscaleEmwSpec(
            design_id="fcn-cas-paraffin-vna-2027",
            thickness_mm=2.5,
            atomic_electronic_model="multiscale-entropy-FeCoNi-carbon-aerogel",
            microstructure_model="paraffin-dispersed-porous-aerogel-coaxial-ring",
            specimen_matrix=SpecimenMatrix.PARAFFIN_LAB_COMPOSITE,
            operational_qualification_claimed=False,
        )
    assert paraffin_bench_spec.test_matrix_type is TestMatrixType.PARAFFIN_LAB_COMPOSITE
    assert paraffin_bench_spec.claim_operational_qualification is False
    bench_result = auditor.audit_touchstone_s2p(
        fcn_cas_vna_s2p,
        paraffin_bench_spec,
        source_id="vna:fcn-cas-paraffin-coaxial-01",
        observed_at_utc="2027-01-02T12:00:00Z",
    )
    assert bench_result.origin is DataOrigin.EXPERIMENT
    assert bench_result.epistemic_category is EpistemicCategory.OBSERVATION
    node_meta = json.loads(bench_result.reality_ir_node.metadata_jcs)
    node_payload = json.loads(bench_result.reality_ir_node.payload_jcs)
    assert node_meta["emw_invariant"] == "EMW-I05"
    assert node_meta["specimen_matrix"] == "paraffin_lab_composite"
    assert node_meta["test_matrix_type"] == "paraffin_lab_composite"
    assert node_meta["operational_qualification_claimed"] is False
    assert node_meta["operational_qualification_authorized"] is False
    assert node_meta["industrial_qualification_boundary"] == "MT50apLf6HA"
    assert node_payload["epistemic_governance"]["specimen_matrix"] == "paraffin_lab_composite"
    assert node_payload["epistemic_governance"]["operational_qualification_authorized"] is False

    # 2) Adversarial: reivindicar qualificação operacional a partir de medição VNA em parafina
    # converge para o gate EMW-I05 fail-closed (OperationalQualificationError / EpistemicLaunderingError).
    with pytest.warns(DeprecationWarning, match="depreciado"):
        promoted_paraffin_spec = MultiscaleEmwSpec(
            design_id="fcn-cas-paraffin-launder-attempt",
            thickness_mm=2.5,
            atomic_electronic_model="multiscale-entropy-FeCoNi-carbon-aerogel",
            microstructure_model="paraffin-dispersed-porous-aerogel-coaxial-ring",
            specimen_matrix="paraffin_lab_composite",
            operational_qualification_claimed=True,
        )
    with pytest.raises(EpistemicLaunderingError, match="EMW-I05"):
        auditor.audit_touchstone_s2p(
            fcn_cas_vna_s2p,
            promoted_paraffin_spec,
            source_id="vna:fcn-cas-paraffin-coaxial-01",
            observed_at_utc="2027-01-02T12:05:00Z",
        )
    diag_paraffin_result = auditor.audit_touchstone_s2p(
        fcn_cas_vna_s2p,
        promoted_paraffin_spec,
        source_id="vna:fcn-cas-paraffin-coaxial-01",
        observed_at_utc="2027-01-02T12:05:00Z",
        fail_closed=False,
    )
    assert diag_paraffin_result.operational_qualification_authorized is False
    assert diag_paraffin_result.reality_ir_node.maturity is EpistemicMaturity.FALSIFIED
    assert any("EMW-I05" in v and "MT50apLf6HA" in v for v in diag_paraffin_result.violations)

    # 3) Adversarial: simulação CST/FEM em painel estrutural não pode reivindicar qualificação operacional.
    full_env = EnvironmentalQualificationStatus(
        thermal_cycling_qualified=True,
        humidity_qualified=True,
        oxidation_resistance_qualified=True,
        industrial_tolerance_qualified=True,
    )
    with pytest.warns(DeprecationWarning, match="depreciado"):
        structural_panel_spec = MultiscaleEmwSpec(
            design_id="fcn-cas-structural-panel-v1",
            thickness_mm=2.5,
            atomic_electronic_model="multiscale-entropy-FeCoNi-carbon-aerogel",
            microstructure_model="structural-aerogel-coating-panel",
            specimen_matrix=SpecimenMatrix.STRUCTURAL_PANEL,
            environmental_qualification=full_env,
            operational_qualification_claimed=True,
        )
    cst_csv = "freq_ghz,rl_db\n8.0,-8.0\n10.0,-22.0\n12.0,-9.0\n"
    with pytest.raises(EpistemicLaunderingError, match="EMW-I05"):
        auditor.audit_cst_fem_csv(
            cst_csv,
            structural_panel_spec,
            source_id="cst:fcn-cas-panel-sim",
            observed_at_utc="2027-01-02T12:10:00Z",
        )

    # 4) Positivo: painel estrutural medido em VNA empírico sem parafina, com passividade,
    # Rozanov e todas as 4 qualificações ambientais conformes converge para authorized=True.
    panel_result = auditor.audit_touchstone_s2p(
        structural_panel_vna_s2p,
        structural_panel_spec,
        source_id="vna:fcn-cas-structural-panel-01",
        observed_at_utc="2027-01-02T12:15:00Z",
    )
    panel_meta = json.loads(panel_result.reality_ir_node.metadata_jcs)
    assert panel_meta["specimen_matrix"] == "structural_panel"
    assert panel_meta["test_matrix_type"] == "structural_coating_qualified"
    assert panel_meta["operational_qualification_claimed"] is True
    assert panel_meta["claim_operational_qualification"] is True
    assert panel_meta["operational_qualification_authorized"] is True

    # 5) Validação de interface: specimen_matrix inválido e flag não-booleana falham fail-closed.
    with (
        pytest.warns(DeprecationWarning, match="specimen_matrix"),
        pytest.raises(EmwAuditError, match="specimen_matrix inválido"),
    ):
        MultiscaleEmwSpec(
            design_id="bad-matrix",
            thickness_mm=2.5,
            specimen_matrix="unknown_matrix",
        )
    with (
        pytest.warns(DeprecationWarning, match="operational_qualification_claimed"),
        pytest.raises(EmwAuditError, match="operational_qualification_claimed"),
    ):
        MultiscaleEmwSpec(
            design_id="bad-op-flag",
            thickness_mm=2.5,
            operational_qualification_claimed="yes",  # type: ignore[arg-type]
        )


def test_emw_i05_blocks_rodada8_deprecated_alias_bypass_fail_closed() -> None:
    """Guardrail 1 (Rodada 8): bloqueia fail-closed o bypass EMW-I05 via aliases depreciados sob python -O."""
    auditor = EmwMultiscaleAuditor()
    paraffin_rodada8_s2p = """
! FCN@CAs paraffin lab composite 30 wt% VNA measurement
# GHZ S DB R 50
8.0   -8.0   0.0  -100.0  0.0  -100.0  0.0   -8.0   0.0
10.0 -22.0 -45.0  -100.0  0.0  -100.0  0.0  -22.0 -45.0
12.0  -9.0  15.0  -100.0  0.0  -100.0  0.0   -9.0  15.0
"""
    unqualified_env = EnvironmentalQualificationStatus(
        thermal_cycling_qualified=False,
        humidity_qualified=False,
        oxidation_resistance_qualified=False,
        industrial_tolerance_qualified=False,
    )

    # 1) Combinação adversarial exata da Rodada 8:
    # specimen_matrix=FREE_STANDING_COUPON + operational_qualification_claimed=True +
    # test_matrix_type=PARAFFIN_LAB_COMPOSITE + environmental_qualification=False.
    # Deve falhar fail-closed imediatamente por conflito entre specimen_matrix e test_matrix_type.
    with (
        pytest.warns(DeprecationWarning, match="depreciado"),
        pytest.raises(EmwAuditError, match="Conflito fail-closed EMW-I05"),
    ):
        MultiscaleEmwSpec(
            design_id="rodada8-bypass-conflict",
            thickness_mm=2.5,
            atomic_electronic_model="multiscale-entropy-FeCoNi-carbon-aerogel",
            microstructure_model="paraffin-dispersed-porous-aerogel-coaxial-ring",
            test_matrix_type=TestMatrixType.PARAFFIN_LAB_COMPOSITE,
            environmental_qualification=unqualified_env,
            specimen_matrix=SpecimenMatrix.FREE_STANDING_COUPON,
            operational_qualification_claimed=True,
        )

    # 2) Conflito entre claim_operational_qualification e operational_qualification_claimed também falha fail-closed.
    with (
        pytest.warns(DeprecationWarning, match="operational_qualification_claimed"),
        pytest.raises(EmwAuditError, match="Conflito fail-closed EMW-I05"),
    ):
        MultiscaleEmwSpec(
            design_id="rodada8-flag-conflict",
            thickness_mm=2.5,
            claim_operational_qualification=False,
            operational_qualification_claimed=True,
        )

    # 3) Mesmo omitindo test_matrix_type (evitando conflito no construtor), FREE_STANDING_COUPON +
    # operational_qualification_claimed=True + env=False + comentário de parafina no .s2p
    # converge para o gate EMW-I05 e falha fail-closed.
    with pytest.warns(DeprecationWarning, match="depreciado"):
        coupon_alias_spec = MultiscaleEmwSpec(
            design_id="rodada8-coupon-alias-bypass",
            thickness_mm=2.5,
            atomic_electronic_model="multiscale-entropy-FeCoNi-carbon-aerogel",
            microstructure_model="paraffin-dispersed-porous-aerogel-coaxial-ring",
            environmental_qualification=unqualified_env,
            specimen_matrix=SpecimenMatrix.FREE_STANDING_COUPON,
            operational_qualification_claimed=True,
        )
    assert coupon_alias_spec.test_matrix_type is TestMatrixType.EPOXY_LAB_COUPON
    assert coupon_alias_spec.claim_operational_qualification is True

    with pytest.raises(OperationalQualificationError, match="EMW-I05"):
        auditor.audit_touchstone_s2p(
            paraffin_rodada8_s2p,
            coupon_alias_spec,
            source_id="vna:rodada8-bypass",
            observed_at_utc="2027-01-02T13:00:00Z",
        )
    coupon_diag = auditor.audit_touchstone_s2p(
        paraffin_rodada8_s2p,
        coupon_alias_spec,
        source_id="vna:rodada8-bypass",
        observed_at_utc="2027-01-02T13:00:00Z",
        fail_closed=False,
    )
    assert coupon_diag.operational_qualification_authorized is False
    assert coupon_diag.reality_ir_node.maturity is EpistemicMaturity.FALSIFIED
    assert len(coupon_diag.violations) >= 3
    assert any("epoxy_lab_coupon" in v for v in coupon_diag.violations)
    assert any("parafina" in v for v in coupon_diag.violations)
    assert any("thermal_cycling_qualified" in v for v in coupon_diag.violations)

    # 4) Mesmo declarando specimen_matrix=STRUCTURAL_PANEL + operational_qualification_claimed=True,
    # sem qualificação ambiental completa e com comentário de parafina no .s2p, falha fail-closed.
    with pytest.warns(DeprecationWarning, match="depreciado"):
        structural_unqualified_spec = MultiscaleEmwSpec(
            design_id="rodada8-structural-unqualified",
            thickness_mm=2.5,
            environmental_qualification=unqualified_env,
            specimen_matrix=SpecimenMatrix.STRUCTURAL_PANEL,
            operational_qualification_claimed=True,
        )
    with pytest.raises(OperationalQualificationError, match="EMW-I05"):
        auditor.audit_touchstone_s2p(
            paraffin_rodada8_s2p,
            structural_unqualified_spec,
            source_id="vna:rodada8-structural-unqualified",
            observed_at_utc="2027-01-02T13:05:00Z",
        )
    structural_diag = auditor.audit_touchstone_s2p(
        paraffin_rodada8_s2p,
        structural_unqualified_spec,
        source_id="vna:rodada8-structural-unqualified",
        observed_at_utc="2027-01-02T13:05:00Z",
        fail_closed=False,
    )
    assert structural_diag.operational_qualification_authorized is False
    assert structural_diag.reality_ir_node.maturity is EpistemicMaturity.FALSIFIED
    assert any("parafina" in v for v in structural_diag.violations)
    assert any("qualificação ambiental" in v for v in structural_diag.violations)
