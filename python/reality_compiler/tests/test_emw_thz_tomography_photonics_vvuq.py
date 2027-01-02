"""Testes de consumidor e validação fail-closed VVUQ para `emw_thz_tomography_photonics` (Frentes 9–11).

Verifica sob `python -O`:
- THZ-TP-I01: bloqueio de `optical_lspr`/`optical_spp` em estruturas metálicas THz;
- THZ-TP-I02: bloqueio de confocal cromática (175–525 GHz) como `radon_thz_ct` e lentes/meta-guias como metassuperfície;
- THZ-TP-I03: governança obrigatória `DL-CT` (`CNN-PGD` / `X-CTReNet`: UQ, OOD, physics constraints, HITL);
- THZ-TP-I04: bloqueio de promoção e omissão de lacunas em `NARRATIVE_REVIEW` e `ABSTRACT_ONLY` (Frentes 9–11);
- THZ-TP-I05: declaração obrigatória de `strict_separation_from` (`3GLRNV1z9q4`, `MT50apLf6HA`);
- THZ-TP-I06: 0 `assert` em produção e 0 regex ancorada com `$` (uso de `\\A...\\Z` + `fullmatch`);
- Emissão determinística em `RealityIR.Physical` com digest SHA-256 JCS.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.emw_thz_tomography_photonics_contracts import (  # noqa: E402
    EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID,
    EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID,
    IDENTIFIER_REGEX,
    REQUIRED_SEPARATION_LOOPS,
    ThzAbstractReviewPromotionError,
    ThzDeclaredModality,
    ThzDeclaredOpticsClass,
    ThzDlCtArchitecture,
    ThzDlCtGovernanceError,
    ThzDlCtGovernanceSpec,
    ThzEvidenceOrigin,
    ThzModalityConflationError,
    ThzOpticsPhysicalType,
    ThzPhysicsTerminologySpec,
    ThzPolymerWaveguideSpec,
    ThzResonanceMechanism,
    ThzScopeBoundarySpec,
    ThzScopeBoundaryViolationError,
    ThzStructureMaterialClass,
    ThzTerminologyViolationError,
    ThzTomographyModalitySpec,
    ThzTomographyPhotonicsArtifact,
    ThzTomographyPhotonicsEmitterProtocol,
    ThzTomographyPhotonicsFront,
    ThzTomographyPhotonicsValidator,
    ThzTomographyPhotonicsValidatorProtocol,
    ThzTomographyPhysicalMechanism,
    ThzVo2QclSpec,
)
from reality_compiler.ir_contracts import (  # noqa: E402
    EpistemicCategory,
    EpistemicMaturity,
    ObservationGateway,
    RealityExtension,
)


def _make_front_9_dl_ct_artifact(
    *,
    dl_ct_arch: ThzDlCtArchitecture = ThzDlCtArchitecture.CNN_PGD,
    uq: bool = True,
    ood: bool = True,
    physics_constraints: bool = True,
    hitl: bool = True,
    clinical_qualified: bool = False,
    declared_modality: ThzDeclaredModality = ThzDeclaredModality.CHROMATIC_CONFOCAL_DEPTH_SECTIONING,
    declared_optics: ThzDeclaredOpticsClass = ThzDeclaredOpticsClass.PLANAR_DIFFRACTIVE_LENS,
) -> ThzTomographyPhotonicsArtifact:
    return ThzTomographyPhotonicsArtifact(
        artifact_id="thz-tp-f9-dlct-01",
        front=ThzTomographyPhotonicsFront.FRONT_9_THZ_TOMOGRAPHY_METASURFACE,
        reference_citation="Sun, Zhang & Jing — Narrative Review on THz Metasurface Tomography",
        evidence_origin=ThzEvidenceOrigin.NARRATIVE_REVIEW,
        epistemic_category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.TESTED,
        source_id="narrative-review-sun-zhang-jing",
        metric_value=0.35,
        metric_uncertainty=0.02,
        metric_unit="THz",
        physics_terminology=ThzPhysicsTerminologySpec(
            structure_material_class=ThzStructureMaterialClass.DIELECTRIC,
            material_identity="Si",
            resonance_mechanism=ThzResonanceMechanism.MIE,
            freq_min_thz=0.175,
            freq_max_thz=0.525,
        ),
        authority_eligible=False,
        component_qualified=False,
        tomography_modality=ThzTomographyModalitySpec(
            physical_mechanism=ThzTomographyPhysicalMechanism.CHROMATIC_CONFOCAL_AXIAL_MULTIPLEXING,
            declared_modality=declared_modality,
            optics_physical_type=ThzOpticsPhysicalType.PLANAR_DIFFRACTIVE_LENS,
            declared_optics_class=declared_optics,
            freq_min_ghz=175.0,
            freq_max_ghz=525.0,
        ),
        dl_ct_governance=ThzDlCtGovernanceSpec(
            pipeline_architecture=dl_ct_arch,
            uncertainty_quantification=uq,
            ood_detection=ood,
            physics_constraints_enforced=physics_constraints,
            human_in_the_loop_required=hitl,
            simple_phantom_or_poc_only=True,
            clinical_or_industrial_qualified=clinical_qualified,
        ),
        disclosed_gaps=(
            "simple_phantoms_and_poc_only",
            "no_clinical_or_industrial_qualification",
        ),
    )


def _make_front_10_polymer_abstract_artifact(
    *,
    authority_eligible: bool = False,
    component_qualified: bool = False,
    disclosed_gaps: tuple[str, ...] = (
        "full_bibliographic_citation",
        "q_factor_values",
        "insertion_loss_db_per_cm",
        "polymer_fabrication_tolerances",
    ),
    scope_boundary: ThzScopeBoundarySpec | None = None,
) -> ThzTomographyPhotonicsArtifact:
    return ThzTomographyPhotonicsArtifact(
        artifact_id="thz-tp-f10-polymer-abstract-01",
        front=ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING,
        reference_citation="ABSTRACT_ONLY — THz polymer waveguides and high-Q ring resonators",
        evidence_origin=ThzEvidenceOrigin.ABSTRACT_ONLY,
        epistemic_category=EpistemicCategory.HYPOTHESIS,
        maturity=EpistemicMaturity.TESTED,
        source_id="abstract-only-polymer-thz",
        metric_value=0.28,
        metric_uncertainty=0.01,
        metric_unit="THz",
        physics_terminology=ThzPhysicsTerminologySpec(
            structure_material_class=ThzStructureMaterialClass.DIELECTRIC,
            material_identity="POLYMER_DIELECTRIC",
            resonance_mechanism=ThzResonanceMechanism.FABRY_PEROT,
            freq_min_thz=0.22,
            freq_max_thz=0.33,
        ),
        authority_eligible=authority_eligible,
        component_qualified=component_qualified,
        polymer_waveguide=ThzPolymerWaveguideSpec(
            component_type="HIGH_Q_POLYMER_RING_RESONATOR",
        ),
        disclosed_gaps=disclosed_gaps,
        scope_boundary=scope_boundary if scope_boundary is not None else ThzScopeBoundarySpec(),
    )


def _make_front_11_vo2_qcl_abstract_artifact(
    *,
    authority_eligible: bool = False,
    component_qualified: bool = False,
    resonance_mechanism: ThzResonanceMechanism = ThzResonanceMechanism.GEOMETRIC_RESONANCE,
    disclosed_gaps: tuple[str, ...] = (
        "full_bibliographic_citation",
        "output_power_and_smsr",
        "spectral_linewidth",
        "vo2_electrical_thermal_cycling",
    ),
) -> ThzTomographyPhotonicsArtifact:
    return ThzTomographyPhotonicsArtifact(
        artifact_id="thz-tp-f11-vo2-qcl-abstract-01",
        front=ThzTomographyPhotonicsFront.FRONT_11_THZ_VO2_QCL,
        reference_citation="ABSTRACT_ONLY — VO2-tuned single-mode THz QCL with asymmetric DBR",
        evidence_origin=ThzEvidenceOrigin.ABSTRACT_ONLY,
        epistemic_category=EpistemicCategory.PREDICTION,
        maturity=EpistemicMaturity.TESTED,
        source_id="abstract-only-vo2-qcl-sim",
        metric_value=3.0,
        metric_uncertainty=0.05,
        metric_unit="THz",
        physics_terminology=ThzPhysicsTerminologySpec(
            structure_material_class=ThzStructureMaterialClass.METALLIC,
            material_identity="Au",
            resonance_mechanism=resonance_mechanism,
            freq_min_thz=2.8,
            freq_max_thz=3.2,
        ),
        authority_eligible=authority_eligible,
        component_qualified=component_qualified,
        vo2_qcl=ThzVo2QclSpec(
            discrete_dbr_tuning_ghz=41.0,
            vo2_continuous_tuning_ghz=9.0,
        ),
        disclosed_gaps=disclosed_gaps,
    )


# ---------------------------------------------------------------------------
# Guardrail 1: Teste consumidor obrigatório
# ---------------------------------------------------------------------------


def test_reality_ir_blocks_dl_ct_without_uq_and_vo2_qcl_abstract_promotion() -> None:
    """Bloqueia DL-CT sem UQ (THZ-TP-I03) e promoção de QCL VO2 ABSTRACT_ONLY (THZ-TP-I04)."""
    validator = ThzTomographyPhotonicsValidator()

    # 1. Bloqueia CNN-PGD e X-CTReNet sem uncertainty_quantification=True
    for arch in (ThzDlCtArchitecture.CNN_PGD, ThzDlCtArchitecture.X_CTRENET):
        dl_ct_no_uq = _make_front_9_dl_ct_artifact(dl_ct_arch=arch, uq=False)
        with pytest.raises(ThzDlCtGovernanceError, match="THZ-TP-I03"):
            validator.emit_reality_ir_physical(dl_ct_no_uq)

    # 2. Bloqueia promoção de QCL THz VO2 ABSTRACT_ONLY para authority_eligible / component_qualified / EVIDENCE
    vo2_authority = _make_front_11_vo2_qcl_abstract_artifact(authority_eligible=True)
    with pytest.raises(ThzAbstractReviewPromotionError, match="THZ-TP-I04"):
        validator.emit_reality_ir_physical(vo2_authority)

    vo2_qualified = _make_front_11_vo2_qcl_abstract_artifact(component_qualified=True)
    with pytest.raises(ThzAbstractReviewPromotionError, match="THZ-TP-I04"):
        validator.emit_reality_ir_physical(vo2_qualified)

    vo2_valid_abstract = _make_front_11_vo2_qcl_abstract_artifact()
    with pytest.raises(ThzAbstractReviewPromotionError, match="THZ-TP-I04"):
        validator.promote_to_empirical_evidence(vo2_valid_abstract)


# ---------------------------------------------------------------------------
# Emissão determinística em RealityIR.Physical com digest JCS
# ---------------------------------------------------------------------------


def test_emits_reality_ir_physical_with_deterministic_jcs_digest_for_fronts_9_10_11() -> None:
    """Emite EpistemicNode em RealityIR.Physical com digest SHA-256 JCS determinístico para Frentes 9–11."""
    validator = ThzTomographyPhotonicsValidator()
    if not isinstance(validator, ThzTomographyPhotonicsValidatorProtocol):
        pytest.fail("Validador não satisfaz ThzTomographyPhotonicsValidatorProtocol.")
    if not isinstance(validator, ThzTomographyPhotonicsEmitterProtocol):
        pytest.fail("Validador não satisfaz ThzTomographyPhotonicsEmitterProtocol.")

    for artifact in (
        _make_front_9_dl_ct_artifact(),
        _make_front_10_polymer_abstract_artifact(),
        _make_front_11_vo2_qcl_abstract_artifact(),
    ):
        res_a = validator.emit_reality_ir_physical(artifact)
        res_b = validator.emit_reality_ir_physical(artifact)

        if res_a.node.extension is not RealityExtension.PHYSICAL:
            pytest.fail(f"Extensão inesperada: {res_a.node.extension!r}")
        if res_a.contract_id != EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID:
            pytest.fail(f"contract_id inesperado: {res_a.contract_id!r}")
        if res_a.profile_id != EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID:
            pytest.fail(f"profile_id inesperado: {res_a.profile_id!r}")
        if len(res_a.jcs_digest_sha256) != 64:
            pytest.fail(f"Digest JCS inválido: {res_a.jcs_digest_sha256!r}")
        if res_a.jcs_digest_sha256 != res_b.jcs_digest_sha256:
            pytest.fail("Digest JCS não determinístico entre emissões idênticas.")
        if not REQUIRED_SEPARATION_LOOPS.issubset(set(res_a.strict_separation_from)):
            pytest.fail(f"strict_separation_from incompleto: {res_a.strict_separation_from}")


# ---------------------------------------------------------------------------
# Testes adversariais THZ-TP-I01..I06 e promoção experimental legítima
# ---------------------------------------------------------------------------


def test_thz_tp_i01_blocks_optical_lspr_and_spp_on_metallic_thz() -> None:
    """THZ-TP-I01: bloqueia optical_lspr e optical_spp em estrutura metálica THz."""
    validator = ThzTomographyPhotonicsValidator()
    for mech in (ThzResonanceMechanism.OPTICAL_LSPR, ThzResonanceMechanism.OPTICAL_SPP):
        bad = _make_front_11_vo2_qcl_abstract_artifact(resonance_mechanism=mech)
        with pytest.raises(ThzTerminologyViolationError, match="THZ-TP-I01"):
            validator.validate_artifact(bad)


def test_thz_tp_i02_blocks_chromatic_confocal_as_radon_and_diffractive_as_metasurface() -> None:
    """THZ-TP-I02: bloqueia confocal cromática como radon_thz_ct e lente difrativa como metassuperfície."""
    validator = ThzTomographyPhotonicsValidator()

    bad_radon = _make_front_9_dl_ct_artifact(declared_modality=ThzDeclaredModality.RADON_THZ_CT)
    with pytest.raises(ThzModalityConflationError, match="THZ-TP-I02"):
        validator.validate_artifact(bad_radon)

    bad_optics = _make_front_9_dl_ct_artifact(
        declared_optics=ThzDeclaredOpticsClass.SUBWAVELENGTH_METASURFACE
    )
    with pytest.raises(ThzModalityConflationError, match="THZ-TP-I02"):
        validator.validate_artifact(bad_optics)


def test_thz_tp_i03_blocks_missing_dl_ct_flags_and_clinical_claim_on_narrative_review() -> None:
    """THZ-TP-I03: bloqueia ausência de OOD/physics/HITL e qualificação clínica em revisão narrativa."""
    validator = ThzTomographyPhotonicsValidator()

    for kwargs in (
        {"ood": False},
        {"physics_constraints": False},
        {"hitl": False},
        {"clinical_qualified": True},
    ):
        bad = _make_front_9_dl_ct_artifact(**kwargs)
        with pytest.raises(ThzDlCtGovernanceError, match="THZ-TP-I03"):
            validator.validate_artifact(bad)


def test_thz_tp_i04_blocks_missing_disclosed_gaps_on_abstract_only_fronts() -> None:
    """THZ-TP-I04: bloqueia omissão de lacunas obrigatórias nas Frentes 10 e 11."""
    validator = ThzTomographyPhotonicsValidator()

    bad_f10 = _make_front_10_polymer_abstract_artifact(
        disclosed_gaps=("full_bibliographic_citation", "q_factor_values")
    )
    with pytest.raises(ThzAbstractReviewPromotionError, match="THZ-TP-I04"):
        validator.validate_artifact(bad_f10)

    bad_f11 = _make_front_11_vo2_qcl_abstract_artifact(
        disclosed_gaps=("full_bibliographic_citation", "output_power_and_smsr")
    )
    with pytest.raises(ThzAbstractReviewPromotionError, match="THZ-TP-I04"):
        validator.validate_artifact(bad_f11)


def test_thz_tp_i05_blocks_missing_strict_separation_from_loops() -> None:
    """THZ-TP-I05: bloqueia omissão de 3GLRNV1z9q4 ou MT50apLf6HA em strict_separation_from."""
    validator = ThzTomographyPhotonicsValidator()

    bad_scope = _make_front_10_polymer_abstract_artifact(
        scope_boundary=ThzScopeBoundarySpec(strict_separation_from=("3GLRNV1z9q4",))
    )
    with pytest.raises(ThzScopeBoundaryViolationError, match="THZ-TP-I05"):
        validator.validate_artifact(bad_scope)


def test_thz_tp_i06_zero_production_assert_and_no_dollar_anchored_regex() -> None:
    """THZ-TP-I06: 0 assert no módulo de produção e regex ancorada exclusivamente em \\A...\\Z."""
    prod_path = Path(__file__).resolve().parents[1] / "emw_thz_tomography_photonics_contracts.py"
    source = prod_path.read_text(encoding="utf-8")
    tree = ast.parse(source)

    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    if assert_lines:
        pytest.fail(f"THZ-TP-I06 violado: assert encontrado em produção nas linhas {assert_lines}")

    if IDENTIFIER_REGEX.pattern.endswith("$") or not (
        IDENTIFIER_REGEX.pattern.startswith(r"\A") and IDENTIFIER_REGEX.pattern.endswith(r"\Z")
    ):
        pytest.fail(f"THZ-TP-I06 violado: regex insegura {IDENTIFIER_REGEX.pattern!r}")
    if IDENTIFIER_REGEX.fullmatch("valid-id-01\n") is not None:
        pytest.fail(
            "THZ-TP-I06 violado: trailing newline deve ser rejeitado por \\A...\\Z + fullmatch"
        )


def test_experimental_thz_tds_artifact_promotes_to_empirical_evidence_with_observation_record() -> (
    None
):
    """Artefato experimental THz-TDS completo com RawObservationRecord promove para EVIDENCE."""
    validator = ThzTomographyPhotonicsValidator()
    exp_artifact = ThzTomographyPhotonicsArtifact(
        artifact_id="thz-tp-f10-polymer-exp-01",
        front=ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING,
        reference_citation="Lab THz-TDS Benchmark 2026 — High-Q Polymer Ring",
        evidence_origin=ThzEvidenceOrigin.THZ_TDS_EXPERIMENTAL,
        epistemic_category=EpistemicCategory.OBSERVATION,
        maturity=EpistemicMaturity.IMPLEMENTED,
        source_id="menlo-tera-k15-bench-01",
        metric_value=0.30,
        metric_uncertainty=0.005,
        metric_unit="THz",
        physics_terminology=ThzPhysicsTerminologySpec(
            structure_material_class=ThzStructureMaterialClass.DIELECTRIC,
            material_identity="POLYMER_DIELECTRIC",
            resonance_mechanism=ThzResonanceMechanism.FABRY_PEROT,
            freq_min_thz=0.22,
            freq_max_thz=0.33,
        ),
        authority_eligible=True,
        component_qualified=False,
        sample_fabrication_id="fab-coc-ring-2026-01",
        instrument_calibration_ref="cal-thz-tds-gold-mirror-2026-01",
        polymer_waveguide=ThzPolymerWaveguideSpec(
            component_type="HIGH_Q_POLYMER_RING_RESONATOR",
            q_factor_reported=4200.0,
            insertion_loss_db_per_cm_reported=0.45,
            polymer_tolerances_reported=True,
            full_bibliographic_citation_present=True,
        ),
    )
    gateway = ObservationGateway()
    raw_obs = gateway.ingest(
        source_id="menlo-tera-k15-bench-01",
        payload={"value": 0.30, "uncertainty": 0.005, "unit": "THz"},
        observed_at_utc="2026-12-30T12:00:00Z",
        metadata={"calibration_ref": "cal-thz-tds-gold-mirror-2026-01"},
        observation_id="obs-thz-tds-01",
    )
    promoted = validator.promote_to_empirical_evidence(exp_artifact, observation_record=raw_obs)
    if promoted.category is not EpistemicCategory.EVIDENCE:
        pytest.fail(f"Categoria promovida inesperada: {promoted.category!r}")
    if promoted.extension is not RealityExtension.PHYSICAL:
        pytest.fail(f"Extensão promovida inesperada: {promoted.extension!r}")
