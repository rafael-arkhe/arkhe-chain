"""Testes de consumidor para plasticidade morfológica (`RealityIR.Biological`, RC-M04) e
descoberta física diferenciável com atribuição contrafactual de mecanismo (RC-M08).

Valida:
- Registro de `MorphologicalPlasticityState`, `NonFixedMaterialDynamics` e
  `CounterfactualMechanismAttribution` em `RealityExtension.BIOLOGICAL` com shapes SHACL
  fechados (`closed=True`), valores finitos e incertezas >= 0;
- Isolamento estrito entre extensões (`RC-I13`), rejeitando vazamento cross-extension;
- `DifferentiablePhysicsDiscoveryEngine` com parâmetros diferenciáveis
  (`mass`, `stiffness`, `size`, `connectivity`) e intervenção contrafactual
  `do(size=const)` isolando crescimento (*Physarum polycephalum*) vs. motilidade
  (*xenobots*) e regime misto, com recibo canônico SHA-256 determinístico;
- Rejeição fail-closed (`PixelOnlyMechanismAmbiguityError`) de modelos
  `PIXEL_ONLY_PREDICTOR`, intervenções ausentes ou parâmetros diferenciáveis incompletos;
- Integração ao coletor comportamental canônico `RC-T007` e `RC-T013`.
"""

from __future__ import annotations

import math
import re

import pytest
from reality_compiler.compiler_engine import (
    MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE,
    MODEL_CLASS_PIXEL_ONLY_PREDICTOR,
    CounterfactualInterventionProbe,
    CounterfactualMechanismAttribution,
    DifferentiablePhysicsDiscoveryEngine,
    DifferentiablePhysicsDiscoveryProtocol,
    DifferentiablePhysicsModelSpec,
    HypothesisGenerator,
    NonFalsifiableHypothesisError,
    PixelOnlyMechanismAmbiguityError,
)
from reality_compiler.ir_contracts import (
    DataOrigin,
    EpistemicCategory,
    EpistemicMaturity,
    EpistemicNode,
    EpistemicParser,
    MorphologicalPlasticityState,
    OntologyRegistry,
    OntologyValidationError,
    RealityExtension,
    ShaclShapeValidator,
)
from reality_compiler.service_cli import collect_behavioral_evidence

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def test_biological_ontology_accepts_plasticity_symbols_and_blocks_cross_extension_leak() -> None:
    """OntologyRegistry aceita os 3 símbolos em RealityIR.Biological e bloqueia vazamento (RC-I13)."""
    registry = OntologyRegistry(load_defaults=True)
    validator = ShaclShapeValidator(registry)
    parser = EpistemicParser()

    bio_active = frozenset({RealityExtension.CORE, RealityExtension.BIOLOGICAL})
    phys_active = frozenset({RealityExtension.CORE, RealityExtension.PHYSICAL})

    for symbol in (
        "MorphologicalPlasticityState",
        "NonFixedMaterialDynamics",
        "CounterfactualMechanismAttribution",
    ):
        assert registry.is_symbol_allowed(RealityExtension.BIOLOGICAL, symbol, bio_active) is True
        assert registry.is_symbol_allowed(RealityExtension.PHYSICAL, symbol, phys_active) is False
        assert registry.get_shape(RealityExtension.BIOLOGICAL, symbol) is not None
        assert registry.get_shape(RealityExtension.BIOLOGICAL, symbol).closed is True  # type: ignore[union-attr]

    state = MorphologicalPlasticityState(
        mass_kg=1.2e-4,
        stiffness_n_m=0.45,
        size_m=0.015,
        connectivity_index=0.82,
        mechanism_mode="GROWTH",
        mass_uncertainty_kg=1.0e-6,
        stiffness_uncertainty_n_m=0.02,
        size_uncertainty_m=2.0e-4,
        connectivity_uncertainty=0.01,
    )
    bio_node = parser.parse_node(
        node_id="physarum-state-01",
        category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.BIOLOGICAL,
        symbol_type="MorphologicalPlasticityState",
        payload=state.to_payload(),
        origin=DataOrigin.THEORETICAL,
    )
    report = validator.validate_node(bio_node, bio_active)
    assert report.conforms is True
    assert report.violations == ()

    # Vazamento cross-extension: declarar símbolo biológico sob RealityIR.Physical falha (RC-I13)
    leaked_node = parser.parse_node(
        node_id="physarum-leak-physical",
        category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="MorphologicalPlasticityState",
        payload=state.to_payload(),
        origin=DataOrigin.THEORETICAL,
    )
    with pytest.raises(OntologyValidationError, match="Vazamento de símbolo"):
        validator.validate_node(leaked_node, phys_active)

    # Shape fechado rejeita campos extras e incertezas negativas
    extra_payload = state.to_payload()
    extra_payload["undeclared_extra"] = 1.0
    extra_node = parser.parse_node(
        node_id="physarum-extra-field",
        category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.BIOLOGICAL,
        symbol_type="MorphologicalPlasticityState",
        payload=extra_payload,
        origin=DataOrigin.THEORETICAL,
    )
    with pytest.raises(OntologyValidationError, match="Shape fechado"):
        validator.validate_node(extra_node, bio_active)

    with pytest.raises(OntologyValidationError, match=">= 0"):
        MorphologicalPlasticityState(
            mass_kg=1.0e-4,
            stiffness_n_m=0.5,
            size_m=0.01,
            connectivity_index=0.8,
            mechanism_mode="GROWTH",
            size_uncertainty_m=-0.001,
        )

    with pytest.raises(OntologyValidationError, match="finito"):
        MorphologicalPlasticityState(
            mass_kg=math.nan,
            stiffness_n_m=0.5,
            size_m=0.01,
            connectivity_index=0.8,
            mechanism_mode="GROWTH",
        )

    with pytest.raises(OntologyValidationError, match="mechanism_mode inválido"):
        MorphologicalPlasticityState(
            mass_kg=1.0e-4,
            stiffness_n_m=0.5,
            size_m=0.01,
            connectivity_index=0.8,
            mechanism_mode="TELEPORTATION",
        )

    # Validador SHACL também bloqueia NaN injetado manualmente no payload_jcs
    bad_nan_node = EpistemicNode(
        node_id="physarum-nan-raw",
        category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.BIOLOGICAL,
        symbol_type="MorphologicalPlasticityState",
        payload_jcs=(
            '{"connectivity_index":0.8,"connectivity_uncertainty":0.01,'
            '"mass_kg":0.0001,"mass_uncertainty_kg":0.00001,"mechanism_mode":"GROWTH",'
            '"size_m":NaN,"size_uncertainty_m":0.0001,'
            '"stiffness_n_m":0.5,"stiffness_uncertainty_n_m":0.01}'
        ),
        origin=DataOrigin.THEORETICAL,
        is_synthetic=True,
    )
    with pytest.raises(OntologyValidationError, match="não finito"):
        validator.validate_node(bad_nan_node, bio_active)


def test_differentiable_physics_counterfactual_freeze_size_isolates_growth_vs_motility() -> None:
    """Intervenção do(size=const) separa crescimento (Physarum) vs. motilidade (xenobot)."""
    engine = DifferentiablePhysicsDiscoveryEngine()
    assert isinstance(engine, DifferentiablePhysicsDiscoveryProtocol)

    probe = CounterfactualInterventionProbe(
        probe_id="probe-freeze-size-t0",
        intervention_variable="size",
        frozen_value=0.01,
        duration_s=10.0,
        steps=20,
    )

    # 1. Crescimento puro (Physarum polycephalum)
    physarum_growth = DifferentiablePhysicsModelSpec(
        model_id="physarum-growth-v1",
        model_class=MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE,
        specimen_type="physarum_polycephalum",
        differentiable_parameters=(
            ("mass", 2.0e-4),
            ("stiffness", 0.35),
            ("size", 0.01),
            ("connectivity", 0.90),
        ),
        growth_rate_m_s=0.002,
        motility_velocity_m_s=0.0,
        parameter_uncertainties=(("size", 1.0e-4), ("mass", 1.0e-6)),
        falsification_criteria=("do(size=const) reduz deslocamento em > 75%",),
    )
    attr_growth_a = engine.freeze_size_intervention(physarum_growth, probe)
    attr_growth_b = engine.attribute_mechanism(physarum_growth, probe)

    assert isinstance(attr_growth_a, CounterfactualMechanismAttribution)
    assert attr_growth_a.attributed_mechanism == "GROWTH"
    assert attr_growth_a.motility_displacement_m == pytest.approx(0.0, abs=1e-12)
    assert attr_growth_a.growth_displacement_m > 0.0
    assert attr_growth_a.growth_fraction == pytest.approx(1.0, abs=1e-9)
    assert attr_growth_a.attribution_uncertainty_m >= 0.0
    assert _SHA256_RE.fullmatch(attr_growth_a.receipt_sha256)
    assert attr_growth_a.receipt_sha256 == attr_growth_b.receipt_sha256
    assert dict(attr_growth_a.parameter_sensitivities).keys() == {
        "mass",
        "stiffness",
        "size",
        "connectivity",
    }

    # 2. Motilidade pura (xenobot)
    xenobot_motility = DifferentiablePhysicsModelSpec(
        model_id="xenobot-motility-v1",
        model_class=MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE,
        specimen_type="xenobot",
        differentiable_parameters=(
            ("mass", 5.0e-5),
            ("stiffness", 0.80),
            ("size", 0.01),
            ("connectivity", 0.75),
        ),
        growth_rate_m_s=0.0,
        motility_velocity_m_s=0.003,
        parameter_uncertainties=(("mass", 2.0e-6), ("stiffness", 0.05)),
        falsification_criteria=("do(size=const) preserva >= 75% do deslocamento",),
    )
    attr_motility = engine.freeze_size_intervention(xenobot_motility, probe)
    assert attr_motility.attributed_mechanism == "MOTILITY"
    assert attr_motility.growth_displacement_m == pytest.approx(0.0, abs=1e-12)
    assert attr_motility.motility_displacement_m > 0.0
    assert attr_motility.motility_fraction == pytest.approx(1.0, abs=1e-9)
    assert _SHA256_RE.fullmatch(attr_motility.receipt_sha256)
    assert attr_motility.receipt_sha256 != attr_growth_a.receipt_sha256

    # 3. Regime misto (crescimento + motilidade)
    mixed_model = DifferentiablePhysicsModelSpec(
        model_id="physarum-mixed-v1",
        model_class=MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE,
        specimen_type="physarum_polycephalum",
        differentiable_parameters=(
            ("mass", 2.0e-4),
            ("stiffness", 0.50),
            ("size", 0.01),
            ("connectivity", 0.85),
        ),
        growth_rate_m_s=0.0015,
        motility_velocity_m_s=0.002,
        parameter_uncertainties=(("connectivity", 0.02),),
        falsification_criteria=("do(size=const) retém fração intermediária (25%..75%)",),
    )
    attr_mixed = engine.freeze_size_intervention(mixed_model, probe)
    assert attr_mixed.attributed_mechanism == "MIXED"
    assert attr_mixed.growth_displacement_m > 0.0
    assert attr_mixed.motility_displacement_m > 0.0

    # Payload da atribuição conforma com shape SHACL fechado em RealityIR.Biological
    registry = OntologyRegistry(load_defaults=True)
    validator = ShaclShapeValidator(registry)
    parser = EpistemicParser()
    attr_node = parser.parse_node(
        node_id="attr-node-growth-01",
        category=EpistemicCategory.INFERENCE,
        maturity=EpistemicMaturity.TESTED,
        extension=RealityExtension.BIOLOGICAL,
        symbol_type="CounterfactualMechanismAttribution",
        payload=attr_growth_a.to_biological_payload(),
        origin=DataOrigin.THEORETICAL,
    )
    assert (
        validator.validate_node(
            attr_node,
            frozenset({RealityExtension.CORE, RealityExtension.BIOLOGICAL}),
        ).conforms
        is True
    )

    # Promoção de hipótese causal registra HypothesisSpec falsificável
    generator = HypothesisGenerator()
    promoted_spec, promoted_attr = engine.promote_causal_hypothesis(
        physarum_growth,
        probe,
        hypothesis_generator=generator,
    )
    assert promoted_attr.receipt_sha256 == attr_growth_a.receipt_sha256
    assert promoted_spec.hypothesis_id in {h.hypothesis_id for h in generator.list_hypotheses()}


def test_pixel_only_predictor_and_missing_counterfactual_are_rejected_fail_closed() -> None:
    """PIXEL_ONLY_PREDICTOR e modelos sem intervenção contrafactual falham fail-closed."""
    engine = DifferentiablePhysicsDiscoveryEngine()
    probe = CounterfactualInterventionProbe(
        probe_id="probe-pixel-block",
        intervention_variable="size",
        frozen_value=0.01,
        duration_s=5.0,
        steps=10,
    )

    pixel_only_model = DifferentiablePhysicsModelSpec(
        model_id="video-diffusion-pixel-v1",
        model_class=MODEL_CLASS_PIXEL_ONLY_PREDICTOR,
        specimen_type="physarum_polycephalum",
        differentiable_parameters=(
            ("mass", 1.0e-4),
            ("stiffness", 0.5),
            ("size", 0.01),
            ("connectivity", 0.8),
        ),
        growth_rate_m_s=0.002,
        motility_velocity_m_s=0.001,
        falsification_criteria=("MSE em pixels < 0.01",),
    )

    with pytest.raises(PixelOnlyMechanismAmbiguityError, match="PIXEL_ONLY_PREDICTOR"):
        engine.freeze_size_intervention(pixel_only_model, probe)

    with pytest.raises(PixelOnlyMechanismAmbiguityError, match="PIXEL_ONLY_PREDICTOR"):
        engine.attribute_mechanism(pixel_only_model, probe)

    with pytest.raises(PixelOnlyMechanismAmbiguityError, match="PIXEL_ONLY_PREDICTOR"):
        engine.promote_causal_hypothesis(pixel_only_model, probe)

    mechanistic_model = DifferentiablePhysicsModelSpec(
        model_id="xenobot-no-probe",
        model_class=MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE,
        specimen_type="xenobot",
        differentiable_parameters=(
            ("mass", 5.0e-5),
            ("stiffness", 0.8),
            ("size", 0.01),
            ("connectivity", 0.75),
        ),
        motility_velocity_m_s=0.003,
        falsification_criteria=(),
    )

    # Sem intervenção contrafactual explícita -> rejeição fail-closed
    with pytest.raises(PixelOnlyMechanismAmbiguityError, match="intervenção contrafactual"):
        engine.freeze_size_intervention(mechanistic_model, None)

    # Intervenção em variável errada (não congela size) -> rejeição fail-closed
    wrong_var_probe = CounterfactualInterventionProbe(
        probe_id="probe-wrong-var",
        intervention_variable="temperature",
        frozen_value=300.0,
        duration_s=5.0,
        steps=5,
    )
    with pytest.raises(PixelOnlyMechanismAmbiguityError, match="do\\(size="):
        engine.freeze_size_intervention(mechanistic_model, wrong_var_probe)

    # Parâmetros diferenciáveis incompletos -> rejeição fail-closed
    incomplete_params_model = DifferentiablePhysicsModelSpec(
        model_id="incomplete-mechanistic",
        model_class=MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE,
        specimen_type="xenobot",
        differentiable_parameters=(("mass", 1.0e-4), ("size", 0.01)),
        motility_velocity_m_s=0.003,
    )
    with pytest.raises(PixelOnlyMechanismAmbiguityError, match="parâmetros diferenciáveis"):
        engine.freeze_size_intervention(incomplete_params_model, probe)

    # Promoção de hipótese causal sem critérios de falsificação falha com NonFalsifiableHypothesisError
    with pytest.raises(NonFalsifiableHypothesisError):
        engine.promote_causal_hypothesis(mechanistic_model, probe)


def test_canonical_collector_rc_t007_and_rc_t013_integrate_bio_plasticity_and_pixel_block() -> None:
    """Coletor canônico RC-T007 e RC-T013 executa provas biológicas e bloqueio pixel-only."""
    bundle = collect_behavioral_evidence(seed=42)
    by_test = {item.test_id: item for item in bundle.test_executions}

    rc_t007 = by_test["RC-T007"]
    assert rc_t007.passed is True
    assert any("differentiable_physics" in entry for entry in rc_t007.positive_evidence)
    assert any("pixel_only_mechanism_ambiguity" in entry for entry in rc_t007.negative_evidence)

    rc_t013 = by_test["RC-T013"]
    assert rc_t013.passed is True
    assert any(
        "biological_plasticity_conforms=True" in entry for entry in rc_t013.positive_evidence
    )
    assert any(
        "biological_plasticity_cross_extension_leak" in entry for entry in rc_t013.negative_evidence
    )
