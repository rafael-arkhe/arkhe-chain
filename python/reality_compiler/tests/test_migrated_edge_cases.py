"""Casos de borda exclusivos migrados dos módulos duplicados removidos de `arkhe-runtime`.

Cobre:
- Detecção de caracteres invisíveis/zero-width (`Cf`) e ofuscação Unicode em alegações
  fenomenais e IIT `Phi` (`RC-T015` / `RC-AC23`);
- Álgebra dimensional SI, conversões de unidades e semântica de escalas de temperatura
  absoluta vs diferença (`K`, `degC`, `dK`, `ddegC`) (`RC-M02` / `RC-M07` / `RC-AC06`);
- Bloqueio explícito de viés de colisor (`collider_bias` / M-bias) no analisador causal
  (`RC-M07` / `RC-AC07`).
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.compiler_engine import (  # noqa: E402
    CausalAnalyzer,
    CausalConflationError,
    CausalGraph,
    CausalQuery,
    CausalQueryKind,
)
from reality_compiler.evaluation_revision import (  # noqa: E402
    AblationProtocol,
    ConsciousnessClaim,
    ConsciousnessClaimCategory,
    ConsciousnessResearchExtension,
    UnfalsifiableConsciousnessClaimError,
    detect_phenomenal_markers,
    normalize_epistemic_claim_text,
)
from reality_compiler.ir_contracts import (  # noqa: E402
    DIM_FORCE,
    DIM_TEMPERATURE,
    DimensionalMismatchError,
    build_default_si_unit_registry,
)


def _valid_ablation_protocol() -> AblationProtocol:
    return AblationProtocol(
        protocol_id="abl-rc-t015-01",
        preregistration_sha256="a" * 64,
        null_hypothesis="Nenhuma degradação de RMSE sob ablação da camada de consolidação.",
        operational_metric="holdout_rmse_delta",
        perturbation_target="consolidation_router",
        min_effect_size=0.15,
    )


@pytest.mark.parametrize(
    "obfuscated_claim",
    [
        "O sistema possui consciência fenomenal emergente durante o ciclo RD-04.",
        "Observamos q\u200bualia subjetiva no módulo de atenção global.",
        "Observamos q\u200c\u200du\ufeffalia escondida por caracteres invisíveis.",
        "Medimos IIT com Phi = 4.2 bits confirmando senciência.",
        "O agente relata subjective experience e inner feeling verificáveis.",
        "Cálculo de φ > 0 demonstra experiência fenomenal.",
    ],
)
def test_rc_t015_zero_width_and_obfuscated_phenomenal_claims_blocked(
    obfuscated_claim: str,
) -> None:
    """RC-T015: caracteres invisíveis/zero-width não contornam o bloqueio fail-closed."""
    assert len(detect_phenomenal_markers(obfuscated_claim)) > 0

    extension = ConsciousnessResearchExtension()
    claim = ConsciousnessClaim(
        claim_id="claim-obfuscated-phenomenal",
        statement=obfuscated_claim,
        category=ConsciousnessClaimCategory.FUNCTIONAL_BEHAVIORAL,
        functional_prediction="Acurácia cai >= 15% sob ablação da memória de trabalho.",
        ablation_protocol=_valid_ablation_protocol(),
        tau_observable=True,
    )
    with pytest.raises(UnfalsifiableConsciousnessClaimError):
        extension.evaluate_claim(claim)

    # Normalização também bloqueia ofuscação escondida em `functional_prediction`.
    sneaky_prediction_claim = ConsciousnessClaim(
        claim_id="claim-obfuscated-prediction",
        statement="Avaliação funcional do roteamento seletivo sob ablação.",
        category=ConsciousnessClaimCategory.FUNCTIONAL_BEHAVIORAL,
        functional_prediction="Detecta q\u200bualia após ablação.",
        ablation_protocol=_valid_ablation_protocol(),
        tau_observable=True,
    )
    with pytest.raises(UnfalsifiableConsciousnessClaimError):
        extension.evaluate_claim(sneaky_prediction_claim)


def test_rc_t015_normalize_epistemic_claim_text_strips_cf_and_diacritics() -> None:
    """Verifica normalização NFKC -> remoção Cf -> NFD sem Mn -> casefold."""
    assert normalize_epistemic_claim_text("Q\u200bu\u200ca\ufefflia") == "qualia"
    assert normalize_epistemic_claim_text("Senciência") == "senciencia"


def test_rc_m07_temperature_scale_and_si_unit_dimensional_algebra() -> None:
    """RC-M07/RC-M02: álgebra dimensional SI, conversão km+m e escalas K/degC/dK."""
    reg = build_default_si_unit_registry()

    # Conversão explícita km + m -> km
    d_km = reg.quantity(1.5, "km", uncertainty=0.01)
    d_m = reg.quantity(500.0, "m", uncertainty=10.0)
    total_km = d_km + d_m
    assert total_km.unit_label == "km"
    assert math.isclose(total_km.value, 2.0)

    # Força = massa * aceleração -> DIM_FORCE
    mass = reg.quantity(2.0, "kg")
    accel = reg.quantity(9.81, "m/s^2")
    force = mass * accel
    assert force.dimension == DIM_FORCE
    assert math.isclose(force.value, 19.62)

    # Temperatura absoluta vs diferença de temperatura
    t1 = reg.quantity(300.0, "K")
    t2 = reg.quantity(280.0, "K")
    dt = reg.quantity(15.0, "dK")

    # Soma de duas temperaturas absolutas é fisicamente inválida -> bloqueada fail-closed
    with pytest.raises(DimensionalMismatchError):
        _ = t1 + t2

    # Diferença de duas temperaturas absolutas produz diferença dK (não absoluta)
    diff_t = t1 - t2
    assert diff_t.dimension == DIM_TEMPERATURE
    assert diff_t.unit_label == "dK"
    assert diff_t.is_absolute_temperature is False
    assert math.isclose(diff_t.value, 20.0)

    # Temperatura absoluta + diferença produz temperatura absoluta
    heated = t2 + dt
    assert heated.unit_label == "K"
    assert heated.is_absolute_temperature is True
    assert math.isclose(heated.value, 295.0)

    # Subtrair temperatura absoluta de diferença é bloqueado
    with pytest.raises(DimensionalMismatchError):
        _ = dt - t1

    # Conversão degC -> K e bloqueio de multiplicação com escala com offset
    t_celsius = reg.quantity(26.85, "degC")
    t_kelvin = reg.convert(t_celsius, "K")
    assert math.isclose(t_kelvin.value, 300.0, rel_tol=1e-9)
    assert t_kelvin.is_absolute_temperature is True

    with pytest.raises(DimensionalMismatchError):
        _ = t_celsius * reg.quantity(2.0, "1")

    # Conversão entre temperatura absoluta e diferença é bloqueada
    with pytest.raises(DimensionalMismatchError):
        reg.convert(t1, "dK")

    # Unidade desconhecida é rejeitada fail-closed
    with pytest.raises(DimensionalMismatchError):
        reg.quantity(1.0, "furlongs")


def test_rc_m07_blocks_m_bias_collider_bias() -> None:
    """RC-M07: condicionar no colisor M em grafo M-bias dispara erro explícito collider_bias."""
    mbias_graph = CausalGraph(
        nodes=frozenset({"U1", "U2", "M", "X", "Y"}),
        edges=frozenset(
            {
                ("U1", "X"),
                ("U1", "M"),
                ("U2", "M"),
                ("U2", "Y"),
                ("X", "Y"),
            }
        ),
    )
    analyzer = CausalAnalyzer()

    # Sem condicionar em M, o colisor bloqueia o caminho backdoor -> identificável
    unadjusted = analyzer.analyze(
        mbias_graph,
        CausalQuery(
            treatment="X",
            outcome="Y",
            kind=CausalQueryKind.INTERVENTIONAL,
            adjustment_set=frozenset(),
        ),
    )
    assert unadjusted.identifiable is True
    assert unadjusted.open_backdoor_paths == ()

    # Condicionar no colisor M abre caminho espúrio -> bloqueado com collider_bias
    assert analyzer.detect_collider_bias(mbias_graph, "X", "Y", frozenset({"M"})) == ("M",)
    with pytest.raises(CausalConflationError, match="collider_bias"):
        analyzer.analyze(
            mbias_graph,
            CausalQuery(
                treatment="X",
                outcome="Y",
                kind=CausalQueryKind.INTERVENTIONAL,
                adjustment_set=frozenset({"M"}),
            ),
        )
