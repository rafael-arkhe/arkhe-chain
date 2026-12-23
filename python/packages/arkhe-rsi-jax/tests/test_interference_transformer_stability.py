"""Testes consumidores e de integração fail-closed para estabilidade VJP/atenção (A19–A22 / A-G8).

Garante que ``interference_transformer.py`` instrumente entropia mínima de atenção,
máximo absoluto de logits pré-softmax e razão/norma VJP entre o subbloco de atenção
(``Wq/Wk/Wv/Wo``) e a membrana (``B/W1/W2``), emitindo ``neural_stability_summary``
compatível com o contrato ``A-G8`` (``AACA-I6``) e rejeitando colapsos em modo
fail-closed mesmo quando ``max_grad_norm=1.0`` mascara a norma global de gradiente.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from arkhe_rsi_jax import interference_transformer as it
from arkhe_rsi_jax import rsi_provenance
from arkhe_rsi_jax import validate_rsi_artifacts as validator
from jax import random

pytestmark = pytest.mark.fast


def _make_paired_block(*, n_tests: int, alpha: float = 0.05) -> dict:
    alpha_adj = alpha / n_tests
    return {
        "n_seeds": 10,
        "alpha": alpha,
        "alpha_adjusted": alpha_adj,
        "n_comparisons": n_tests,
        "n_tests": n_tests,
        "family_scope": "per_suite",
        "ci_95_low": 0.01,
        "ci_95_high": 0.04,
        "ci_adjusted_low": 0.005,
        "ci_adjusted_high": 0.045,
        "ci_adjusted_level": 1.0 - alpha_adj,
    }


def _write_ablation_dir(
    artifact_dir: Path,
    *,
    neural_stability_summary: dict | None,
) -> Path:
    artifact_dir.mkdir(parents=True, exist_ok=True)
    (artifact_dir / "stress_results.txt").write_text("99.38% Bonf CI\n", encoding="utf-8")
    (artifact_dir / "order_trend.txt").write_text("98.33% Bonf CI\n", encoding="utf-8")
    payload = {
        "status": "ok",
        "non_finite_count": 0,
        "seeds": list(range(10)),
        "suites": {
            "stress": [
                {
                    "id": f"R{idx}",
                    "task": "mul" if idx % 2 == 0 else "add",
                    "paired": _make_paired_block(n_tests=8),
                }
                for idx in range(8)
            ],
            "order-trend": [
                {"id": f"{k}-way", "task": "mul", "paired": _make_paired_block(n_tests=3)}
                for k in (2, 3, 4)
            ],
        },
    }
    if neural_stability_summary is not None:
        payload["neural_stability_summary"] = neural_stability_summary
    json_path = artifact_dir / "ablation_all.json"
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return json_path


def test_interference_transformer_rejects_vjp_or_attention_collapse(tmp_path: Path) -> None:
    """Teste consumidor obrigatório (fail-closed) que falha se o controle for removido.

    Injeta (1) logits pré-softmax saturados que colapsam a entropia de atenção e
    (2) pesos que explodem a norma/razão VJP do subbloco de atenção vs membrana
    enquanto ``max_grad_norm=1.0`` mascara o gradiente global, confirmando que
    ``run(..., return_diagnostics=True)`` sinaliza a violação e ``validate_rsi_artifacts``
    rejeita o artefato em modo fail-closed.
    """
    dim = 8
    seq_len = 10

    # --- Cenário 1: Colapso de entropia + saturação de logits pré-softmax ---
    base_params = it.init_params(random.PRNGKey(0), d=dim)
    saturated_params = dict(base_params)
    # Escala extrema em Wq/Wk satura (Q @ K.T) / sqrt(d) e colapsa softmax para one-hot (H -> 0)
    saturated_params["Wq"] = base_params["Wq"] * 40.0
    saturated_params["Wk"] = base_params["Wk"] * 40.0

    _, _, diag_sat = it.run(
        seed=0,
        task="mul",
        interference=True,
        steps=2,
        dim=dim,
        seq_len=seq_len,
        max_grad_norm=1.0,
        regime_name="R0_SAT",
        return_diagnostics=True,
        initial_params=saturated_params,
    )
    assert isinstance(diag_sat, it.TransformerStabilityDiagnostics)
    assert diag_sat.max_clipped_grad_norm <= 1.0 + 1e-4
    assert (
        diag_sat.max_abs_pre_softmax_logit
        > it.DEFAULT_STABILITY_THRESHOLDS.max_abs_pre_softmax_logit
    )
    assert diag_sat.min_attention_entropy < it.DEFAULT_STABILITY_THRESHOLDS.min_attention_entropy
    assert diag_sat.stable is False
    assert "ATTENTION_ENTROPY_COLLAPSE" in diag_sat.violation_codes
    assert "PRE_SOFTMAX_LOGIT_SATURATION" in diag_sat.violation_codes

    with pytest.raises(it.TransformerStabilityError) as exc_sat:
        it.run(
            seed=0,
            task="mul",
            interference=True,
            steps=2,
            dim=dim,
            seq_len=seq_len,
            max_grad_norm=1.0,
            regime_name="R0_SAT",
            return_diagnostics=True,
            initial_params=saturated_params,
            fail_on_instability=True,
        )
    assert "ATTENTION_ENTROPY_COLLAPSE" in exc_sat.value.violation_codes

    sat_summary = rsi_provenance.build_neural_stability_summary(diag_sat)
    assert sat_summary["verified"] is False
    assert sat_summary["derived_epistemic_state"] == "REJECTED"
    sat_dir = tmp_path / "saturated_ablation"
    _write_ablation_dir(sat_dir, neural_stability_summary=sat_summary)
    with pytest.raises(validator.ArtifactValidationError, match="ATTENTION_ENTROPY_COLLAPSE"):
        validator.validate_ablation_outputs(sat_dir, min_seeds=10)

    # --- Cenário 2: Explosão VJP no subbloco de atenção mascarada por max_grad_norm=1.0 ---
    vjp_params = dict(base_params)
    # Membrana atenuada + cabeça de saída amplificada gera razão VJP attn/membrana explosiva
    # mesmo com max_grad_norm=1.0 limitando o gradiente global clipado.
    vjp_params["B"] = base_params["B"] * 1e-4
    vjp_params["W1"] = base_params["W1"] * 1e-4
    vjp_params["W2"] = base_params["W2"] * 1e-4
    vjp_params["w_out"] = base_params["w_out"] * 80.0

    _, _, diag_vjp = it.run(
        seed=1,
        task="mul",
        interference=False,
        steps=2,
        dim=dim,
        seq_len=seq_len,
        max_grad_norm=1.0,
        regime_name="R0_VJP",
        return_diagnostics=True,
        initial_params=vjp_params,
    )
    assert isinstance(diag_vjp, it.TransformerStabilityDiagnostics)
    assert diag_vjp.max_clipped_grad_norm <= 1.0 + 1e-4
    assert diag_vjp.max_vjp_attn_to_membrane_ratio > (
        it.DEFAULT_STABILITY_THRESHOLDS.max_vjp_attn_to_membrane_ratio
    )
    assert diag_vjp.stable is False
    assert "VJP_SUBBLOCK_RATIO_EXPLOSION" in diag_vjp.violation_codes

    vjp_summary = rsi_provenance.build_neural_stability_summary(diag_vjp)
    assert vjp_summary["verified"] is False
    assert vjp_summary["derived_epistemic_state"] == "REJECTED"
    vjp_dir = tmp_path / "vjp_explosion_ablation"
    _write_ablation_dir(vjp_dir, neural_stability_summary=vjp_summary)
    with pytest.raises(validator.ArtifactValidationError, match="VJP_SUBBLOCK_RATIO_EXPLOSION"):
        validator.validate_ablation_outputs(vjp_dir, min_seeds=10)


def test_healthy_run_emits_valid_ag8_neural_stability_summary(tmp_path: Path) -> None:
    """Execução saudável produz diagnósticos estáveis e neural_stability_summary A-G8 válido."""
    mse, r2, diag = it.run(
        seed=0,
        task="mul",
        interference=True,
        steps=3,
        dim=8,
        seq_len=10,
        max_grad_norm=1.0,
        regime_name="R0_HEALTHY",
        return_diagnostics=True,
    )
    assert isinstance(diag, it.TransformerStabilityDiagnostics)
    assert diag.stable is True
    assert diag.violation_codes == ()
    assert diag.min_attention_entropy > it.DEFAULT_STABILITY_THRESHOLDS.min_attention_entropy
    assert (
        diag.max_abs_pre_softmax_logit < it.DEFAULT_STABILITY_THRESHOLDS.max_abs_pre_softmax_logit
    )
    assert diag.max_attn_vjp_norm > 0.0
    assert diag.max_membrane_vjp_norm > 0.0
    assert diag.max_vjp_attn_to_membrane_ratio > 0.0
    assert diag["max_raw_grad_norm"] == pytest.approx(diag.max_raw_grad_norm)
    assert mse >= 0.0
    assert isinstance(r2, float)

    summary = rsi_provenance.build_neural_stability_summary(diag)
    assert summary["gate_id"] == "A-G8"
    assert summary["schema_version"] == rsi_provenance.NEURAL_STABILITY_SCHEMA_VERSION
    assert set(summary["invariants"]) >= {"AACA-I6", "SEAM-S2"}
    assert summary["verified"] is True
    assert summary["derived_epistemic_state"] == "EMPIRICALLY_BOUNDED"
    assert len(summary["artifact_hash"]) == 64

    ok_dir = tmp_path / "healthy_ablation"
    _write_ablation_dir(ok_dir, neural_stability_summary=summary)
    validated = validator.validate_ablation_outputs(
        ok_dir,
        min_seeds=10,
        require_neural_stability=True,
    )
    assert validated["neural_stability_verified"] is True
    assert validated["neural_stability_summary"]["artifact_hash"] == summary["artifact_hash"]


def test_validator_rejects_tampered_or_missing_neural_stability_summary(tmp_path: Path) -> None:
    """Validador rejeita fail-closed adulteração de verified/hash/thresholds ou ausência exigida."""
    diag = it.TransformerStabilityDiagnostics.from_metrics(
        max_raw_grad_norm=2.5,
        max_clipped_grad_norm=1.0,
        non_finite_count=0,
        min_attention_entropy=1.2,
        max_abs_pre_softmax_logit=3.0,
        max_attn_vjp_norm=1.5,
        max_membrane_vjp_norm=1.2,
        max_vjp_attn_to_membrane_ratio=1.25,
        seq_len=10,
    )
    valid_summary = rsi_provenance.build_neural_stability_summary(diag)

    # 1. Ausência quando require_neural_stability=True
    missing_dir = tmp_path / "missing_summary"
    _write_ablation_dir(missing_dir, neural_stability_summary=None)
    with pytest.raises(validator.ArtifactValidationError, match="neural_stability_summary"):
        validator.validate_ablation_outputs(
            missing_dir,
            min_seeds=10,
            require_neural_stability=True,
        )

    # 2. Adulteração de métrica mantendo artifact_hash antigo
    tampered_metric = copy.deepcopy(valid_summary)
    tampered_metric["metrics"]["min_attention_entropy"] = 0.001
    tampered_dir = tmp_path / "tampered_metric"
    _write_ablation_dir(tampered_dir, neural_stability_summary=tampered_metric)
    with pytest.raises(validator.ArtifactValidationError, match="artifact_hash"):
        validator.validate_ablation_outputs(tampered_dir, min_seeds=10)

    # 3. Tentativa de bypass relaxando thresholds + recalculando hash
    lax_summary = copy.deepcopy(valid_summary)
    lax_summary["thresholds"]["min_attention_entropy"] = 0.0001
    lax_summary["artifact_hash"] = rsi_provenance.compute_neural_stability_artifact_hash(
        property_id=lax_summary["property_id"],
        assumptions=lax_summary["assumptions"],
        verifier_version=lax_summary["verifier_version"],
        metrics=lax_summary["metrics"],
        thresholds=lax_summary["thresholds"],
    )
    lax_dir = tmp_path / "lax_thresholds"
    _write_ablation_dir(lax_dir, neural_stability_summary=lax_summary)
    with pytest.raises(validator.ArtifactValidationError, match="min_attention_entropy"):
        validator.validate_ablation_outputs(lax_dir, min_seeds=10)
