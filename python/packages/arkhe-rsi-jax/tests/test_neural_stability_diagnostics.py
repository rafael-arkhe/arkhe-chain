"""Testes consumidores fail-closed para estabilidade neural, esquema fechado F0.1 e NFC->JCS (RFC 8785)."""

from __future__ import annotations

import copy
import hashlib

import pytest
from arkhe_rsi_jax import (
    _canonical_jcs,
    neural_certificate,
    rsi_core,
    rsi_evidence,
    rsi_provenance,
)

pytestmark = pytest.mark.fast


def _healthy_diagnostics() -> rsi_provenance.TransformerStabilityDiagnostics:
    return rsi_provenance.TransformerStabilityDiagnostics.from_metrics(
        max_raw_grad_norm=0.0,
        max_clipped_grad_norm=0.0,
        non_finite_count=0,
        min_attention_entropy=1.2,
        max_abs_pre_softmax_logit=3.0,
        max_attn_vjp_norm=1.5,
        max_membrane_vjp_norm=1.2,
        max_vjp_attn_to_membrane_ratio=1.25,
        seq_len=10,
    )


def test_neural_stability_contract_rejects_extra_keys_placeholders_and_normalizes_nfc_jcs() -> None:
    """Falha deterministicamente se NFC, colisão pós-NFC, -0.0->0, chaves fechadas ou placeholders forem removidos."""
    diag = _healthy_diagnostics()

    # 1. Normalização NFC vs NFD e -0.0 vs 0.0 em compute_neural_stability_artifact_hash
    nfc_hash = rsi_provenance.compute_neural_stability_artifact_hash(
        property_id="arkhe.rsi.caf\u00e9.v1",
        assumptions=("determin\u00edstico",),
        verifier_version="arkhe-rsi-jax/v1",
        metrics={"max_raw_grad_norm": 0.0, "seq_len": 10},
        thresholds=rsi_provenance.TransformerStabilityThresholds().to_dict(),
    )
    nfd_neg_zero_hash = rsi_provenance.compute_neural_stability_artifact_hash(
        property_id="arkhe.rsi.cafe\u0301.v1",
        assumptions=("determini\u0301stico",),
        verifier_version="arkhe-rsi-jax/v1",
        metrics={"max_raw_grad_norm": -0.0, "seq_len": 10},
        thresholds=rsi_provenance.TransformerStabilityThresholds().to_dict(),
    )
    assert nfc_hash == nfd_neg_zero_hash

    # 2. Colisão de chaves após normalização NFC deve falhar fechado
    with pytest.raises(ValueError, match="NFC"):
        _canonical_jcs.canonical_jcs_bytes({"caf\u00e9": 1, "cafe\u0301": 2})

    # 3. NaN / Inf devem falhar fechado
    with pytest.raises(ValueError):
        _canonical_jcs.canonical_jcs_bytes({"x": float("nan")})
    with pytest.raises(ValueError):
        _canonical_jcs.canonical_jcs_bytes({"x": float("inf")})

    # 4. Paridade nos 4 serializadores unificados: rsi_provenance, rsi_evidence, rsi_core, neural_certificate
    nfc_obj = {"chave": "caf\u00e9", "zero": 0.0}
    nfd_obj = {"chave": "cafe\u0301", "zero": -0.0}
    assert rsi_evidence.canonical_json_bytes(nfc_obj) == rsi_evidence.canonical_json_bytes(nfd_obj)
    assert rsi_core._canonical_prereg_bytes(nfc_obj) == rsi_core._canonical_prereg_bytes(nfd_obj)
    assert neural_certificate._canonical_json_bytes(
        nfc_obj
    ) == neural_certificate._canonical_json_bytes(nfd_obj)
    assert (
        hashlib.sha256(rsi_evidence.canonical_json_bytes(nfc_obj)).hexdigest()
        == hashlib.sha256(_canonical_jcs.canonical_jcs_bytes(nfd_obj)).hexdigest()
    )

    # 5. Paridade byte-a-byte com arkhe_runtime.experiment_contract.jcs_canonical_bytes
    from arkhe_runtime.experiment_contract import jcs_canonical_bytes

    parity_payload = {
        "z": -0.0,
        "a": "cafe\u0301",
        "\u00e9": [1.0, 2.5, -0.0, None, True, False],
        "nested": {"\U0001f600": 1, "\uffff": 2},
    }
    assert _canonical_jcs.canonical_jcs_bytes(parity_payload) == jcs_canonical_bytes(parity_payload)

    # 6. TransformerStabilityThresholds.from_mapping rejeita chaves desconhecidas
    valid_thresholds = rsi_provenance.TransformerStabilityThresholds().to_dict()
    assert rsi_provenance.TransformerStabilityThresholds.from_mapping(valid_thresholds)
    with pytest.raises(ValueError, match="extra_threshold"):
        rsi_provenance.TransformerStabilityThresholds.from_mapping(
            {**valid_thresholds, "extra_threshold": 1.0}
        )

    # 7. validate_neural_stability_summary_contract rejeita chaves extras em summary e metrics
    base_summary = rsi_provenance.build_neural_stability_summary(diag)
    assert (
        rsi_provenance.validate_neural_stability_summary_contract(base_summary)["verified"] is True
    )

    extra_summary = copy.deepcopy(base_summary)
    extra_summary["untyped_extra_placeholder"] = "TBD"
    with pytest.raises(ValueError, match="untyped_extra_placeholder"):
        rsi_provenance.validate_neural_stability_summary_contract(extra_summary)

    extra_metrics = copy.deepcopy(base_summary)
    extra_metrics["metrics"]["untyped_metric"] = 123
    extra_metrics["artifact_hash"] = rsi_provenance.compute_neural_stability_artifact_hash(
        property_id=extra_metrics["property_id"],
        assumptions=extra_metrics["assumptions"],
        verifier_version=extra_metrics["verifier_version"],
        metrics=extra_metrics["metrics"],
        thresholds=extra_metrics["thresholds"],
    )
    with pytest.raises(ValueError, match="untyped_metric"):
        rsi_provenance.validate_neural_stability_summary_contract(extra_metrics)

    # 8. validate_neural_stability_summary_contract rejeita placeholders (TODO / TBD / N/A / placeholder)
    for sentinel in ("TODO", "TBD", "N/A", "placeholder"):
        bad_summary = copy.deepcopy(base_summary)
        bad_summary["property_id"] = sentinel
        bad_summary["artifact_hash"] = rsi_provenance.compute_neural_stability_artifact_hash(
            property_id=bad_summary["property_id"],
            assumptions=bad_summary["assumptions"],
            verifier_version=bad_summary["verifier_version"],
            metrics=bad_summary["metrics"],
            thresholds=bad_summary["thresholds"],
        )
        with pytest.raises(ValueError, match="placeholder"):
            rsi_provenance.validate_neural_stability_summary_contract(bad_summary)
