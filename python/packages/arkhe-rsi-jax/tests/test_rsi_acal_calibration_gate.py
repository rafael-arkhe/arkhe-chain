"""Testes consumidores do gate determinístico de calibração ACAL em arkhe-rsi-jax."""

from __future__ import annotations

import pytest
from arkhe_rsi_jax import arkhe_rsi_v3_3 as v33
from arkhe_rsi_jax import dream_rsi_eval, rsi_core, rsi_evidence, validate_rsi_artifacts
from jax import random

pytestmark = pytest.mark.fast

TEST_PRIVKEY_HEX = "44" * 32
TEST_PUBKEY_HEX = rsi_evidence.bip340_pubkey_from_seckey(TEST_PRIVKEY_HEX)


def test_fixed_point_ece_brier_matches_rust_arkhe_metacognition_vectors():
    """Garante paridade inteira exata com cognition/arkhe-metacognition/tests/calibration.rs."""
    # Predições perfeitas: (0, False), (10_000, True) -> ece=0, brier=0
    assert rsi_evidence.compute_ece_brier_fixed_point([0, 10_000], [False, True]) == (0, 0)
    # Predições totalmente erradas: (10_000, False), (0, True) -> ece=10_000, brier=1_000_000
    assert rsi_evidence.compute_ece_brier_fixed_point([10_000, 0], [False, True]) == (
        10_000,
        1_000_000,
    )
    # Incerteza balanceada: (5000, True), (5000, False) -> ece=0, brier=250_000
    assert rsi_evidence.compute_ece_brier_fixed_point([5000, 5000], [True, False]) == (
        0,
        250_000,
    )


def test_dream_rsi_rejects_cycle_when_mse_improves_but_ece_degrades():
    """Rejeita fail-closed ciclo Dream-RSI que melhora heldout_loss mas degrada ECE além do teto."""

    def _degrading_calibration_evaluator(stage_name, _params, _benchmarks, _stage_losses):
        if stage_name == "baseline":
            return rsi_evidence.AcalCalibrationMetrics(
                ece_bps=400,
                brier_ppm=90_000,
                ablation_delta_e6=50_000,
                seed_count=1,
                provenance="in_memory_simulation",
                tau_status="DERIVADO",
            )
        if stage_name == "adapt":
            return rsi_evidence.AcalCalibrationMetrics(
                ece_bps=650,
                brier_ppm=120_000,
                ablation_delta_e6=45_000,
                seed_count=1,
                provenance="in_memory_simulation",
                tau_status="DERIVADO",
            )
        # Etapa consolidated melhora perda (MSE) mas degrada ECE em +700 bps (> teto 250 bps)
        return rsi_evidence.AcalCalibrationMetrics(
            ece_bps=1100,
            brier_ppm=210_000,
            ablation_delta_e6=40_000,
            seed_count=1,
            provenance="in_memory_simulation",
            tau_status="DERIVADO",
        )

    res = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=42,
        dim=16,
        out_dim=4,
        base_steps=30,
        adapt_steps=20,
        dream_steps=8,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=1770000700,
        max_ece_regression_bps=250,
        calibration_evaluator=_degrading_calibration_evaluator,
    )

    metrics = res["report"]["metrics"]
    # O candidato efetivamente melhorou heldout_loss (heldout_gain > 0)
    assert metrics["consolidated"]["heldout_gain"] > 0.0
    assert metrics["consolidated"]["ece_bps"] == 1100
    assert metrics["baseline"]["ece_bps"] == 400
    assert metrics["consolidated"]["ece_delta_bps"] == 700

    # Mesmo com ganho de MSE, o gate ACAL deve rejeitar fail-closed o ciclo
    assert res["aborted"] is True
    assert res["report"]["aborted"] is True
    assert res["abort_reason"] == "acal_ece_regression_exceeded"
    assert res["report"]["abort_reason"] == "acal_ece_regression_exceeded"
    assert res["acal_gate"]["accepted"] is False
    assert res["acal_gate"]["aborted"] is True
    assert res["acal_gate"]["reason"] == "acal_ece_regression_exceeded"

    # Fail-closed: não promove candidato nem emite WorkerExecutionRecord
    assert res["worker_record"] is None
    assert res["report"]["worker_execution_id"] is None
    assert (
        res["report"]["handoff_refs"]["candidate_ref"]
        == res["report"]["handoff_refs"]["baseline_ref"]
    )


def test_dream_rsi_real_ece_regression_returns_fail_closed_and_unified_acal_metrics(
    monkeypatch, tmp_path
):
    """Regressão real de ECE sem mock de calibration_evaluator retorna fail-closed sem exceção."""
    orig_stage_preds = dream_rsi_eval._stage_calibration_predictions

    def _perturbed_stage_preds(params, train_split, eval_split, *, error_threshold):
        preds = orig_stage_preds(
            params,
            train_split,
            eval_split,
            error_threshold=error_threshold,
        )
        # Na etapa consolidada (combined_train = base_train + shift_train), aplica perturbação
        # determinística superconfiante que eleva o ECE real acima do baseline.
        if int(train_split[0].shape[0]) > int(eval_split[0].shape[0]):
            return [(9_500, False) for _ in preds]
        return preds

    monkeypatch.setattr(
        dream_rsi_eval,
        "_stage_calibration_predictions",
        _perturbed_stage_preds,
    )
    monkeypatch.setenv("JAX_PLATFORMS", "cpu")

    res = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=42,
        dim=12,
        out_dim=3,
        base_steps=12,
        adapt_steps=8,
        dream_steps=4,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=1770000750,
        max_ece_regression_bps=0,
    )

    assert res["aborted"] is True
    assert res["report"]["aborted"] is True
    assert res["abort_reason"] == "acal_ece_regression_exceeded"
    assert res["report"]["abort_reason"] == "acal_ece_regression_exceeded"
    assert res["acal_gate"]["accepted"] is False
    assert res["acal_gate"]["aborted"] is True
    assert res["worker_record"] is None
    assert res["report"]["worker_execution_id"] is None
    assert (
        res["report"]["handoff_refs"]["candidate_ref"]
        == res["report"]["handoff_refs"]["baseline_ref"]
    )

    # Contrato unificado: acal_calibration (AcalCalibrationMetrics) e acal_ipc_calibration
    # (bloco assinado acal-ipc/v2) sem colisão de chaves e com ece_bps/brier_ppm idênticos.
    assert res["acal_calibration"] == res["report"]["acal_calibration"]
    assert res["acal_calibration"] == res["extensions"]["acal_calibration"]
    assert res["acal_ipc_calibration"] == res["extensions"]["acal_ipc_calibration"]
    assert (
        res["report"]["acal_ipc_calibration"] == res["acal_ipc_calibration"]["calibration_report"]
    )
    assert (
        res["report"]["acal_calibration"]["ece_bps"]
        == res["report"]["acal_ipc_calibration"]["ece_bps"]
    )
    assert (
        res["report"]["acal_calibration"]["brier_ppm"]
        == res["report"]["acal_ipc_calibration"]["brier_ppm"]
    )
    assert (
        res["report"]["metrics"]["consolidated"]["ece_bps"]
        == res["report"]["acal_ipc_calibration"]["ece_bps"]
    )
    assert (
        res["report"]["metrics"]["consolidated"]["brier_ppm"]
        == res["report"]["acal_ipc_calibration"]["brier_ppm"]
    )

    # O bundle de auditoria abortado deve permanecer verificável por validate_rsi_artifacts.
    artifact_dir = tmp_path / "aborted_audit_artifacts"
    ev_path = artifact_dir / "evidence" / "dream_rsi_aborted.json"
    ext_path = rsi_evidence.default_extensions_path(ev_path)
    rsi_evidence.write_evidence_bundle(ev_path, res["evidence_bundle"])
    rsi_evidence.write_extensions_attachment(ext_path, res["extensions"])
    summary = validate_rsi_artifacts.validate_artifact_bundle(
        artifact_dir,
        require_checkpoints=False,
        require_evidence=False,
        require_ablation=False,
        require_acal_calibration=True,
        trusted_pubkeys=[TEST_PUBKEY_HEX],
        replication_manifest={
            "initial_model_sha256": "a" * 64,
            "harness_sha256": "b" * 64,
            "seeds": [42],
            "compute_cost": {"estimated_flops": 1.0e6, "wall_clock_seconds": 0.5},
        },
    )
    assert len(summary["evidence_bundles"]) == 1
    assert (
        summary["evidence_bundles"][0]["acal_calibration"]["ece_bps"]
        == res["report"]["acal_calibration"]["ece_bps"]
    )


def test_dream_rsi_same_seed_produces_identical_ece_brier_and_ext_digest():
    """Reexecuções com a mesma seed produzem exatamente o mesmo ece_bps, brier_ppm e ext_digest."""
    kwargs = dict(
        seed=1337,
        dim=12,
        out_dim=3,
        base_steps=12,
        adapt_steps=8,
        dream_steps=4,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=1770000800,
    )
    r1 = dream_rsi_eval.run_dream_rsi_evaluation(**kwargs)
    r2 = dream_rsi_eval.run_dream_rsi_evaluation(**kwargs)

    for stage in ("baseline", "adapted", "consolidated"):
        m1 = r1["report"]["metrics"][stage]
        m2 = r2["report"]["metrics"][stage]
        assert isinstance(m1["ece_bps"], int)
        assert isinstance(m1["brier_ppm"], int)
        assert m1["ece_bps"] == m2["ece_bps"]
        assert m1["brier_ppm"] == m2["brier_ppm"]
        assert m1["ablation_delta_e6"] == m2["ablation_delta_e6"]

    ext1 = r1["extensions"]
    ext2 = r2["extensions"]
    assert ext1["acal_calibration"] == ext2["acal_calibration"]
    assert ext1["acal_calibration"]["provenance"] == "in_memory_simulation"
    assert ext1["acal_calibration"]["tau_status"] == "DERIVADO"

    digest1 = rsi_evidence.validate_extensions_attachment(
        ext1,
        bundle=r1["evidence_bundle"],
        require_acal_calibration=True,
    )
    digest2 = rsi_evidence.validate_extensions_attachment(
        ext2,
        bundle=r2["evidence_bundle"],
        require_acal_calibration=True,
    )
    assert digest1 == digest2


def test_dream_rsi_multiseed_ablation_enforces_min_20_seeds_and_evaluates_paired_ablation():
    """Gate de promoção multi-seed rejeita n < 20 e avalia ablação pareada com n >= 20."""
    # n = 3 < 20 deve ser rejeitado fail-closed
    too_few = dream_rsi_eval.run_dream_rsi_multiseed_ablation(
        seeds=[1, 2, 3],
        dim=8,
        out_dim=2,
        base_steps=4,
        adapt_steps=3,
        dream_steps=2,
        batch_size=16,
    )
    assert too_few["aborted"] is True
    assert too_few["abort_reason"] == "acal_insufficient_seeds"
    assert too_few["seed_count"] == 3

    # n = 20 cumpre o piso estatístico ACAL de promoção
    twenty_seeds = dream_rsi_eval.run_dream_rsi_multiseed_ablation(
        seeds=list(range(100, 120)),
        dim=8,
        out_dim=2,
        base_steps=4,
        adapt_steps=3,
        dream_steps=2,
        batch_size=16,
        max_ece_regression_bps=10_000,
    )
    assert twenty_seeds["seed_count"] == 20
    assert twenty_seeds["consolidated"]["seed_count"] == 20
    assert twenty_seeds["consolidated"]["provenance"] == "in_memory_simulation"
    assert twenty_seeds["consolidated"]["tau_status"] == "DERIVADO"
    assert twenty_seeds["aborted"] is False
    assert twenty_seeds["abort_reason"] is None


def test_rsi_core_records_deterministic_windowed_calibration_summary_and_aborts_on_regression():
    """rsi_core.run_training_loop registra resumo determinístico por janela e aborta se ECE degradar."""
    root = random.PRNGKey(21)
    k_init, k_train, k_eval = random.split(root, 3)
    state = v33.RSIState(dim=12, key=k_init)

    def _window_evaluator(_st, step, _hist):
        return rsi_evidence.AcalCalibrationMetrics(
            ece_bps=200 + int(step) * 25,
            brier_ppm=50_000 + int(step) * 1_000,
            ablation_delta_e6=15_000,
            seed_count=1,
            provenance="in_memory_simulation",
            tau_status="DERIVADO",
        )

    protocol_open = rsi_core.RsiPreregProtocol.create(steps=6, lr=0.02)
    hist1 = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=v33._loss,
        prereg_protocol=protocol_open,
        loss_extra_args=("sharp", 0.0),
        mode="sharp",
        n_samples=8,
        eval_key=k_eval,
        calibration_evaluator=_window_evaluator,
        calibration_window=2,
    )
    hist2 = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=v33._loss,
        prereg_protocol=protocol_open,
        loss_extra_args=("sharp", 0.0),
        mode="sharp",
        n_samples=8,
        eval_key=k_eval,
        calibration_evaluator=_window_evaluator,
        calibration_window=2,
    )

    assert hist1["aborted"] is False
    assert hist1["prereg_protocol_digest"] == protocol_open.protocol_digest
    assert len(hist1["acal_calibration"]) == 3
    assert [w["step"] for w in hist1["acal_calibration"]] == [1, 3, 5]
    assert hist1["acal_calibration"] == hist2["acal_calibration"]
    assert hist1["acal_calibration_summary"] == hist2["acal_calibration_summary"]
    assert hist1["acal_calibration_summary"] == {
        "ece_delta_bps": 100,
        "final_ablation_delta_e6": 15_000,
        "final_brier_ppm": 55_000,
        "final_ece_bps": 325,
        "initial_ece_bps": 225,
        "max_ece_bps": 325,
        "provenance": "in_memory_simulation",
        "tau_status": "DERIVADO",
        "windows": 3,
    }

    # Com teto estrito de regressão de ECE (40 bps), o loop deve abortar fail-closed
    protocol_strict = rsi_core.RsiPreregProtocol.create(
        steps=6,
        lr=0.02,
        max_ece_regression_bps=40,
    )
    hist_aborted = rsi_core.run_training_loop(
        state,
        k_train,
        loss_fn=v33._loss,
        prereg_protocol=protocol_strict,
        loss_extra_args=("sharp", 0.0),
        mode="sharp",
        n_samples=8,
        eval_key=k_eval,
        calibration_evaluator=_window_evaluator,
        calibration_window=2,
    )
    assert hist_aborted["aborted"] is True
    assert hist_aborted["abort_reason"] == "acal_ece_regression_exceeded"
    assert hist_aborted["prereg_protocol_digest"] == protocol_strict.protocol_digest
    assert hist_aborted["abort_details"]["rule"] == "ece_regression_exceeded"
    assert len(hist_aborted["acal_calibration"]) == 2


def test_dream_rsi_aborts_fail_closed_on_acal_ipc_ece_regression_without_mock(tmp_path):
    """Regressão real de ECE no caminho verify_acal_rsi_calibration aborta fail-closed sem mock."""
    res = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=1,
        dim=8,
        out_dim=2,
        base_steps=10,
        adapt_steps=8,
        dream_steps=4,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=1770000700,
        max_ece_regression_bps=0,
    )

    # Fonte única ACAL: o próprio gate detecta a regressão real de ECE sem mock
    assert res["acal_gate"]["aborted"] is True
    assert res["aborted"] is True
    assert res["abort_reason"] == "acal_ece_regression_exceeded"
    assert res["report"]["aborted"] is True
    assert res["report"]["abort_reason"] == "acal_ece_regression_exceeded"

    # Fail-closed: sem promoção nem WorkerExecutionRecord, candidate_ref == baseline_ref
    assert res["worker_record"] is None
    assert res["report"]["worker_execution_id"] is None
    assert (
        res["report"]["handoff_refs"]["candidate_ref"]
        == res["report"]["handoff_refs"]["baseline_ref"]
    )

    # Contrato unificado sem colisão de esquema sob acal_calibration
    assert res["acal_calibration"] == res["report"]["acal_calibration"]
    assert res["acal_calibration"] == res["extensions"]["acal_calibration"]
    assert isinstance(res["acal_ipc_calibration"], dict)
    assert res["acal_ipc_calibration"] == res["extensions"]["acal_ipc_calibration"]
    assert (
        res["report"]["acal_ipc_calibration"] == res["acal_ipc_calibration"]["calibration_report"]
    )
    assert (
        res["report"]["acal_calibration"]["ece_bps"]
        == res["report"]["acal_ipc_calibration"]["ece_bps"]
    )
    assert (
        res["report"]["acal_calibration"]["brier_ppm"]
        == res["report"]["acal_ipc_calibration"]["brier_ppm"]
    )

    # validate_rsi_artifacts com --require-acal-calibration aceita anexo com acal_calibration
    artifact_dir = tmp_path / "aborted_acal_only"
    ev_path = artifact_dir / "evidence" / "dream_rsi.json"
    ext_path = rsi_evidence.default_extensions_path(ev_path)
    rsi_evidence.write_evidence_bundle(ev_path, res["evidence_bundle"])
    rsi_evidence.write_extensions_attachment(ext_path, res["extensions"])

    summary = validate_rsi_artifacts.validate_artifact_bundle(
        artifact_dir,
        require_checkpoints=False,
        require_evidence=False,
        require_ablation=False,
        require_acal_calibration=True,
        trusted_pubkeys=[TEST_PUBKEY_HEX],
        replication_manifest={
            "initial_model_sha256": "c" * 64,
            "harness_sha256": "d" * 64,
            "seeds": [42],
            "compute_cost": {"estimated_flops": 1.0e6, "wall_clock_seconds": 0.5},
        },
    )
    assert len(summary["evidence_bundles"]) == 1
    assert (
        summary["evidence_bundles"][0]["acal_calibration"]["ece_bps"]
        == res["report"]["acal_calibration"]["ece_bps"]
    )

    # Anexo sem acal_calibration nem acal_ipc_calibration continua sendo rejeitado fail-closed
    empty_dir = tmp_path / "missing_both_acal"
    empty_ev_path = empty_dir / "evidence" / "dream_rsi.json"
    empty_ext_path = rsi_evidence.default_extensions_path(empty_ev_path)
    stripped_ext = {
        k: v
        for k, v in res["extensions"].items()
        if k not in ("acal_calibration", "acal_ipc_calibration")
    }
    stripped_digest = rsi_evidence.compute_extensions_digest(stripped_ext)
    stripped_bundle = dict(res["evidence_bundle"])
    stripped_content = rsi_evidence.parse_nostr_content(stripped_bundle["nostr_event"])
    stripped_tags = [
        t for t in stripped_bundle["nostr_event"]["tags"] if not (t and t[0] == "ext_digest")
    ]
    stripped_tags.append(["ext_digest", stripped_digest])
    stripped_bundle["nostr_event"] = rsi_evidence.sign_nostr_event(
        stripped_content,
        TEST_PRIVKEY_HEX,
        created_at=stripped_bundle["nostr_event"]["created_at"],
        kind=stripped_bundle["nostr_event"]["kind"],
        tags=stripped_tags,
        aux_rand=b"\x09" * 32,
    )
    rsi_evidence.write_evidence_bundle(empty_ev_path, stripped_bundle)
    rsi_evidence.write_extensions_attachment(empty_ext_path, stripped_ext)

    with pytest.raises(validate_rsi_artifacts.ArtifactValidationError):
        validate_rsi_artifacts.validate_artifact_bundle(
            empty_dir,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
            require_acal_calibration=True,
            trusted_pubkeys=[TEST_PUBKEY_HEX],
        )


@pytest.mark.parametrize("ceiling_reason", ["ece_ceiling_exceeded", "brier_ceiling_exceeded"])
def test_dream_rsi_converts_acal_ipc_ceiling_errors_to_structured_abort(
    monkeypatch, ceiling_reason
):
    """Erros de teto ECE/Brier em verify_acal_rsi_calibration viram aborto fail-closed estruturado."""
    real_verify = rsi_evidence.verify_acal_rsi_calibration

    def _verify_with_ceiling(*args, **kwargs):
        if kwargs.get("baseline_ece_bps") is not None:
            raise rsi_evidence.SchemaValidationError(
                f"{ceiling_reason}: simulado para teste de teto",
                reason=ceiling_reason,
            )
        return real_verify(*args, **kwargs)

    monkeypatch.setattr(rsi_evidence, "verify_acal_rsi_calibration", _verify_with_ceiling)

    res = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=0,
        dim=8,
        out_dim=2,
        base_steps=6,
        adapt_steps=4,
        dream_steps=2,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=1770000701,
        max_ece_regression_bps=10_000,
    )
    assert res["aborted"] is True
    assert res["abort_reason"] == ceiling_reason
    assert res["report"]["aborted"] is True
    assert res["report"]["abort_reason"] == ceiling_reason
    assert res["worker_record"] is None
    assert res["acal_ipc_calibration"] is None
    assert res["acal_calibration"] == res["report"]["acal_calibration"]
    assert (
        res["report"]["handoff_refs"]["candidate_ref"]
        == res["report"]["handoff_refs"]["baseline_ref"]
    )


def test_dream_rsi_reraises_non_calibration_schema_validation_errors(monkeypatch):
    """Erros de integridade/proveniência em verify_acal_rsi_calibration continuam falhando fechado."""
    real_verify = rsi_evidence.verify_acal_rsi_calibration
    call_count = 0

    def _verify_with_integrity_error(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return real_verify(*args, **kwargs)
        raise rsi_evidence.SchemaValidationError(
            "invalid_provenance_tau: forjado",
            reason="invalid_provenance_tau",
        )

    monkeypatch.setattr(rsi_evidence, "verify_acal_rsi_calibration", _verify_with_integrity_error)

    with pytest.raises(rsi_evidence.SchemaValidationError) as exc_info:
        dream_rsi_eval.run_dream_rsi_evaluation(
            seed=0,
            dim=8,
            out_dim=2,
            base_steps=6,
            adapt_steps=4,
            dream_steps=2,
            nostr_private_key_hex=TEST_PRIVKEY_HEX,
            created_at=1770000702,
            max_ece_regression_bps=10_000,
        )
    assert exc_info.value.reason == "invalid_provenance_tau"


def test_dream_rsi_aborts_fail_closed_on_conformal_shift_undercoverage(monkeypatch, tmp_path):
    """Bloqueia fail-closed (REJECTED_COVERAGE_EROSION) candidato com ECE válido mas cobertura sob T_shift erodida."""
    baseline_cal = rsi_evidence.AcalCalibrationMetrics(
        ece_bps=250,
        brier_ppm=70_000,
        ablation_delta_e6=45_000,
        seed_count=1,
        provenance="in_memory_simulation",
        tau_status="DERIVADO",
        conformal_shift=rsi_evidence.ConformalShiftMetrics(
            nominal_coverage_bps=9_000,
            empirical_coverage_bps=9_150,
            shift_coverage_bps=9_050,
            calibration_size=128,
            max_coverage_erosion_bps=200,
        ),
    )
    # Candidato com ece_bps dentro do limite (260 <= 250 + 500), mas cobertura sob T_shift
    # em 8_100 bps < target_coverage_bps - max_coverage_erosion_bps (9_000 - 200 = 8_800).
    eroded_candidate_cal = rsi_evidence.AcalCalibrationMetrics(
        ece_bps=260,
        brier_ppm=72_000,
        ablation_delta_e6=45_000,
        seed_count=1,
        provenance="in_memory_simulation",
        tau_status="DERIVADO",
        conformal_shift=rsi_evidence.ConformalShiftMetrics(
            nominal_coverage_bps=9_000,
            empirical_coverage_bps=9_050,
            shift_coverage_bps=8_100,
            calibration_size=128,
            max_coverage_erosion_bps=200,
        ),
    )

    policy = rsi_evidence.AcalCalibrationGatePolicy(
        max_ece_regression_bps=500,
        max_ece_bps=5_000,
        target_coverage_bps=9_000,
        max_coverage_erosion_bps=200,
        require_conformal_shift=True,
    )
    verdict = rsi_evidence.evaluate_acal_calibration_gate(
        baseline_cal,
        eroded_candidate_cal,
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.aborted is True
    assert verdict.reason == "REJECTED_COVERAGE_EROSION"
    assert verdict.shift_coverage_bps == 8_100
    assert verdict.target_coverage_bps == 9_000
    assert verdict.max_coverage_erosion_bps == 200

    # Integração Dream-RSI: ECE real dentro do limite, porém cobertura conformal sob T_shift degradada
    orig_conformal_metrics = dream_rsi_eval._stage_conformal_shift_metrics
    call_idx = 0

    def _eroded_consolidated_conformal(
        params,
        benchmarks,
        *,
        nominal_coverage_bps=dream_rsi_eval.DEFAULT_NOMINAL_COVERAGE_BPS,
        max_coverage_erosion_bps=dream_rsi_eval.DEFAULT_MAX_COVERAGE_EROSION_BPS,
    ):
        nonlocal call_idx
        call_idx += 1
        real_metrics = orig_conformal_metrics(
            params,
            benchmarks,
            nominal_coverage_bps=nominal_coverage_bps,
            max_coverage_erosion_bps=max_coverage_erosion_bps,
        )
        # Na 3a chamada (stage == "consolidated"), injeta erosão de cobertura sob T_shift
        if call_idx == 3:
            return rsi_evidence.ConformalShiftMetrics(
                nominal_coverage_bps=real_metrics.nominal_coverage_bps,
                empirical_coverage_bps=real_metrics.empirical_coverage_bps,
                shift_coverage_bps=8_100,
                calibration_size=real_metrics.calibration_size,
                max_coverage_erosion_bps=real_metrics.max_coverage_erosion_bps,
            )
        return real_metrics

    monkeypatch.setattr(
        dream_rsi_eval,
        "_stage_conformal_shift_metrics",
        _eroded_consolidated_conformal,
    )

    res = dream_rsi_eval.run_dream_rsi_evaluation(
        seed=42,
        dim=12,
        out_dim=3,
        base_steps=10,
        adapt_steps=8,
        dream_steps=4,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=1770000900,
        max_ece_regression_bps=10_000,
        target_coverage_bps=9_000,
        max_coverage_erosion_bps=200,
        require_conformal_shift=True,
    )
    assert res["aborted"] is True
    assert res["abort_reason"] == "REJECTED_COVERAGE_EROSION"
    assert res["report"]["aborted"] is True
    assert res["report"]["abort_reason"] == "REJECTED_COVERAGE_EROSION"
    assert res["acal_gate"]["accepted"] is False
    assert res["acal_gate"]["aborted"] is True
    assert res["acal_gate"]["reason"] == "REJECTED_COVERAGE_EROSION"
    assert res["worker_record"] is None
    assert (
        res["report"]["handoff_refs"]["candidate_ref"]
        == res["report"]["handoff_refs"]["baseline_ref"]
    )
    assert res["extensions"]["acal_calibration"]["conformal_shift"]["shift_coverage_bps"] == 8_100

    # Validação fail-closed em validate_rsi_artifacts
    art_verdict = validate_rsi_artifacts.validate_conformal_shift_coverage(
        res["extensions"]["acal_calibration"],
        policy=policy,
    )
    assert art_verdict.accepted is False
    assert art_verdict.aborted is True
    assert art_verdict.reason == "REJECTED_COVERAGE_EROSION"

    artifact_dir = tmp_path / "conformal_eroded_artifacts"
    ev_path = artifact_dir / "evidence" / "dream_rsi_eroded.json"
    ext_path = rsi_evidence.default_extensions_path(ev_path)
    rsi_evidence.write_evidence_bundle(ev_path, res["evidence_bundle"])
    rsi_evidence.write_extensions_attachment(ext_path, res["extensions"])

    with pytest.raises(
        validate_rsi_artifacts.ArtifactValidationError,
        match="REJECTED_COVERAGE_EROSION",
    ):
        validate_rsi_artifacts.validate_artifact_bundle(
            artifact_dir,
            require_checkpoints=False,
            require_evidence=False,
            require_ablation=False,
            require_acal_calibration=True,
            require_conformal_shift=True,
            trusted_pubkeys=[TEST_PUBKEY_HEX],
            replication_manifest={
                "initial_model_sha256": "e" * 64,
                "harness_sha256": "f" * 64,
                "seeds": [42],
                "compute_cost": {"estimated_flops": 1.0e6, "wall_clock_seconds": 0.5},
            },
        )


def test_dream_rsi_populates_deterministic_conformal_shift_metrics_and_validates_artifacts(
    tmp_path,
):
    """Avaliação nativa Dream-RSI preenche ConformalShiftMetrics determinístico e passa na auditoria."""
    kwargs = dict(
        seed=42,
        dim=12,
        out_dim=3,
        base_steps=12,
        adapt_steps=8,
        dream_steps=4,
        nostr_private_key_hex=TEST_PRIVKEY_HEX,
        created_at=1770000950,
        max_ece_regression_bps=10_000,
    )
    r1 = dream_rsi_eval.run_dream_rsi_evaluation(**kwargs)
    r2 = dream_rsi_eval.run_dream_rsi_evaluation(**kwargs)

    c1 = r1["acal_calibration"]["conformal_shift"]
    c2 = r2["acal_calibration"]["conformal_shift"]
    assert c1 == c2
    assert r1["extensions"]["acal_calibration"]["conformal_shift"] == c1
    assert c1["nominal_coverage_bps"] == rsi_evidence.DEFAULT_NOMINAL_COVERAGE_BPS
    assert c1["max_coverage_erosion_bps"] == rsi_evidence.DEFAULT_MAX_COVERAGE_EROSION_BPS
    assert c1["calibration_size"] >= 128
    min_req = c1["nominal_coverage_bps"] - c1["max_coverage_erosion_bps"]
    assert c1["empirical_coverage_bps"] >= min_req
    assert c1["shift_coverage_bps"] >= min_req
    assert r1["aborted"] is False
    assert r1["abort_reason"] is None

    art_verdict = validate_rsi_artifacts.validate_conformal_shift_coverage(
        r1["extensions"]["acal_calibration"],
        require_conformal_shift=True,
    )
    assert art_verdict.accepted is True
    assert art_verdict.aborted is False
    assert art_verdict.reason is None

    artifact_dir = tmp_path / "conformal_valid_artifacts"
    ev_path = artifact_dir / "evidence" / "dream_rsi_valid.json"
    ext_path = rsi_evidence.default_extensions_path(ev_path)
    rsi_evidence.write_evidence_bundle(ev_path, r1["evidence_bundle"])
    rsi_evidence.write_extensions_attachment(ext_path, r1["extensions"])

    summary = validate_rsi_artifacts.validate_artifact_bundle(
        artifact_dir,
        require_checkpoints=False,
        require_evidence=False,
        require_ablation=False,
        require_acal_calibration=True,
        require_conformal_shift=True,
        trusted_pubkeys=[TEST_PUBKEY_HEX],
        replication_manifest={
            "initial_model_sha256": "1" * 64,
            "harness_sha256": "2" * 64,
            "seeds": [42],
            "compute_cost": {"estimated_flops": 1.0e6, "wall_clock_seconds": 0.5},
        },
    )
    assert summary["evidence_bundles"][0]["conformal_shift_gate"]["accepted"] is True
    assert summary["evidence_bundles"][0]["conformal_shift_gate"]["aborted"] is False

    # Ausência de conformal_shift quando require_conformal_shift=True deve falhar fechado
    no_conformal = {
        k: v for k, v in r1["extensions"]["acal_calibration"].items() if k != "conformal_shift"
    }
    missing_verdict = validate_rsi_artifacts.validate_conformal_shift_coverage(
        no_conformal,
        require_conformal_shift=True,
    )
    assert missing_verdict.accepted is False
    assert missing_verdict.aborted is True
    assert missing_verdict.reason == "REJECTED_COVERAGE_EROSION"


