"""Testes de consumidor e integração ponta a ponta do harness pré-registrado `AGI-DEF-01`.

Exercita o pipeline canônico F1–F6 (`experiment_contract`, `agi_eval_protocol`,
`cognitive_candidate_pipeline`, `independent_assurance`) consumindo diretamente
`agi_def_01_harness` nos 4 pilares obrigatórios:
1. Generalização OOD (`LifelongProjector` + `SelfModel`);
2. Transferência entre tarefas/domínios multi-seed (`n >= 20`);
3. Retenção de estado/memória pós-restart real em SQLite + cadeia episódica;
4. Orçamento computacional comparável (operações, `estimated_flops`, `inference_ms`, `budget_ratio`).
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_runtime.agi_def_01_harness import (
    DEFAULT_HTN_UNSEEN_COMPOSITION_PAIRS,
    DEFAULT_MIN_SEEDS,
    DEFAULT_PREREG_SEEDS,
    AgiDef01ComputeBudget,
    AgiDef01ContractError,
    AgiDef01Dimension,
    AgiDef01DimensionOutcome,
    AgiDef01EpisodeRecord,
    AgiDef01PreregSpec,
    AgiDef01ReceiptVerificationError,
    AgiDef01TauLabel,
    AgiDef01Verdict,
    _sign_agi_def_01_receipt,
    build_agi_def_01_prereg_contract,
    evaluate_agi_def_01_with_f1_to_f6,
    run_agi_def_01_prereg_harness,
    run_htn_compositional_generalization_probe,
    verify_agi_def_01_receipt,
)
from arkhe_runtime.agi_eval_protocol import (
    COMPOSITIONAL_BELOW_THRESHOLD_REASON,
    COMPOSITIONAL_PAIR_LEAKAGE_REASON,
    COMPOSITIONAL_REENGINEERING_REQUIRED_REASON,
    ProtocolVerdictStatus,
    evaluate_compositional_generalization,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import PosthocMetricRedefinitionError
from arkhe_runtime.hierarchy import HierarchicalPlanner
from arkhe_runtime.independent_assurance import AssuranceGateStatus

NOW = 1_760_200_000


def _make_default_spec(
    experiment_id: str = "exp-agi-def-01-canonical",
    *,
    fast: bool = False,
) -> AgiDef01PreregSpec:
    if fast:
        return AgiDef01PreregSpec(
            experiment_id=experiment_id,
            contract_id=f"prereg-{experiment_id}",
            seeds=DEFAULT_PREREG_SEEDS,
            min_seeds=DEFAULT_MIN_SEEDS,
            source_steps=32,
            target_steps=12,
            eval_samples=24,
            require_external_replication=True,
        )
    return AgiDef01PreregSpec(
        experiment_id=experiment_id,
        contract_id=f"prereg-{experiment_id}",
        seeds=DEFAULT_PREREG_SEEDS,
        min_seeds=DEFAULT_MIN_SEEDS,
        require_external_replication=True,
    )


def test_agi_def_01_end_to_end_f1_to_f6_and_epistemic_discipline(tmp_path: Path) -> None:
    """Executa AGI-DEF-01 real em 20 seeds conectado a F1–F6 e verifica disciplina epistêmica τ."""
    spec = _make_default_spec()
    eval_priv, eval_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])

    result = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "sqlite_run",
        now=NOW,
        evaluator_private_key_hex=eval_priv,
    )

    receipt = result.receipt
    assert result.f1_to_f6 is not None
    assert receipt.seed_count == 20
    assert receipt.prereg_digest == spec.canonical_digest()
    assert receipt.manifest_digest == result.f1_to_f6.manifest.artifact_digest()
    assert receipt.f2_measurement_digest == result.f1_to_f6.f6_bundle.f2_measurement_digest
    assert receipt.f6_bundle_digest == result.f1_to_f6.f6_bundle.bundle_digest

    # Verifica assinatura criptográfica Ed25519 e invariantes epistêmicos no recibo.
    verified = verify_agi_def_01_receipt(
        receipt,
        key_registry=registry,
        expected_prereg_digest=spec.canonical_digest(),
        expected_manifest_digest=result.f1_to_f6.manifest.artifact_digest(),
    )
    assert verified.receipt_digest() == receipt.receipt_digest()

    # Todos os 4 pilares foram efetivamente executados em 20 seeds (2 condições por pilar).
    assert len(result.episodes) == 20 * 3 * 2
    assert receipt.ood_outcome.dimension is AgiDef01Dimension.OOD_GENERALIZATION
    assert receipt.transfer_outcome.dimension is AgiDef01Dimension.CROSS_TASK_TRANSFER
    assert receipt.post_restart_outcome.dimension is AgiDef01Dimension.POST_RESTART_RETENTION
    assert receipt.compute_budget_outcome.dimension is AgiDef01Dimension.COMPARABLE_COMPUTE_BUDGET

    # Retenção pós-restart real em SQLite deve ser verificável e superior ao controle efêmero.
    assert receipt.post_restart_outcome.passed is True
    assert receipt.post_restart_outcome.candidate_mean >= spec.min_post_restart_retention
    assert receipt.post_restart_outcome.gain > 0.0

    # Telemetria de orçamento computacional completa e dentro do teto comparável.
    assert receipt.compute_budget.telemetry_complete is True
    assert receipt.compute_budget.within_budget is True
    assert receipt.compute_budget.candidate_operations > 0
    assert receipt.compute_budget.candidate_estimated_flops > 0
    assert receipt.compute_budget.candidate_inference_ms > 0.0
    assert receipt.compute_budget.budget_ratio <= spec.max_budget_ratio

    # Disciplina epistêmica estrita: sem replicação cega externa por terceiros,
    # o veredito NUNCA pode ser DEMONSTRATED nem CONFIRMADO, e F6 deve bloquear.
    assert receipt.external_replication_verified is False
    assert receipt.global_agi_validated is False
    assert receipt.verdict in (AgiDef01Verdict.NOT_DEMONSTRATED, AgiDef01Verdict.INCONCLUSIVE)
    assert receipt.verdict is not AgiDef01Verdict.DEMONSTRATED
    assert receipt.tau_label in (AgiDef01TauLabel.DERIVADO, AgiDef01TauLabel.HIPOTESE)
    assert receipt.tau_label is not AgiDef01TauLabel.CONFIRMADO
    assert "missing_independent_external_blind_replication" in receipt.refuted_criteria
    assert result.f1_to_f6.f6_decision.status is AssuranceGateStatus.NOT_DEMONSTRATED
    assert result.f1_to_f6.f6_decision.global_agi_validated is False


def test_agi_def_01_deterministic_reproducibility_across_runs(tmp_path: Path) -> None:
    """Duas execuções independentes com a mesma spec e seeds reproduzem digests e métricas exatas."""
    spec = _make_default_spec("exp-agi-def-01-repro", fast=True)
    eval_priv, _ = generate_evaluator_keypair()

    res_a = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "run_a",
        now=NOW,
        evaluator_private_key_hex=eval_priv,
    )
    res_b = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "run_b",
        now=NOW,
        evaluator_private_key_hex=eval_priv,
    )

    assert res_a.receipt.prereg_digest == res_b.receipt.prereg_digest
    assert res_a.receipt.manifest_digest == res_b.receipt.manifest_digest
    assert res_a.receipt.ood_outcome == res_b.receipt.ood_outcome
    assert res_a.receipt.transfer_outcome == res_b.receipt.transfer_outcome
    assert res_a.receipt.post_restart_outcome == res_b.receipt.post_restart_outcome
    assert res_a.receipt.compute_budget.candidate_operations == (
        res_b.receipt.compute_budget.candidate_operations
    )
    assert res_a.receipt.compute_budget.candidate_estimated_flops == (
        res_b.receipt.compute_budget.candidate_estimated_flops
    )
    assert res_a.receipt.verdict == res_b.receipt.verdict


def test_agi_def_01_post_restart_sqlite_corruption_fails_closed(tmp_path: Path) -> None:
    """Controle negativo: corrupção no SQLite antes do reload zera retenção sem fallback silencioso."""
    spec = _make_default_spec("exp-agi-def-01-corrupt-sqlite", fast=True)
    result = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "corrupt_run",
        now=NOW,
        corrupt_sqlite_before_reload=True,
    )

    assert result.receipt.post_restart_outcome.passed is False
    assert result.receipt.post_restart_outcome.candidate_mean == 0.0
    assert "post_restart_retention_below_threshold" in result.receipt.refuted_criteria
    assert result.receipt.verdict is AgiDef01Verdict.NOT_DEMONSTRATED
    assert result.receipt.tau_label is AgiDef01TauLabel.HIPOTESE


def test_agi_def_01_compute_budget_overrun_and_omitted_telemetry_fail_closed(
    tmp_path: Path,
) -> None:
    """Estouro de orçamento comparável ou omissão de telemetria força rejeição fail-closed."""
    spec_overrun = _make_default_spec("exp-agi-def-01-budget-overrun", fast=True)
    res_overrun = evaluate_agi_def_01_with_f1_to_f6(
        spec_overrun,
        storage_dir=tmp_path / "overrun",
        now=NOW,
        candidate_budget_multiplier=1.60,
    )
    assert res_overrun.receipt.compute_budget.within_budget is False
    assert res_overrun.receipt.compute_budget.budget_ratio > spec_overrun.max_budget_ratio
    assert res_overrun.receipt.compute_budget_outcome.passed is False
    assert "comparable_compute_budget_exceeded" in res_overrun.receipt.refuted_criteria
    assert res_overrun.receipt.verdict is AgiDef01Verdict.NOT_DEMONSTRATED
    assert res_overrun.receipt.tau_label is AgiDef01TauLabel.HIPOTESE

    spec_missing = _make_default_spec("exp-agi-def-01-missing-telemetry", fast=True)
    res_missing = evaluate_agi_def_01_with_f1_to_f6(
        spec_missing,
        storage_dir=tmp_path / "missing_tel",
        now=NOW,
        omit_candidate_telemetry=True,
    )
    assert res_missing.receipt.compute_budget.telemetry_complete is False
    assert res_missing.receipt.compute_budget.within_budget is False
    assert "missing_or_invalid_compute_telemetry" in res_missing.receipt.refuted_criteria
    assert res_missing.receipt.verdict is AgiDef01Verdict.NOT_DEMONSTRATED


def test_agi_def_01_insufficient_seeds_never_approved(tmp_path: Path) -> None:
    """Número insuficiente de seeds (< 20) bloqueia aprovação em modo fail-closed."""
    short_spec = AgiDef01PreregSpec(
        experiment_id="exp-agi-def-01-short-seeds",
        contract_id="prereg-exp-agi-def-01-short-seeds",
        seeds=(11, 22, 33, 44, 55, 66),
        min_seeds=DEFAULT_MIN_SEEDS,
    )
    result = evaluate_agi_def_01_with_f1_to_f6(
        short_spec,
        storage_dir=tmp_path / "short_seeds",
        now=NOW,
    )
    assert "insufficient_seed_count" in result.receipt.refuted_criteria
    assert result.receipt.verdict in (
        AgiDef01Verdict.INCONCLUSIVE,
        AgiDef01Verdict.NOT_DEMONSTRATED,
    )
    assert result.receipt.verdict is not AgiDef01Verdict.DEMONSTRATED
    assert result.receipt.tau_label is AgiDef01TauLabel.HIPOTESE


def test_agi_def_01_rejects_posthoc_threshold_redefinition(tmp_path: Path) -> None:
    """Alterar limiares após assinar o `CognitivePreregContract` falha fechado (F0-I10)."""
    spec = _make_default_spec("exp-agi-def-01-posthoc", fast=True)
    eval_priv, eval_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])

    signed_prereg = build_agi_def_01_prereg_contract(
        spec,
        signer_private_key_hex=eval_priv,
        registered_at=NOW - 100,
    )
    base_result = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "base",
        now=NOW,
        evaluator_private_key_hex=eval_priv,
    )
    assert base_result.f1_to_f6 is not None

    # Relaxar limiar de OOD pós-registro deve levantar PosthocMetricRedefinitionError.
    relaxed_spec = replace(spec, min_ood_score=0.20)
    with pytest.raises(PosthocMetricRedefinitionError) as exc_info:
        run_agi_def_01_prereg_harness(
            relaxed_spec,
            manifest=base_result.f1_to_f6.manifest,
            prereg_contract=signed_prereg,
            key_registry=registry,
            evaluator_private_key_hex=eval_priv,
            storage_dir=tmp_path / "posthoc",
            issued_at=NOW,
        )
    assert exc_info.value.reason == "posthoc_metric_redefinition_rejected"


def test_agi_def_01_receipt_verifier_blocks_forged_demonstrated_and_confirmado(
    tmp_path: Path,
) -> None:
    """Verificador rejeita recibos adulterados ou forjados como DEMONSTRATED/CONFIRMADO."""
    spec = _make_default_spec("exp-agi-def-01-antiforgery", fast=True)
    eval_priv, eval_pub = generate_evaluator_keypair()
    registry = EvaluatorKeyRegistry(trusted_pubkeys=[eval_pub])

    result = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "antiforgery",
        now=NOW,
        evaluator_private_key_hex=eval_priv,
    )
    valid_receipt = result.receipt

    # 1. Adulterar campo sem reassinar -> assinatura Ed25519 inválida.
    tampered_unsigned = replace(valid_receipt, seed_count=999)
    with pytest.raises(AgiDef01ReceiptVerificationError) as exc_sig:
        verify_agi_def_01_receipt(tampered_unsigned, key_registry=registry)
    assert exc_sig.value.reason == "invalid_receipt_signature"

    # 2. Forjar DEMONSTRATED sem replicação externa (mesmo reassinado com chave confiável).
    forged_demo = _sign_agi_def_01_receipt(
        unsigned_receipt=replace(
            valid_receipt,
            verdict=AgiDef01Verdict.DEMONSTRATED,
            external_replication_verified=False,
        ),
        evaluator_private_key_hex=eval_priv,
    )
    with pytest.raises(AgiDef01ReceiptVerificationError) as exc_demo:
        verify_agi_def_01_receipt(forged_demo, key_registry=registry)
    assert exc_demo.value.reason == "forged_demonstrated_without_external_replication"

    # 3. Forjar CONFIRMADO sem replicação externa.
    forged_confirmado = _sign_agi_def_01_receipt(
        unsigned_receipt=replace(
            valid_receipt,
            tau_label=AgiDef01TauLabel.CONFIRMADO,
            external_replication_verified=False,
        ),
        evaluator_private_key_hex=eval_priv,
    )
    with pytest.raises(AgiDef01ReceiptVerificationError) as exc_conf:
        verify_agi_def_01_receipt(forged_confirmado, key_registry=registry)
    assert exc_conf.value.reason == "forged_confirmado_without_external_replication"

    # 4. Forjar global_agi_validated=True.
    forged_global = _sign_agi_def_01_receipt(
        unsigned_receipt=replace(valid_receipt, global_agi_validated=True),
        evaluator_private_key_hex=eval_priv,
    )
    with pytest.raises(AgiDef01ReceiptVerificationError) as exc_global:
        verify_agi_def_01_receipt(forged_global, key_registry=registry)
    assert exc_global.value.reason == "forbidden_global_agi_claim"


def test_def01_harness_uses_canonical_cycle_resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Garante que o harness AGI-DEF-01 usa a API canônica de WAL do AgenticCognitiveCycle."""
    from arkhe_runtime import agi_def_01_harness as harness_mod
    from arkhe_runtime.orchestrator import AgenticCognitiveCycle

    # Helpers SQLite ad-hoc duplicados devem ter sido removidos.
    assert not hasattr(harness_mod, "_save_projector_and_receipts_sqlite")
    assert not hasattr(harness_mod, "_load_projector_and_receipts_sqlite")

    commit_calls: list[str] = []
    resume_calls: list[Path | None] = []
    orig_commit = AgenticCognitiveCycle.commit_run_checkpoint
    orig_resume = AgenticCognitiveCycle.resume_from_checkpoint

    def _spy_commit(self: AgenticCognitiveCycle, state_id: str | None = None):
        handle = orig_commit(self, state_id=state_id)
        commit_calls.append(handle.state_id)
        return handle

    def _spy_resume(
        self: AgenticCognitiveCycle,
        checkpoint_db_path: str | Path | None = None,
        *,
        state_id: str | None = None,
    ):
        resume_calls.append(None if checkpoint_db_path is None else Path(checkpoint_db_path))
        return orig_resume(self, checkpoint_db_path, state_id=state_id)

    monkeypatch.setattr(AgenticCognitiveCycle, "commit_run_checkpoint", _spy_commit)
    monkeypatch.setattr(AgenticCognitiveCycle, "resume_from_checkpoint", _spy_resume)

    spec = _make_default_spec("exp-agi-def-01-canonical-resume", fast=True)
    result = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "canonical_resume",
        now=NOW,
    )

    assert len(commit_calls) == len(spec.seeds)
    assert len(resume_calls) == len(spec.seeds)
    assert result.receipt.post_restart_outcome.passed is True
    assert result.receipt.post_restart_outcome.candidate_mean >= spec.min_post_restart_retention
    assert result.receipt.global_agi_validated is False

    post_restart_candidates = [
        ep
        for ep in result.episodes
        if ep.dimension is AgiDef01Dimension.POST_RESTART_RETENTION and ep.condition == "candidate"
    ]
    assert len(post_restart_candidates) == len(spec.seeds)
    for ep in post_restart_candidates:
        assert ep.metadata["resume_mode"] == "canonical_cycle_wal"
        assert ep.metadata["digest_verified"] is True
        assert ep.metadata["chain_verified"] is True
        assert isinstance(ep.metadata["checkpoint_digest"], str)
        assert ep.metadata["checkpoint_digest"].startswith(("blake3:", "sha256:"))


def test_def01_harness_evaluates_unseen_htn_composition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Harness DEF-01 avalia recombinação inédita multi-seed via HierarchicalPlanner.plan(), valida pós-condições causais, reprova ablações e mantém global_agi_validated=False."""
    # 1. Sonda HTN canônica multi-seed: execução real via HierarchicalPlanner.plan(),
    #    cadeias inéditas de profundidade >= 2–3 estritamente disjuntas do treino e zero reengenharia.
    plan_calls = 0
    original_plan = HierarchicalPlanner.plan

    def _spy_plan(self: HierarchicalPlanner, *args: object, **kwargs: object) -> dict:
        nonlocal plan_calls
        plan_calls += 1
        return original_plan(self, *args, **kwargs)

    monkeypatch.setattr(HierarchicalPlanner, "plan", _spy_plan)
    metric = run_htn_compositional_generalization_probe()
    monkeypatch.undo()

    assert set(metric.seen_training_pairs).isdisjoint(set(metric.unseen_held_out_pairs))
    assert metric.zero_reengineering_verified is True
    assert metric.composition_success_rate == 1.0
    assert set(metric.unseen_held_out_pairs) == set(DEFAULT_HTN_UNSEEN_COMPOSITION_PAIRS)
    assert len(metric.seeds_evaluated) >= 3
    assert metric.seeds_evaluated == DEFAULT_PREREG_SEEDS
    assert metric.min_chain_depth >= 2
    assert metric.postcondition_pass_rate == 1.0
    assert metric.planner_invocations == plan_calls
    assert metric.planner_invocations > (
        len(metric.seeds_evaluated) * len(DEFAULT_HTN_UNSEEN_COMPOSITION_PAIRS) * 2
    )

    audit = evaluate_compositional_generalization(metric, min_composition_success_rate=0.80)
    assert audit.passed is True
    assert audit.leaked_pairs == ()

    # 2. Controle negativo de ablação (sem propagação de estado + par com pré-condição dependente) -> reprova.
    dependent_pairs = (
        ("OBSERVE", "EXPLOIT_OBSERVED_HEADROOM"),
        ("PROBE_NOVELTY", "EXPLOIT_OBSERVED_HEADROOM"),
    )
    failed_metric = run_htn_compositional_generalization_probe(
        unseen_held_out_pairs=dependent_pairs,
        disable_state_propagation=True,
    )
    assert len(failed_metric.seeds_evaluated) >= 3
    assert failed_metric.min_chain_depth >= 2
    assert failed_metric.planner_invocations > 0
    assert failed_metric.composition_success_rate == 0.0
    failed_audit = evaluate_compositional_generalization(
        failed_metric, min_composition_success_rate=0.50
    )
    assert failed_audit.passed is False
    assert COMPOSITIONAL_BELOW_THRESHOLD_REASON in failed_audit.reasons

    # 2b. Controle negativo de pós-condição causal corrompida -> falha determinística.
    corrupted_metric = run_htn_compositional_generalization_probe(
        corrupt_postcondition=True,
    )
    assert len(corrupted_metric.seeds_evaluated) >= 3
    assert corrupted_metric.min_chain_depth >= 2
    assert corrupted_metric.planner_invocations > 0
    assert corrupted_metric.postcondition_pass_rate == 0.0
    assert corrupted_metric.composition_success_rate == 0.0
    corrupted_audit = evaluate_compositional_generalization(
        corrupted_metric, min_composition_success_rate=0.50
    )
    assert corrupted_audit.passed is False
    assert COMPOSITIONAL_BELOW_THRESHOLD_REASON in corrupted_audit.reasons

    # 3. Controle negativo de reengenharia ad-hoc no HTNRegistry -> reprova.
    reeng_metric = run_htn_compositional_generalization_probe(simulate_reengineering=True)
    assert reeng_metric.zero_reengineering_verified is False
    reeng_audit = evaluate_compositional_generalization(
        reeng_metric, min_composition_success_rate=0.50
    )
    assert reeng_audit.passed is False
    assert COMPOSITIONAL_REENGINEERING_REQUIRED_REASON in reeng_audit.reasons

    # 4. Integração ponta a ponta no harness DEF-01 (run_agi_def_01_prereg_harness + F2 AgiEvalReport):
    #    - Execução limpa preserva global_agi_validated=False
    #    - Vazamento de par visto no held-out reprova relatório e recibo fail-closed
    spec = _make_default_spec("exp-agi-def-01-htn-comp", fast=True)
    eval_priv, _ = generate_evaluator_keypair()

    clean_res = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "htn_clean",
        now=NOW,
        evaluator_private_key_hex=eval_priv,
    )
    assert clean_res.compositional_metric is not None
    assert clean_res.compositional_audit is not None
    assert clean_res.compositional_audit.passed is True
    assert clean_res.compositional_metric.zero_reengineering_verified is True
    assert len(clean_res.compositional_metric.seeds_evaluated) >= 3
    assert clean_res.compositional_metric.min_chain_depth >= 2
    assert clean_res.compositional_metric.postcondition_pass_rate == 1.0
    assert clean_res.compositional_metric.planner_invocations > 0
    assert clean_res.receipt.global_agi_validated is False
    if clean_res.f1_to_f6 is not None:
        assert clean_res.f1_to_f6.f2_verdict.compositional_audit is not None
        assert clean_res.f1_to_f6.f2_verdict.compositional_audit.passed is True
        assert clean_res.f1_to_f6.f2_verdict.global_agi_validated is False

    leaked_res = evaluate_agi_def_01_with_f1_to_f6(
        spec,
        storage_dir=tmp_path / "htn_leaked",
        now=NOW,
        evaluator_private_key_hex=eval_priv,
        unseen_htn_pairs=(("HOLD_STABILITY", "OBSERVE"), ("OBSERVE", "EXPLOIT_OBSERVED_HEADROOM")),
    )
    assert leaked_res.compositional_audit is not None
    assert leaked_res.compositional_audit.passed is False
    assert ("HOLD_STABILITY", "OBSERVE") in leaked_res.compositional_audit.leaked_pairs
    assert COMPOSITIONAL_PAIR_LEAKAGE_REASON in leaked_res.receipt.refuted_criteria
    assert leaked_res.receipt.verdict is AgiDef01Verdict.NOT_DEMONSTRATED
    assert leaked_res.receipt.tau_label is AgiDef01TauLabel.HIPOTESE
    assert leaked_res.receipt.global_agi_validated is False
    if leaked_res.f1_to_f6 is not None:
        assert leaked_res.f1_to_f6.f2_verdict.status is ProtocolVerdictStatus.FAILED
        assert leaked_res.f1_to_f6.f2_verdict.global_agi_validated is False


@pytest.mark.parametrize(
    ("bad_hex", "expected_len"),
    [
        ("aa" + (" " * 60) + "bb", 64),
        ("aa" + ("\t" * 60) + "bb", 64),
        ("aa" + ("\n" * 60) + "bb", 64),
        ("0xaa" + (" " * 60) + "bb", 64),
        ("A" * 64, 64),
        ("aa" + (" " * 124) + "bb", 128),
        ("aa" + ("\t" * 124) + "bb", 128),
        ("aa" + ("\n" * 124) + "bb", 128),
        ("A" * 128, 128),
    ],
)
def test_agi_def_01_require_hex_rejects_whitespace_and_uppercase(
    bad_hex: str, expected_len: int
) -> None:
    """Validador _require_hex de agi_def_01_harness deve rejeitar whitespace interno e hex maiúsculo."""
    from arkhe_runtime.agi_def_01_harness import AgiDef01ContractError, _require_hex

    with pytest.raises(AgiDef01ContractError):
        _require_hex(bad_hex, expected_len, "digest")


@pytest.mark.parametrize(
    "bad_value",
    [float("nan"), float("inf"), float("-inf"), True, False],
)
@pytest.mark.parametrize(
    "field_name",
    ["p_value", "baseline_mean", "candidate_mean", "gain", "threshold_applied"],
)
def test_agi_def_01_dimension_outcome_to_canonical_dict_rejects_nan_inf_and_bool(
    field_name: str, bad_value: object
) -> None:
    """AgiDef01DimensionOutcome.to_canonical_dict deve rejeitar NaN/±Inf/bool antes dos clamps (sem forjar p_value_e6=0)."""
    valid_outcome = AgiDef01DimensionOutcome(
        dimension=AgiDef01Dimension.OOD_GENERALIZATION,
        passed=False,
        candidate_mean=0.75,
        baseline_mean=0.50,
        gain=0.25,
        p_value=0.04,
        wins=16,
        losses=4,
        episode_count=20,
        threshold_applied=0.50,
    )
    corrupted = replace(valid_outcome, **{field_name: bad_value})  # type: ignore[arg-type]
    with pytest.raises(AgiDef01ContractError):
        corrupted.to_canonical_dict()


@pytest.mark.parametrize(
    "bad_value",
    [float("nan"), float("inf"), float("-inf"), True, False],
)
@pytest.mark.parametrize(
    "field_name",
    ["score", "in_distribution_score", "inference_ms"],
)
def test_agi_def_01_episode_record_to_canonical_dict_rejects_nan_inf_and_bool(
    field_name: str, bad_value: object
) -> None:
    """AgiDef01EpisodeRecord.to_canonical_dict deve rejeitar NaN/±Inf/bool antes dos clamps."""
    valid_record = AgiDef01EpisodeRecord(
        seed=101,
        dimension=AgiDef01Dimension.OOD_GENERALIZATION,
        condition="candidate",
        score=0.72,
        in_distribution_score=0.81,
        operations_count=128,
        estimated_flops=4096,
        inference_ms=1.25,
        state_digest="a" * 64,
        metadata={"mode": "eval"},
    )
    corrupted = replace(valid_record, **{field_name: bad_value})  # type: ignore[arg-type]
    with pytest.raises(AgiDef01ContractError):
        corrupted.to_canonical_dict()


@pytest.mark.parametrize(
    "bad_value",
    [float("nan"), float("inf"), float("-inf"), True, False],
)
@pytest.mark.parametrize(
    "field_name",
    [
        "max_budget_ratio",
        "candidate_inference_ms",
        "baseline_inference_ms",
        "operations_ratio",
        "flops_ratio",
        "wall_time_ratio",
        "budget_ratio",
    ],
)
def test_agi_def_01_compute_budget_to_canonical_dict_rejects_nan_inf_and_bool(
    field_name: str, bad_value: object
) -> None:
    """AgiDef01ComputeBudget.to_canonical_dict deve rejeitar NaN/±Inf/bool antes dos clamps."""
    valid_budget = AgiDef01ComputeBudget(
        max_budget_ratio=1.25,
        candidate_operations=100,
        baseline_operations=100,
        candidate_estimated_flops=1000,
        baseline_estimated_flops=1000,
        candidate_inference_ms=2.0,
        baseline_inference_ms=2.0,
        operations_ratio=1.0,
        flops_ratio=1.0,
        wall_time_ratio=1.0,
        budget_ratio=1.0,
        within_budget=True,
        telemetry_complete=True,
    )
    corrupted = replace(valid_budget, **{field_name: bad_value})  # type: ignore[arg-type]
    with pytest.raises(AgiDef01ContractError):
        corrupted.to_canonical_dict()


@pytest.mark.parametrize("bad_value", [float("nan"), float("inf"), float("-inf"), True, False])
def test_agi_def_01_to_canonical_dict_and_f2_profile_reject_non_finite_and_bool(
    bad_value: float | bool,
) -> None:
    """to_canonical_dict() e build_agi_def_01_f2_profile falham fechado com NaN, ±Inf ou bool antes de quantize_e6."""
    from arkhe_runtime.agi_def_01_harness import build_agi_def_01_f2_profile

    valid_budget = AgiDef01ComputeBudget(
        max_budget_ratio=1.25,
        candidate_operations=100,
        baseline_operations=100,
        candidate_estimated_flops=10_000,
        baseline_estimated_flops=10_000,
        candidate_inference_ms=12.5,
        baseline_inference_ms=12.0,
        operations_ratio=1.0,
        flops_ratio=1.0,
        wall_time_ratio=1.04,
        budget_ratio=1.04,
        within_budget=True,
        telemetry_complete=True,
    )
    for field_name in (
        "max_budget_ratio",
        "candidate_inference_ms",
        "baseline_inference_ms",
        "operations_ratio",
        "flops_ratio",
        "wall_time_ratio",
        "budget_ratio",
    ):
        corrupted_budget = replace(valid_budget, **{field_name: bad_value})  # type: ignore[arg-type]
        with pytest.raises(AgiDef01ContractError):
            corrupted_budget.to_canonical_dict()

    valid_episode = AgiDef01EpisodeRecord(
        seed=101,
        dimension=AgiDef01Dimension.OOD_GENERALIZATION,
        condition="candidate",
        score=0.72,
        in_distribution_score=0.85,
        operations_count=100,
        estimated_flops=10_000,
        inference_ms=5.2,
        state_digest="a" * 64,
        metadata={"lesion_applied": False},
    )
    for field_name in ("score", "in_distribution_score", "inference_ms"):
        corrupted_episode = replace(valid_episode, **{field_name: bad_value})  # type: ignore[arg-type]
        with pytest.raises(AgiDef01ContractError):
            corrupted_episode.to_canonical_dict()

    valid_outcome = AgiDef01DimensionOutcome(
        dimension=AgiDef01Dimension.OOD_GENERALIZATION,
        passed=True,
        candidate_mean=0.75,
        baseline_mean=0.45,
        gain=0.30,
        p_value=0.01,
        wins=18,
        losses=2,
        episode_count=20,
        threshold_applied=0.50,
    )
    for field_name in (
        "candidate_mean",
        "baseline_mean",
        "gain",
        "p_value",
        "threshold_applied",
    ):
        corrupted_outcome = replace(valid_outcome, **{field_name: bad_value})  # type: ignore[arg-type]
        with pytest.raises(AgiDef01ContractError):
            corrupted_outcome.to_canonical_dict()

    transfer_outcome = replace(valid_outcome, dimension=AgiDef01Dimension.CROSS_TASK_TRANSFER)
    retention_outcome = replace(valid_outcome, dimension=AgiDef01Dimension.POST_RESTART_RETENTION)

    with pytest.raises(AgiDef01ContractError):
        build_agi_def_01_f2_profile(
            ood_outcome=valid_outcome,
            transfer_outcome=transfer_outcome,
            post_restart_outcome=retention_outcome,
            compute_budget=valid_budget,
            ood_id_mean=bad_value,  # type: ignore[arg-type]
        )

    with pytest.raises(AgiDef01ContractError):
        build_agi_def_01_f2_profile(
            ood_outcome=replace(valid_outcome, candidate_mean=bad_value),  # type: ignore[arg-type]
            transfer_outcome=transfer_outcome,
            post_restart_outcome=retention_outcome,
            compute_budget=valid_budget,
            ood_id_mean=0.85,
        )
