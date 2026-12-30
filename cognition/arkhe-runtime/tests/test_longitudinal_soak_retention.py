"""Testes de consumidor/integração fail-closed para o soak longitudinal multi-época (H1–H4)."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.eval_harness.instrument import (
    COMPUTE_GATE_HOLD,
    COMPUTE_GATE_READY,
    EPISTEMIC_LABEL_DERIVED,
    EPISTEMIC_LABEL_HYPOTHESIS,
    ComputeLedgerAuditError,
    EpisodeComputeLedger,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
from arkhe_runtime.experiment_contract import (
    AcceptanceCriteria,
    ActorIdentity,
    CodeIdentity,
    DatasetIdentity,
    EnvironmentIdentity,
    ExperimentManifest,
    ModelIdentity,
    OperationalLimits,
    PromptConfigIdentity,
)
from arkhe_runtime.hierarchy import HierarchicalPlanner
from arkhe_runtime.lifelong import LifelongProjector
from arkhe_runtime.longitudinal_soak import (
    ILongitudinalSoakRunner,
    LongitudinalSoakContract,
    LongitudinalSoakEnvelope,
    LongitudinalSoakError,
    LongitudinalSoakReport,
    LongitudinalSoakRunner,
    RealCognitiveSoakExecutor,
    SoakDomainTask,
    SoakEpochExecution,
    SoakManifestState,
    resume_or_append_soak_manifest,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle, CheckpointIntegrityError

SEEDS = (20261221, 20261222, 20261223, 20261224)
COMMIT_SHA = "871ee03050000000000000000000000000000000"


def _hex64(ch: str) -> str:
    return ch * 64


def _make_manifest(*, eval_pub_hex: str, exec_pub_hex: str) -> ExperimentManifest:
    return ExperimentManifest(
        experiment_id="exp-longitudinal-soak-h1-h4-001",
        model=ModelIdentity(
            model_id="arkhe-longitudinal-candidate",
            model_digest=_hex64("a"),
            version="0.4.0",
        ),
        code=CodeIdentity(
            repo="rafael-arkhe/arkhe-chain",
            commit_sha=COMMIT_SHA,
            code_digest=_hex64("b"),
        ),
        prompt_config=PromptConfigIdentity(
            prompt_digest=_hex64("c"),
            config_digest=_hex64("d"),
            tools=("memory", "planner"),
            parameters={"temperature": 0.0, "max_tokens": 2048},
        ),
        dataset=DatasetIdentity(
            dataset_id="arkhe-longitudinal-domains-v1",
            dataset_digest=_hex64("e"),
            split="held_out",
            seeds=SEEDS,
        ),
        environment=EnvironmentIdentity(
            runtime_digest=_hex64("f"),
            hardware_spec="x86_64-linux-cpu-isolated",
            hardware_digest=_hex64("1"),
            limits=OperationalLimits(
                max_budget_usd=10.0,
                max_wall_time_secs=300.0,
                checkpoint_policy="sqlite-wal-blake3-sha256",
                rollback_policy="verified-wal-baseline-only",
                authorization_scope=("eval.read_only",),
            ),
        ),
        executor=ActorIdentity(
            actor_id="exec-longitudinal-worker",
            role="executor",
            version="1.0.0",
            credential_id=exec_pub_hex,
            process_id="sandbox-soak-exec-01",
        ),
        evaluator=ActorIdentity(
            actor_id="eval-longitudinal-isolated",
            role="evaluator",
            version="1.0.0",
            credential_id=eval_pub_hex,
            process_id="host-soak-eval-99",
        ),
        criteria=AcceptanceCriteria(
            protocol_id="arkhe.longitudinal.soak.v1",
            protocol_version="1.0.0",
            approval_conditions=(
                "h1_wal_continuity",
                "h2_positive_curve",
                "h3_subquadratic",
                "h4_retention",
            ),
            refutation_conditions=("forgetting_overrun", "compute_overrun", "learning_regression"),
            declared_scope="bounded_longitudinal_soak_harness",
            allows_global_agi_claim=False,
            grants_execution_authority=False,
        ),
        created_at=1_760_000_000,
    )


def _make_domains(count: int = 4) -> tuple[SoakDomainTask, ...]:
    names = ("symbolic_reasoning", "causal_planning", "tool_composition", "ood_transfer")
    tasks: list[SoakDomainTask] = []
    for idx in range(count):
        basis = [0.0, 0.0, 0.0, 0.0]
        basis[idx] = 1.0
        scaled = [0.0, 0.0, 0.0, 0.0]
        scaled[idx] = 0.5
        tasks.append(
            SoakDomainTask(
                epoch_index=idx,
                domain_id=names[idx],
                seed=SEEDS[idx],
                heldout_probes=(
                    {"input": basis, "target": 2.0},
                    {"input": scaled, "target": 1.0},
                ),
                description=f"Domínio sequencial {names[idx]}",
            )
        )
    return tuple(tasks)


def _make_ledger(
    *,
    manifest: ExperimentManifest,
    domain: SoakDomainTask,
    prompt_tokens: int,
    completion_tokens: int,
    inference_ms: float = 85.0,
    estimated_flops: float = 1.5e12,
) -> EpisodeComputeLedger:
    return EpisodeComputeLedger(
        episode_id=f"soak-ep-{domain.epoch_index}-{domain.domain_id}",
        seed=domain.seed,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        inference_ms=inference_ms,
        estimated_flops=estimated_flops,
        manifest_digest=manifest.artifact_digest(),
    )


def test_multi_epoch_soak_enforces_learning_curve_cost_envelope_and_forgetting_bound(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Executa soak multi-época com WAL cross-run, EpisodeComputeLedger e forgetting_estimate."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    commit_calls: list[str] = []
    resume_calls: list[str | None] = []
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
        resume_calls.append(state_id)
        return orig_resume(self, checkpoint_db_path, state_id=state_id)

    monkeypatch.setattr(AgenticCognitiveCycle, "commit_run_checkpoint", _spy_commit)
    monkeypatch.setattr(AgenticCognitiveCycle, "resume_from_checkpoint", _spy_resume)

    envelope = LongitudinalSoakEnvelope(
        min_epochs=4,
        min_learning_gain_bps=900,
        max_epoch_regression_bps=0,
        max_forgetting_tolerance=0.15,
        max_total_tokens=10_000,
        max_tokens_per_epoch=2_500,
        max_total_flops=1.0e13,
        max_cost_scaling_ratio_e6=500_000,
    )
    contract = LongitudinalSoakContract(
        contract_id="soak-h1-h4-nominal",
        envelope=envelope,
        manifest=manifest,
        domains=_make_domains(4),
    )

    runner = LongitudinalSoakRunner()
    assert isinstance(runner, ILongitudinalSoakRunner)

    real_executor = RealCognitiveSoakExecutor(manifest=manifest)
    db_path = tmp_path / "wal" / "soak_nominal.sqlite3"
    report = runner.run(
        contract,
        epoch_executor=real_executor,
        checkpoint_db_path=db_path,
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        issued_at=1_760_000_500,
    )

    assert isinstance(report, LongitudinalSoakReport)
    assert report.passed is True
    assert report.global_agi_validated is False
    assert report.epistemic_label == EPISTEMIC_LABEL_DERIVED
    assert report.gate_status == COMPUTE_GATE_READY
    assert report.failure_reasons == ()

    # H1: WAL cross-run executado de fato em todas as transições (4 commits, 3 resumes).
    assert report.h1_continuity_passed is True
    assert report.continuous_epochs_completed == 4
    assert len(commit_calls) == 4
    assert len(resume_calls) == 3
    assert report.epochs[0].wal_restored is False
    assert all(ep.wal_restored is True for ep in report.epochs[1:])

    # H2: curva de aprendizado positiva e monotônica derivada do runtime cognitivo real.
    assert report.h2_learning_curve_passed is True
    assert report.learning_gain_bps >= envelope.min_learning_gain_bps
    scores = [ep.score_bps for ep in report.epochs]
    assert len(set(scores)) == len(scores)
    assert scores == sorted(scores)

    # H3: custo auditado via EpisodeComputeLedger e estritamente sub-quadrático.
    assert report.h3_cost_envelope_passed is True
    assert 0 < report.total_tokens <= envelope.max_total_tokens
    assert report.cost_scaling_ratio_e6 <= envelope.max_cost_scaling_ratio_e6

    # H4: retenção verificada por eval_runner em todos os domínios anteriores.
    assert report.h4_retention_passed is True
    assert report.max_forgetting_estimate_e6 <= envelope.max_forgetting_tolerance_e6
    assert len(report.epochs[3].prior_domain_receipt_digests) == 3
    assert len(report.report_digest()) == 64


def test_soak_fails_closed_on_catastrophic_forgetting(tmp_path: Path) -> None:
    """Esquecimento catastrófico em domínio anterior força reprovação fail-closed (H4)."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    envelope = LongitudinalSoakEnvelope(
        min_epochs=3,
        min_learning_gain_bps=300,
        max_epoch_regression_bps=0,
        max_forgetting_tolerance=0.15,
        max_total_tokens=10_000,
        max_cost_scaling_ratio_e6=700_000,
    )
    contract = LongitudinalSoakContract(
        contract_id="soak-forgetting-fail",
        envelope=envelope,
        manifest=manifest,
        domains=_make_domains(3),
    )

    # Na época 2, o modelo sobrescreve o eixo 0 (de 2.00 para 0.25), causando esquecimento severo.
    epoch_scores = (6_000, 6_500, 7_100)
    epoch_weights = (
        [2.00, 0.00, 0.00, 0.00],
        [1.98, 2.00, 0.00, 0.00],
        [0.25, 1.98, 2.00, 0.00],
    )

    def _forgetting_executor(
        domain: SoakDomainTask,
        _cycle: AgenticCognitiveCycle,
        _prev_weights: Mapping[str, Any] | None,
    ) -> SoakEpochExecution:
        idx = domain.epoch_index
        return SoakEpochExecution(
            score_bps=epoch_scores[idx],
            weights={"w": epoch_weights[idx]},
            compute_ledger=_make_ledger(
                manifest=manifest,
                domain=domain,
                prompt_tokens=900,
                completion_tokens=300,
            ),
        )

    report = LongitudinalSoakRunner().run(
        contract,
        epoch_executor=_forgetting_executor,
        checkpoint_db_path=tmp_path / "soak_forgetting.sqlite3",
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        issued_at=1_760_001_000,
    )

    assert report.passed is False
    assert report.global_agi_validated is False
    assert report.h1_continuity_passed is True
    assert report.h2_learning_curve_passed is True
    assert report.h3_cost_envelope_passed is True
    assert report.h4_retention_passed is False
    assert report.max_forgetting_estimate_e6 > envelope.max_forgetting_tolerance_e6
    assert "h4_catastrophic_forgetting" in report.failure_reasons
    assert report.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert report.gate_status == COMPUTE_GATE_HOLD


def test_soak_fails_closed_on_compute_budget_overrun(tmp_path: Path) -> None:
    """Estouro de orçamento de tokens, escala super-quadrática ou ledger inválido falham fechado (H3)."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    # Caso 1: estouro de max_total_tokens e escalonamento super-quadrático.
    envelope = LongitudinalSoakEnvelope(
        min_epochs=3,
        min_learning_gain_bps=300,
        max_epoch_regression_bps=0,
        max_forgetting_tolerance=0.15,
        max_total_tokens=4_500,
        max_cost_scaling_ratio_e6=900_000,
    )
    contract = LongitudinalSoakContract(
        contract_id="soak-compute-overrun",
        envelope=envelope,
        manifest=manifest,
        domains=_make_domains(3),
    )

    # Custo explode super-quadraticamente: 400 -> 1_600 -> 4_000 (total 6_000 > 4_500; ratio = 6000/(9*400) = 1.666).
    tokens_per_epoch = ((300, 100), (1_200, 400), (3_000, 1_000))
    epoch_scores = (6_000, 6_600, 7_200)
    epoch_weights = (
        [2.00, 0.00, 0.00, 0.00],
        [1.99, 2.00, 0.00, 0.00],
        [1.98, 1.99, 2.00, 0.00],
    )

    def _overrun_executor(
        domain: SoakDomainTask,
        _cycle: AgenticCognitiveCycle,
        _prev_weights: Mapping[str, Any] | None,
    ) -> SoakEpochExecution:
        idx = domain.epoch_index
        p_tok, c_tok = tokens_per_epoch[idx]
        return SoakEpochExecution(
            score_bps=epoch_scores[idx],
            weights={"w": epoch_weights[idx]},
            compute_ledger=_make_ledger(
                manifest=manifest,
                domain=domain,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
            ),
        )

    report = LongitudinalSoakRunner().run(
        contract,
        epoch_executor=_overrun_executor,
        checkpoint_db_path=tmp_path / "soak_overrun.sqlite3",
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        issued_at=1_760_002_000,
    )

    assert report.passed is False
    assert report.global_agi_validated is False
    assert report.h3_cost_envelope_passed is False
    assert report.total_tokens == 6_000
    assert report.cost_scaling_ratio_e6 > envelope.max_cost_scaling_ratio_e6
    assert "h3_compute_budget_overrun" in report.failure_reasons
    assert "h3_superquadratic_cost_scaling" in report.failure_reasons
    assert report.epistemic_label == EPISTEMIC_LABEL_HYPOTHESIS
    assert report.gate_status == COMPUTE_GATE_HOLD

    # Caso 2: EpisodeComputeLedger com 0 tokens é barrado diretamente por EpisodeComputeLedger.validate.
    def _invalid_ledger_executor(
        domain: SoakDomainTask,
        _cycle: AgenticCognitiveCycle,
        _prev_weights: Mapping[str, Any] | None,
    ) -> SoakEpochExecution:
        return SoakEpochExecution(
            score_bps=6_500,
            weights={"w": [2.0, 0.0, 0.0, 0.0]},
            compute_ledger=_make_ledger(
                manifest=manifest,
                domain=domain,
                prompt_tokens=0,
                completion_tokens=0,
            ),
        )

    with pytest.raises(ComputeLedgerAuditError) as exc_zero:
        LongitudinalSoakRunner().run(
            contract,
            epoch_executor=_invalid_ledger_executor,
            checkpoint_db_path=tmp_path / "soak_zero_tokens.sqlite3",
            evaluator_private_key_hex=eval_priv,
            key_registry=registry,
            issued_at=1_760_002_100,
        )
    assert exc_zero.value.reason == "zero_compute_tokens"


def test_soak_fails_closed_on_learning_regression_and_wal_corruption(tmp_path: Path) -> None:
    """Regressão na curva de aprendizado (H2), WAL corrompido (H1) e global_agi_validated=True falham fechado."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    envelope = LongitudinalSoakEnvelope(
        min_epochs=3,
        min_learning_gain_bps=300,
        max_epoch_regression_bps=0,
        max_forgetting_tolerance=0.15,
        max_total_tokens=10_000,
        max_cost_scaling_ratio_e6=700_000,
    )
    contract = LongitudinalSoakContract(
        contract_id="soak-h2-regression",
        envelope=envelope,
        manifest=manifest,
        domains=_make_domains(3),
    )

    regressing_scores = (7_000, 6_800, 6_900)
    epoch_weights = (
        [2.00, 0.00, 0.00, 0.00],
        [1.99, 2.00, 0.00, 0.00],
        [1.98, 1.99, 2.00, 0.00],
    )

    def _regressing_executor(
        domain: SoakDomainTask,
        _cycle: AgenticCognitiveCycle,
        _prev_weights: Mapping[str, Any] | None,
    ) -> SoakEpochExecution:
        idx = domain.epoch_index
        return SoakEpochExecution(
            score_bps=regressing_scores[idx],
            weights={"w": epoch_weights[idx]},
            compute_ledger=_make_ledger(
                manifest=manifest,
                domain=domain,
                prompt_tokens=800,
                completion_tokens=200,
            ),
        )

    report = LongitudinalSoakRunner().run(
        contract,
        epoch_executor=_regressing_executor,
        checkpoint_db_path=tmp_path / "soak_regression.sqlite3",
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        issued_at=1_760_003_000,
    )
    assert report.passed is False
    assert report.h2_learning_curve_passed is False
    assert report.learning_gain_bps == -100
    assert "h2_learning_curve_not_positive" in report.failure_reasons
    assert "h2_learning_curve_non_monotonic" in report.failure_reasons
    assert report.global_agi_validated is False

    # Corrupção do SQLite WAL antes da retomada da época 1 deve falhar fechado via CheckpointIntegrityError.
    def _corrupt_wal_before_epoch_1(epoch_idx: int, db_path: Path) -> None:
        if epoch_idx != 1:
            return
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                "UPDATE cognitive_checkpoints SET payload_digest = ?",
                ("blake3:" + ("ff" * 32),),
            )
            conn.commit()
        finally:
            conn.close()

    with pytest.raises(CheckpointIntegrityError):
        LongitudinalSoakRunner(before_epoch_resume_hook=_corrupt_wal_before_epoch_1).run(
            contract,
            epoch_executor=_regressing_executor,
            checkpoint_db_path=tmp_path / "soak_corrupt_wal.sqlite3",
            evaluator_private_key_hex=eval_priv,
            key_registry=registry,
            issued_at=1_760_003_100,
        )

    # Contrato e relatório rejeitam tentativa de global_agi_validated=True.
    with pytest.raises(LongitudinalSoakError) as exc_agi:
        LongitudinalSoakReport(
            contract_id="forged",
            contract_digest=_hex64("1"),
            manifest_digest=manifest.artifact_digest(),
            epochs=report.epochs,
            learning_gain_bps=500,
            max_forgetting_estimate_e6=0,
            total_tokens=3_000,
            total_estimated_flops=3.0e12,
            cost_scaling_ratio_e6=333_333,
            continuous_epochs_completed=3,
            h1_continuity_passed=True,
            h2_learning_curve_passed=True,
            h3_cost_envelope_passed=True,
            h4_retention_passed=True,
            passed=True,
            global_agi_validated=True,
        )
    assert exc_agi.value.reason == "global_agi_claim_forbidden"


def test_longitudinal_soak_real_executor_and_cross_invocation_manifest_resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida RealCognitiveSoakExecutor acoplado ao runtime e retomada cross-invocation do manifesto assinado."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    decide_calls = 0
    projector_calls = 0
    planner_calls = 0
    orig_decide = AgenticCognitiveCycle.decide
    orig_propose = LifelongProjector.propose_and_apply
    orig_plan = HierarchicalPlanner.plan

    def _spy_decide(self: AgenticCognitiveCycle, *args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal decide_calls
        decide_calls += 1
        return orig_decide(self, *args, **kwargs)

    def _spy_propose(self: LifelongProjector, *args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal projector_calls
        projector_calls += 1
        return orig_propose(self, *args, **kwargs)

    def _spy_plan(self: HierarchicalPlanner, *args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal planner_calls
        planner_calls += 1
        return orig_plan(self, *args, **kwargs)

    monkeypatch.setattr(AgenticCognitiveCycle, "decide", _spy_decide)
    monkeypatch.setattr(LifelongProjector, "propose_and_apply", _spy_propose)
    monkeypatch.setattr(HierarchicalPlanner, "plan", _spy_plan)

    envelope = LongitudinalSoakEnvelope(
        min_epochs=4,
        min_learning_gain_bps=900,
        max_epoch_regression_bps=0,
        max_forgetting_tolerance=0.15,
        max_total_tokens=20_000,
        max_cost_scaling_ratio_e6=500_000,
    )
    contract = LongitudinalSoakContract(
        contract_id="soak-cross-invocation-real",
        envelope=envelope,
        manifest=manifest,
        domains=_make_domains(4),
    )

    manifest_path = tmp_path / "soak_state.json"
    db_path = tmp_path / "soak_state.sqlite3"

    # Invocação 1: acumula épocas 0 e 1 com executor cognitivo real padrão.
    state_1, records_1 = resume_or_append_soak_manifest(
        manifest_path,
        contract=contract,
        epochs_to_run=2,
        checkpoint_db_path=db_path,
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        issued_at=1_760_005_000,
    )
    assert isinstance(state_1, SoakManifestState)
    assert state_1.cumulative_epochs == 2
    assert state_1.global_agi_validated is False
    assert len(records_1) == 2
    assert records_1[0].wal_restored is False
    assert records_1[1].wal_restored is True
    assert records_1[1].score_bps > records_1[0].score_bps
    assert decide_calls > 0
    assert projector_calls > 0
    assert planner_calls > 0

    # Invocação 2 (nova instância de runner): retoma do manifesto assinado + SQLite WAL em disco.
    decide_before_resume = decide_calls
    state_2, records_2 = resume_or_append_soak_manifest(
        manifest_path,
        contract=contract,
        epochs_to_run=2,
        checkpoint_db_path=db_path,
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
        issued_at=1_760_005_100,
    )
    assert state_2.cumulative_epochs == 4
    assert state_2.global_agi_validated is False
    assert len(records_2) == 2
    assert all(rec.wal_restored is True for rec in records_2)
    assert records_2[0].resumed_from_checkpoint_id == state_1.last_checkpoint_id
    assert records_2[0].resumed_checkpoint_digest == state_1.last_checkpoint_digest
    assert decide_calls > decide_before_resume
    all_scores = [int(rec["score_bps"]) for rec in state_2.epoch_records]
    assert len(set(all_scores)) == 4
    assert all_scores == sorted(all_scores)
    assert all_scores[-1] - all_scores[0] >= envelope.min_learning_gain_bps
    state_2.verify(key_registry=registry)

    # Sensibilidade ao runtime/domínio: sondas inconsistentes degradam score_bps (não é constante).
    inconsistent_domain = SoakDomainTask(
        epoch_index=0,
        domain_id="inconsistent_probe_domain",
        seed=SEEDS[0],
        heldout_probes=(
            {"input": [1.0, 0.0, 0.0, 0.0], "target": 2.0},
            {"input": [1.0, 0.0, 0.0, 0.0], "target": -4.0},
        ),
    )
    real_exec = RealCognitiveSoakExecutor(manifest=manifest)
    cycle_clean = AgenticCognitiveCycle(
        identity="soak-sensitivity-clean",
        encoder_seed=SEEDS[0],
        allow_simulation_fallback=True,
    )
    cycle_noisy = AgenticCognitiveCycle(
        identity="soak-sensitivity-noisy",
        encoder_seed=SEEDS[0],
        allow_simulation_fallback=True,
    )
    exec_clean = real_exec(contract.domains[0], cycle_clean, None)
    exec_noisy = real_exec(inconsistent_domain, cycle_noisy, None)
    assert exec_clean.score_bps > exec_noisy.score_bps

    # Fail-closed: adulteração do manifesto em disco bloqueia retomada.
    tampered_path = tmp_path / "tampered_manifest.json"
    tampered_payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    tampered_payload["cumulative_epochs"] = 3
    tampered_payload["epoch_records"] = tampered_payload["epoch_records"][:3]
    tampered_path.write_text(json.dumps(tampered_payload), encoding="utf-8")
    with pytest.raises(LongitudinalSoakError) as exc_tamper:
        LongitudinalSoakRunner().run_next_epoch_from_manifest(
            tampered_path,
            contract=contract,
            checkpoint_db_path=db_path,
            evaluator_private_key_hex=eval_priv,
            key_registry=registry,
        )
    assert exc_tamper.value.reason in (
        "soak_manifest_digest_mismatch",
        "invalid_soak_manifest_signature",
        "inconsistent_last_checkpoint",
    )

    # Fail-closed: corrupção do SQLite WAL entre invocações bloqueia retomada.
    corrupt_manifest = tmp_path / "corrupt_wal_manifest.json"
    corrupt_db = tmp_path / "corrupt_wal.sqlite3"
    resume_or_append_soak_manifest(
        corrupt_manifest,
        contract=contract,
        epochs_to_run=1,
        checkpoint_db_path=corrupt_db,
        evaluator_private_key_hex=eval_priv,
        key_registry=registry,
    )
    conn = sqlite3.connect(str(corrupt_db))
    try:
        conn.execute(
            "UPDATE cognitive_checkpoints SET payload_digest = ?",
            ("blake3:" + ("ee" * 32),),
        )
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(CheckpointIntegrityError):
        LongitudinalSoakRunner().run_next_epoch_from_manifest(
            corrupt_manifest,
            contract=contract,
            checkpoint_db_path=corrupt_db,
            evaluator_private_key_hex=eval_priv,
            key_registry=registry,
        )

    # Fail-closed: SoakManifestState proíbe global_agi_validated=True.
    with pytest.raises(LongitudinalSoakError) as exc_manifest_agi:
        SoakManifestState(
            contract_id="forged",
            contract_digest=_hex64("1"),
            manifest_digest=manifest.artifact_digest(),
            checkpoint_db_path=str(db_path),
            global_agi_validated=True,  # type: ignore[arg-type]
        )
    assert exc_manifest_agi.value.reason == "global_agi_claim_forbidden"

    # CLI cross-process real: duas invocações sequenciais em subprocessos distintos.
    cli_manifest = tmp_path / "cli_soak_manifest.json"
    cmd = [
        sys.executable,
        "-m",
        "arkhe_runtime.longitudinal_soak",
        "--manifest",
        str(cli_manifest),
        "--epochs",
        "2",
    ]
    proc_1 = subprocess.run(cmd, check=True, capture_output=True, text=True)
    out_1 = json.loads(proc_1.stdout)
    assert out_1["cumulative_epochs"] == 2
    assert out_1["epochs_added"] == 2
    assert out_1["global_agi_validated"] is False
    assert out_1["new_epochs"][0]["wal_restored"] is False
    assert out_1["new_epochs"][1]["wal_restored"] is True

    proc_2 = subprocess.run(cmd, check=True, capture_output=True, text=True)
    out_2 = json.loads(proc_2.stdout)
    assert out_2["cumulative_epochs"] == 4
    assert out_2["epochs_added"] == 2
    assert out_2["global_agi_validated"] is False
    assert all(ep["wal_restored"] is True for ep in out_2["new_epochs"])
    assert out_2["state_digest"] != out_1["state_digest"]
    assert out_2["new_epochs"][-1]["score_bps"] > out_1["new_epochs"][0]["score_bps"]


def test_longitudinal_soak_digests_enforce_f01_nfc_jcs_fail_closed(tmp_path: Path) -> None:
    """Guardrail F0.1: exige equivalência NFC/NFD e rejeição fail-closed em `longitudinal_soak.py`."""
    from arkhe_runtime.experiment_contract import ExperimentContractError
    from arkhe_runtime.longitudinal_soak import LONGITUDINAL_SOAK_CANONICALIZATION_SCHEME

    assert LONGITUDINAL_SOAK_CANONICALIZATION_SCHEME == "arkhe.f01.utf8-nfc-jcs-rfc8785.v1"

    _, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    envelope = LongitudinalSoakEnvelope(
        min_epochs=2,
        min_learning_gain_bps=100,
        max_epoch_regression_bps=0,
        max_forgetting_tolerance=0.05,
        max_total_tokens=100_000,
        max_tokens_per_epoch=50_000,
        max_total_flops=1e12,
        max_cost_scaling_ratio_e6=950_000,
    )

    nfc_label = "época-caf\u00e9"
    nfd_label = "e\u0301poca-cafe\u0301"
    assert nfc_label != nfd_label

    # 1. Equivalência NFC/NFD em LongitudinalSoakContract.contract_digest (e heldout_suite_digest).
    contract_nfc = LongitudinalSoakContract(
        contract_id=f"soak-{nfc_label}",
        envelope=envelope,
        manifest=manifest,
        domains=(
            SoakDomainTask(
                epoch_index=0,
                domain_id=f"dom-0-{nfc_label}",
                seed=SEEDS[0],
                heldout_probes=({"input": [1.0, 0.0], "label": nfc_label},),
            ),
            SoakDomainTask(
                epoch_index=1,
                domain_id=f"dom-1-{nfc_label}",
                seed=SEEDS[1],
                heldout_probes=({"input": [0.0, 1.0], "label": nfc_label},),
            ),
        ),
    )
    contract_nfd = LongitudinalSoakContract(
        contract_id=f"soak-{nfd_label}",
        envelope=envelope,
        manifest=manifest,
        domains=(
            SoakDomainTask(
                epoch_index=0,
                domain_id=f"dom-0-{nfd_label}",
                seed=SEEDS[0],
                heldout_probes=({"input": [1.0, 0.0], "label": nfd_label},),
            ),
            SoakDomainTask(
                epoch_index=1,
                domain_id=f"dom-1-{nfd_label}",
                seed=SEEDS[1],
                heldout_probes=({"input": [0.0, 1.0], "label": nfd_label},),
            ),
        ),
    )
    assert contract_nfc.contract_digest() == contract_nfd.contract_digest()

    # 2. Rejeição fail-closed de NaN/Infinity e colisão de chaves pós-NFC em contract_digest.
    for bad_val in (float("nan"), float("inf"), float("-inf")):
        bad_contract = LongitudinalSoakContract(
            contract_id="soak-non-finite",
            envelope=envelope,
            manifest=manifest,
            domains=(
                SoakDomainTask(
                    epoch_index=0,
                    domain_id="dom-0",
                    seed=SEEDS[0],
                    heldout_probes=({"input": [bad_val, 0.0]},),
                ),
                SoakDomainTask(
                    epoch_index=1,
                    domain_id="dom-1",
                    seed=SEEDS[1],
                    heldout_probes=({"input": [0.0, 1.0]},),
                ),
            ),
        )
        with pytest.raises(ExperimentContractError) as exc_contract_nf:
            bad_contract.contract_digest()
        assert exc_contract_nf.value.reason == "invalid_jcs_non_finite_number"

    colliding_contract = LongitudinalSoakContract(
        contract_id="soak-nfc-collision",
        envelope=envelope,
        manifest=manifest,
        domains=(
            SoakDomainTask(
                epoch_index=0,
                domain_id="dom-0",
                seed=SEEDS[0],
                heldout_probes=({"input": [1.0], nfc_label: 1, nfd_label: 2},),
            ),
            SoakDomainTask(
                epoch_index=1,
                domain_id="dom-1",
                seed=SEEDS[1],
                heldout_probes=({"input": [0.0]},),
            ),
        ),
    )
    with pytest.raises(ExperimentContractError) as exc_contract_col:
        colliding_contract.contract_digest()
    assert exc_contract_col.value.reason == "jcs_nfc_key_collision"

    # 3. Equivalência NFC/NFD e rejeição fail-closed de não-finito em LongitudinalSoakReport.report_digest.
    digest_hex = contract_nfc.contract_digest()
    report_nfc = LongitudinalSoakReport(
        contract_id=f"soak-{nfc_label}",
        contract_digest=digest_hex,
        manifest_digest=manifest.artifact_digest(),
        epochs=(),
        learning_gain_bps=200,
        max_forgetting_estimate_e6=0,
        total_tokens=1_000,
        total_estimated_flops=1e6,
        cost_scaling_ratio_e6=500_000,
        continuous_epochs_completed=0,
        h1_continuity_passed=False,
        h2_learning_curve_passed=False,
        h3_cost_envelope_passed=False,
        h4_retention_passed=False,
        passed=False,
        failure_reasons=(nfc_label,),
        epistemic_label=EPISTEMIC_LABEL_HYPOTHESIS,
        gate_status=COMPUTE_GATE_HOLD,
        global_agi_validated=False,
    )
    report_nfd = LongitudinalSoakReport(
        contract_id=f"soak-{nfd_label}",
        contract_digest=digest_hex,
        manifest_digest=manifest.artifact_digest(),
        epochs=(),
        learning_gain_bps=200,
        max_forgetting_estimate_e6=0,
        total_tokens=1_000,
        total_estimated_flops=1e6,
        cost_scaling_ratio_e6=500_000,
        continuous_epochs_completed=0,
        h1_continuity_passed=False,
        h2_learning_curve_passed=False,
        h3_cost_envelope_passed=False,
        h4_retention_passed=False,
        passed=False,
        failure_reasons=(nfd_label,),
        epistemic_label=EPISTEMIC_LABEL_HYPOTHESIS,
        gate_status=COMPUTE_GATE_HOLD,
        global_agi_validated=False,
    )
    assert report_nfc.report_digest() == report_nfd.report_digest()

    bad_report = LongitudinalSoakReport(
        contract_id="soak-nan-report",
        contract_digest=digest_hex,
        manifest_digest=manifest.artifact_digest(),
        epochs=(),
        learning_gain_bps=0,
        max_forgetting_estimate_e6=0,
        total_tokens=1_000,
        total_estimated_flops=float("nan"),
        cost_scaling_ratio_e6=500_000,
        continuous_epochs_completed=0,
        h1_continuity_passed=False,
        h2_learning_curve_passed=False,
        h3_cost_envelope_passed=False,
        h4_retention_passed=False,
        passed=False,
        failure_reasons=("nan_flops",),
        epistemic_label=EPISTEMIC_LABEL_HYPOTHESIS,
        gate_status=COMPUTE_GATE_HOLD,
        global_agi_validated=False,
    )
    with pytest.raises(ExperimentContractError) as exc_rep_nf:
        bad_report.report_digest()
    assert exc_rep_nf.value.reason == "invalid_jcs_non_finite_number"

    # 4. Equivalência NFC/NFD e rejeição fail-closed de NaN/colisão NFC/surrogate em SoakManifestState.
    db_path = str(tmp_path / "f01_soak.sqlite3")
    state_nfc = SoakManifestState(
        contract_id=f"soak-{nfc_label}",
        contract_digest=digest_hex,
        manifest_digest=manifest.artifact_digest(),
        checkpoint_db_path=db_path,
        last_weights={nfc_label: [1.0, 2.0]},
    )
    state_nfd = SoakManifestState(
        contract_id=f"soak-{nfd_label}",
        contract_digest=digest_hex,
        manifest_digest=manifest.artifact_digest(),
        checkpoint_db_path=db_path,
        last_weights={nfd_label: [1.0, 2.0]},
    )
    assert state_nfc.compute_state_digest() == state_nfd.compute_state_digest()

    state_nan = SoakManifestState(
        contract_id="soak-nan-weights",
        contract_digest=digest_hex,
        manifest_digest=manifest.artifact_digest(),
        checkpoint_db_path=db_path,
        last_weights={"w": [float("inf")]},
    )
    with pytest.raises(ExperimentContractError) as exc_state_nf:
        state_nan.compute_state_digest()
    assert exc_state_nf.value.reason == "invalid_jcs_non_finite_number"

    state_col = SoakManifestState(
        contract_id="soak-col-weights",
        contract_digest=digest_hex,
        manifest_digest=manifest.artifact_digest(),
        checkpoint_db_path=db_path,
        last_weights={nfc_label: [1.0], nfd_label: [2.0]},
    )
    with pytest.raises(ExperimentContractError) as exc_state_col:
        state_col.compute_state_digest()
    assert exc_state_col.value.reason == "jcs_nfc_key_collision"

    state_surrogate = SoakManifestState(
        contract_id="soak-surrogate-\ud800",
        contract_digest=digest_hex,
        manifest_digest=manifest.artifact_digest(),
        checkpoint_db_path=db_path,
    )
    with pytest.raises(ExperimentContractError) as exc_state_surr:
        state_surrogate.compute_state_digest()
    assert exc_state_surr.value.reason == "invalid_jcs_utf8_string"


def test_soak_manifest_sign_and_verify_reject_non_strict_hex(tmp_path: Path) -> None:
    """Fail-closed: SoakManifestState.sign() e verify() rejeitam hex com whitespace, maiúsculas ou tamanho inválido."""
    eval_priv, eval_pub = generate_evaluator_keypair()
    _, exec_pub = generate_evaluator_keypair()
    manifest = _make_manifest(eval_pub_hex=eval_pub, exec_pub_hex=exec_pub)
    registry = EvaluatorKeyRegistry(trusted_pubkeys=frozenset({eval_pub}))

    base_state = SoakManifestState(
        contract_id="soak-strict-hex-contract",
        contract_digest=_hex64("1"),
        manifest_digest=manifest.artifact_digest(),
        checkpoint_db_path=str(tmp_path / "strict_hex.sqlite3"),
    )

    bad_privkeys = (
        eval_priv.upper(),
        f" {eval_priv} ",
        f"{eval_priv}\n",
        f"{eval_priv[:32]} {eval_priv[32:]}",
        "aa" + (" " * 60) + "bb",
        eval_priv[:-2],
    )
    for bad_priv in bad_privkeys:
        with pytest.raises(LongitudinalSoakError) as exc_sign:
            base_state.sign(bad_priv)
        assert exc_sign.value.reason == "invalid_soak_manifest_signing_key"

    signed = base_state.sign(eval_priv)
    signed.verify(key_registry=registry)

    bad_sigs = (
        signed.signature_hex.upper(),
        f" {signed.signature_hex} ",
        f"{signed.signature_hex}\n",
        f"{signed.signature_hex[:64]} {signed.signature_hex[64:]}",
        "aa" + (" " * 124) + "bb",
    )
    for bad_sig in bad_sigs:
        tampered_sig = SoakManifestState(
            contract_id=signed.contract_id,
            contract_digest=signed.contract_digest,
            manifest_digest=signed.manifest_digest,
            checkpoint_db_path=signed.checkpoint_db_path,
            evaluator_key_id=signed.evaluator_key_id,
            evaluator_public_key_hex=signed.evaluator_public_key_hex,
            signature_hex=bad_sig,
            state_digest=signed.state_digest,
            global_agi_validated=False,
            schema_version=signed.schema_version,
        )
        with pytest.raises(LongitudinalSoakError) as exc_sig:
            tampered_sig.verify(key_registry=registry)
        assert exc_sig.value.reason == "invalid_soak_manifest_signature"

    bad_pubs = (
        signed.evaluator_public_key_hex.upper(),
        f" {signed.evaluator_public_key_hex} ",
        f"{signed.evaluator_public_key_hex}\n",
        f"{signed.evaluator_public_key_hex[:32]} {signed.evaluator_public_key_hex[32:]}",
        "aa" + (" " * 60) + "bb",
    )
    for bad_pub in bad_pubs:
        tampered_pub = SoakManifestState(
            contract_id=signed.contract_id,
            contract_digest=signed.contract_digest,
            manifest_digest=signed.manifest_digest,
            checkpoint_db_path=signed.checkpoint_db_path,
            evaluator_key_id=signed.evaluator_key_id,
            evaluator_public_key_hex=bad_pub,
            signature_hex=signed.signature_hex,
            state_digest=signed.state_digest,
            global_agi_validated=False,
            schema_version=signed.schema_version,
        )
        with pytest.raises(LongitudinalSoakError) as exc_pub:
            tampered_pub.verify(key_registry=registry)
        assert exc_pub.value.reason in (
            "invalid_soak_manifest_signature",
            "soak_manifest_digest_mismatch",
        )

    bad_digests = (
        signed.state_digest.upper(),
        f" {signed.state_digest} ",
        f"{signed.state_digest}\n",
    )
    for bad_digest in bad_digests:
        tampered_digest = SoakManifestState(
            contract_id=signed.contract_id,
            contract_digest=signed.contract_digest,
            manifest_digest=signed.manifest_digest,
            checkpoint_db_path=signed.checkpoint_db_path,
            evaluator_key_id=signed.evaluator_key_id,
            evaluator_public_key_hex=signed.evaluator_public_key_hex,
            signature_hex=signed.signature_hex,
            state_digest=bad_digest,
            global_agi_validated=False,
            schema_version=signed.schema_version,
        )
        with pytest.raises(LongitudinalSoakError) as exc_dig:
            tampered_digest.verify(key_registry=registry)
        assert exc_dig.value.reason == "soak_manifest_digest_mismatch"


def test_longitudinal_soak_json_dumps_rejects_nan_and_infinity(tmp_path: Path) -> None:
    """Fail-closed: _atomic_write_json e todas as chamadas json.dumps em longitudinal_soak rejeitam NaN/Infinity."""
    import ast
    import inspect

    from arkhe_runtime import longitudinal_soak as soak_module
    from arkhe_runtime.longitudinal_soak import _atomic_write_json

    for bad_value in (float("nan"), float("inf"), float("-inf")):
        target = tmp_path / f"bad_{repr(bad_value)}.json"
        with pytest.raises(ValueError):
            _atomic_write_json(target, {"metric": bad_value})
        assert not target.exists()

    # Contrato estrutural: todas as chamadas json.dumps(...) em longitudinal_soak.py devem fixar allow_nan=False.
    source = inspect.getsource(soak_module)
    tree = ast.parse(source)
    dumps_calls: list[ast.Call] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "json"
            and node.func.attr == "dumps"
        ):
            dumps_calls.append(node)

    assert len(dumps_calls) >= 6
    for call in dumps_calls:
        allow_nan_kw = [kw for kw in call.keywords if kw.arg == "allow_nan"]
        assert len(allow_nan_kw) == 1, f"json.dumps na linha {call.lineno} sem allow_nan=False"
        assert (
            isinstance(allow_nan_kw[0].value, ast.Constant) and allow_nan_kw[0].value.value is False
        ), f"json.dumps na linha {call.lineno} não define allow_nan=False"
