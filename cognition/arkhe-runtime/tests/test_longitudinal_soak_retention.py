"""Testes de consumidor/integração fail-closed para o soak longitudinal multi-época (H1–H4)."""

from __future__ import annotations

import sqlite3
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
from arkhe_runtime.longitudinal_soak import (
    ILongitudinalSoakRunner,
    LongitudinalSoakContract,
    LongitudinalSoakEnvelope,
    LongitudinalSoakError,
    LongitudinalSoakReport,
    LongitudinalSoakRunner,
    SoakDomainTask,
    SoakEpochExecution,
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

    # Pesos aprendem um eixo ortogonal por época com mínima deriva nos domínios anteriores.
    epoch_scores = (6_200, 6_750, 7_200, 7_650)
    epoch_weights = (
        [2.00, 0.00, 0.00, 0.00],
        [1.98, 2.00, 0.00, 0.00],
        [1.97, 1.98, 2.00, 0.00],
        [1.96, 1.97, 1.99, 2.00],
    )

    def _epoch_executor(
        domain: SoakDomainTask,
        cycle: AgenticCognitiveCycle,
        _prev_weights: Mapping[str, Any] | None,
    ) -> SoakEpochExecution:
        idx = domain.epoch_index
        # Confirma hidratação real do workspace WAL nas épocas subsequentes.
        if idx > 0:
            prior_entries = [
                entry
                for entry in cycle.self_model.workspace
                if isinstance(entry, dict) and entry.get("kind") == "longitudinal_soak_epoch"
            ]
            assert len(prior_entries) == idx
            assert prior_entries[-1]["epoch_index"] == idx - 1

        return SoakEpochExecution(
            score_bps=epoch_scores[idx],
            weights={"w": epoch_weights[idx]},
            compute_ledger=_make_ledger(
                manifest=manifest,
                domain=domain,
                prompt_tokens=900 + idx * 80,
                completion_tokens=300 + idx * 40,
                inference_ms=75.0 + idx * 5.0,
                estimated_flops=1.2e12 + idx * 1.0e11,
            ),
        )

    db_path = tmp_path / "wal" / "soak_nominal.sqlite3"
    report = runner.run(
        contract,
        epoch_executor=_epoch_executor,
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

    # H2: curva de aprendizado positiva e monotônica.
    assert report.h2_learning_curve_passed is True
    assert report.learning_gain_bps == 1_450

    # H3: custo auditado via EpisodeComputeLedger e estritamente sub-quadrático.
    assert report.h3_cost_envelope_passed is True
    assert report.total_tokens == (1200 + 1320 + 1440 + 1560)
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
