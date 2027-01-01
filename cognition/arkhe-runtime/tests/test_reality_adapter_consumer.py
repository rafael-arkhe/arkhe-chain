"""Teste consumidor da fronteira `ActionGate` -> Reality Compiler canônico (`python/reality_compiler/`).

Garante que `arkhe_runtime.reality_adapter.ActionGateRealityCompilerAdapter` delega
integralmente ao `reality_compiler.compiler_engine.ExecutionEngine` canônico em modo
fail-closed (`RC-I11`/`RC-AC20`), sem duplicação em `cognition/arkhe-runtime/`.
"""

from __future__ import annotations

import pytest
from arkhe_runtime.action_gate_client import (
    TERMINAL_STATE_E_EXEC,
    ActionGateClient,
    LocalActionGateSimulator,
)
from arkhe_runtime.episodic_memory import keccak256_hex
from arkhe_runtime.reality_adapter import (
    CANONICAL_ENGINE_MODULE,
    ActionGateRealityAdapterProtocol,
    ActionGateRealityCompilerAdapter,
    RealityCompilerAdapterError,
)


def test_action_gate_boundary_uses_canonical_reality_compiler() -> None:
    """Teste consumidor obrigatório: prova que a fronteira ActionGate usa python/reality_compiler/."""
    scope_hex = keccak256_hex(b"scope:rc-m10:canonical-adapter-v1")
    actuator_calls = 0

    def physical_executor(_spec: object, xs: list[float]) -> list[tuple[float, float]]:
        nonlocal actuator_calls
        actuator_calls += 1
        return [(float(x), float(x) * 2.0) for x in xs]

    # 1. Sem ActionGateClient -> bloqueio fail-closed (RC-I11/RC-AC20)
    unwired_adapter = ActionGateRealityCompilerAdapter(action_gate_client=None)
    assert isinstance(unwired_adapter, ActionGateRealityAdapterProtocol)
    assert unwired_adapter.canonical_engine_module == "reality_compiler.compiler_engine"
    assert CANONICAL_ENGINE_MODULE == "reality_compiler.compiler_engine"
    assert unwired_adapter.engine.__class__.__module__ == "reality_compiler.compiler_engine"
    assert unwired_adapter.canonical_catalog["invariants"]["RC-I11"].name == "Authorized Execution"

    with pytest.raises(RealityCompilerAdapterError):
        unwired_adapter.authorize_and_execute(
            model_id="thermal-chamber-v1",
            model_name="ThermalChamber",
            expression="2.0 * x",
            inputs=[1.0, 2.0],
            action="set_heater_power",
            goal="manter temperatura em 300 K",
            anchor="state:chamber-idle",
            required_scope=scope_hex,
            physical_executor=physical_executor,
        )
    assert actuator_calls == 0

    # 2. ActionGate vetando a ação -> bloqueio fail-closed, atuador nunca chamado
    veto_sim = LocalActionGateSimulator(veto_actions={"set_heater_power"})
    veto_client = ActionGateClient(
        model_id=veto_sim.model_id,
        executor=veto_sim.execute,
        action_scope=scope_hex,
    )
    veto_adapter = ActionGateRealityCompilerAdapter(
        action_gate_client=veto_client,
        signing_secret="canonical-rc-secret",
    )
    with pytest.raises(RealityCompilerAdapterError):
        veto_adapter.authorize_and_execute(
            model_id="thermal-chamber-v1",
            model_name="ThermalChamber",
            expression="2.0 * x",
            inputs=[1.0, 2.0],
            action="set_heater_power",
            goal="manter temperatura em 300 K",
            anchor="state:chamber-idle",
            required_scope=scope_hex,
            physical_executor=physical_executor,
        )
    assert actuator_calls == 0

    # 3. Caminho autorizado via ActionGateClient -> executa no ExecutionEngine canônico
    ok_sim = LocalActionGateSimulator()
    ok_client = ActionGateClient(
        model_id=ok_sim.model_id,
        executor=ok_sim.execute,
        action_scope=scope_hex,
    )
    adapter = ActionGateRealityCompilerAdapter(
        action_gate_client=ok_client,
        signing_secret="canonical-rc-secret",
    )
    bridge_result = adapter.authorize_and_execute(
        model_id="thermal-chamber-v1",
        model_name="ThermalChamber",
        expression="2.0 * x",
        inputs=[1.0, 2.0],
        action="set_heater_power",
        goal="manter temperatura em 300 K",
        anchor="state:chamber-idle",
        required_scope=scope_hex,
        telemetry={"target_temp_k": 300.0},
        physical_executor=physical_executor,
    )
    assert actuator_calls == 1
    assert bridge_result.canonical_engine_module == "reality_compiler.compiler_engine"
    assert bridge_result.action_gate_terminal_state == TERMINAL_STATE_E_EXEC
    assert bridge_result.execution_result.is_synthetic is False
    assert bridge_result.execution_result.epistemic_category == "OBSERVATION"
    assert bridge_result.execution_result.outputs == ((1.0, 2.0), (2.0, 4.0))


def test_eval_receipt_ed25519_fails_closed_without_cryptography(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sem `cryptography`, helpers stdlib funcionam e operações Ed25519 falham fechado."""
    import arkhe_runtime.eval_receipt as eval_receipt

    monkeypatch.setattr(eval_receipt, "_CRYPTOGRAPHY_AVAILABLE", False)

    # Funções puramente stdlib permanecem operacionais
    canonical = eval_receipt.canonical_json_bytes({"b": 2, "a": 1})
    assert canonical == b'{"a":1,"b":2}'
    digest = eval_receipt.sha256_canonical({"b": 2, "a": 1})
    assert len(digest) == 64

    # Operações Ed25519 falham fechado (nunca aprovam assinatura sem backend real)
    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.generate_evaluator_keypair()

    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.pubkey_hex_from_private_hex("11" * 32)

    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.EvaluatorKeyRegistry(trusted_pubkeys=["22" * 32])

    step_metrics = eval_receipt.StepMetricsSummary(
        weight_norm_e6=1_000_000,
        loss_before_e6=500_000,
        loss_after_e6=400_000,
        loss_delta_e6=-100_000,
        entropy_e6=250_000,
    )
    policy_delta = eval_receipt.GuardrailPolicyDeltaSummary(
        previous_required_invariants=("INV-1",),
        proposed_required_invariants=("INV-1",),
        previous_min_quorum=1,
        proposed_min_quorum=1,
        weakens_rejecting_guardrail=False,
    )
    envelope = eval_receipt.ConstitutionalEnvelopeSummary(
        max_weight_delta_bps=100,
        observed_weight_delta_bps=10,
        allowed_capability_scope=("read",),
        requested_capability_scope=("read",),
        within_constitutional_bounds=True,
    )
    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.sign_evaluation_receipt(
            receipt_id="rcpt-fail-closed-1",
            checkpoint_digest="a" * 64,
            parent_digest="b" * 64,
            delta_norm_e6=10,
            budget_ratio_e6=100,
            forgetting_estimate_e6=0,
            step_metrics=step_metrics,
            metacognitive_profile={
                "metacognitive_accuracy": "pass",
                "error_recovery": "pass",
            },
            constraint_outcomes={"INV-1": "pass"},
            guardrail_policy_delta=policy_delta,
            constitutional_envelope=envelope,
            benchmark_suite_digest="c" * 64,
            evaluator_key_id="eval-key-1",
            private_key_hex="11" * 32,
            issued_at=1_700_000_000,
        )

    empty_registry = eval_receipt.EvaluatorKeyRegistry()
    with pytest.raises(eval_receipt.CryptographyUnavailableError):
        eval_receipt.verify_evaluation_receipt({}, key_registry=empty_registry)


def test_presto_leakage_gate_fails_closed_without_numpy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sem `numpy`, tipos/helpers stdlib funcionam e auditorias OLS falham fechado."""
    import arkhe_runtime.presto_leakage_gate as presto_gate

    monkeypatch.setattr(presto_gate, "np", None)

    # Tipos leves e validação de ablação circular permanecem 100% stdlib-only
    assert presto_gate.normalize_feature_name("  Tr_Log_TestDuration ") == "tr_log_testduration"
    ablation_records = (
        presto_gate.CircularAblationRecord(
            feature_name="tr_log_testduration",
            metric_name="f1",
            baseline_metric=0.91,
            ablated_metric=0.81,
            ablation_applied_to_candidate=True,
        ),
        presto_gate.CircularAblationRecord(
            feature_name="mean_n_steps",
            metric_name="f1",
            baseline_metric=0.89,
            ablated_metric=0.82,
            ablation_applied_to_candidate=True,
        ),
    )
    required, missing, extra_reasons, verified = presto_gate.audit_circular_feature_ablation(
        feature_names=["commit_churn_log", "files_touched_count"],
        circular_ablations=ablation_records,
        candidate_feature_names=["commit_churn_log", "files_touched_count"],
    )
    assert required == ("mean_n_steps", "tr_log_testduration")
    assert missing == ()
    assert extra_reasons == ()
    assert verified is True

    # Auditorias numéricas (OLS / álgebra linear) devem falhar fechado com PrestoLeakageGateError
    rows = [
        [1.0, 2.0],
        [2.0, 3.0],
        [3.0, 5.0],
        [4.0, 7.0],
        [5.0, 11.0],
    ]
    targets = [3.0, 5.0, 8.0, 11.0, 16.0]

    with pytest.raises(presto_gate.PrestoLeakageGateError) as exc_direct:
        presto_gate.audit_same_row_algebraic_recoverability(
            feature_names=["a", "b"],
            rows=rows,
            targets=targets,
        )
    assert exc_direct.value.reason == presto_gate.REASON_NUMPY_UNAVAILABLE

    auditor = presto_gate.DefaultPrestoLeakageAuditor()
    assert isinstance(auditor, presto_gate.PrestoLeakageAuditor)
    with pytest.raises(presto_gate.PrestoLeakageGateError) as exc_auditor:
        auditor.audit_dataset_and_ablation(
            feature_names=["a", "b"],
            rows=rows,
            targets=targets,
            circular_ablations=ablation_records,
        )
    assert exc_auditor.value.reason == presto_gate.REASON_NUMPY_UNAVAILABLE

    with pytest.raises(presto_gate.PrestoLeakageGateError) as exc_payload:
        presto_gate.audit_presto_sdlc_payload(
            {
                "feature_names": ["a", "b"],
                "rows": rows,
                "targets": targets,
                "circular_ablations": [
                    {
                        "feature_name": "tr_log_testduration",
                        "metric_name": "f1",
                        "baseline_metric": 0.91,
                        "ablated_metric": 0.81,
                        "ablation_applied_to_candidate": True,
                    },
                    {
                        "feature_name": "mean_n_steps",
                        "metric_name": "f1",
                        "baseline_metric": 0.89,
                        "ablated_metric": 0.82,
                        "ablation_applied_to_candidate": True,
                    },
                ],
            }
        )
    assert exc_payload.value.reason == presto_gate.REASON_NUMPY_UNAVAILABLE


def test_action_gate_client_decoupled_from_operational_governance_eager_import() -> None:
    """Fronteira `action_gate_client` não deve importar `operational_governance` ansiosamente."""
    import os
    import subprocess
    import sys

    from arkhe_runtime.action_gate_client import (
        AsmCandidateActProtocol,
        AsmSlotCandidateActProtocol,
        AsmTransitionKindProtocol,
    )

    assert getattr(AsmTransitionKindProtocol, "_is_runtime_protocol", False) is True
    assert getattr(AsmCandidateActProtocol, "_is_runtime_protocol", False) is True
    assert getattr(AsmSlotCandidateActProtocol, "_is_runtime_protocol", False) is True

    for label, prefix in (
        ("ambiente padrão", ""),
        (
            "stdlib-only (numpy=None, cryptography=None)",
            "sys.modules['numpy'] = None; sys.modules['cryptography'] = None; ",
        ),
    ):
        probe = (
            "import sys; "
            f"{prefix}"
            "import arkhe_runtime.action_gate_client as agc; "
            "assert 'arkhe_runtime.operational_governance' not in sys.modules, "
            "'operational_governance importado ansiosamente por action_gate_client'; "
            "assert agc.ActionType.STATE_TRANSITION == 2"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            env=os.environ.copy(),
            check=False,
        )
        assert proc.returncode == 0, (
            f"Falha no isolamento de import ({label}): {proc.stderr or proc.stdout}"
        )


def test_fleet_quarantine_lazy_reexport_and_action_gate_client_isolation() -> None:
    """`import arkhe_runtime.action_gate_client` não deve carregar `fleet_quarantine`, preservando PEP 562."""
    import os
    import subprocess
    import sys

    probe = (
        "import sys; "
        "import arkhe_runtime; "
        "import arkhe_runtime.action_gate_client as agc; "
        "assert 'arkhe_runtime.fleet_quarantine' not in sys.modules, "
        "'fleet_quarantine importado ansiosamente'; "
        "assert 'arkhe_runtime.operational_governance' not in sys.modules, "
        "'operational_governance importado ansiosamente'; "
        "client = agc.ActionGateClient(); "
        "assert client.human_escalation_tracker is None; "
        "assert 'arkhe_runtime.fleet_quarantine' not in sys.modules, "
        "'ActionGateClient() sem budget carregou fleet_quarantine'; "
        "tracker_cls = arkhe_runtime.HumanEscalationWindowTracker; "
        "assert 'arkhe_runtime.fleet_quarantine' in sys.modules; "
        "assert agc.HumanEscalationWindowTracker is tracker_cls"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    assert proc.returncode == 0, (
        f"Falha no lazy loading de fleet_quarantine: {proc.stderr or proc.stdout}"
    )

    with pytest.raises(AttributeError):
        getattr(
            __import__("arkhe_runtime"),
            "__nonexistent_lazy_symbol_for_pep562_check__",
        )


def test_presto_claim_boundary_works_without_numpy() -> None:
    """Trava anti-overclaim PRESTO (`PrestoClaimAndStatVerdict` + `DriftEnvelope`) opera 100% stdlib-only sem `numpy`."""
    import os
    import subprocess
    import sys

    for label, extra_blocks in (
        (
            "sem numpy, com reality_compiler canônico",
            "sys.modules['numpy'] = None; ",
        ),
        (
            "sem numpy e sem reality_compiler (fallback fail-closed stdlib-only)",
            (
                "sys.modules['numpy'] = None; "
                "sys.modules['reality_compiler'] = None; "
                "sys.modules['reality_compiler.presto_telemetry_contract'] = None; "
            ),
        ),
    ):
        probe = (
            "import sys; "
            f"{extra_blocks}"
            "from arkhe_runtime.mlops_tracking import ("
            "  DriftEnvelope, DriftVerdictStatus, EvalRunRecord, "
            "  PrestoClaimAndStatVerdict, evaluate_drift_envelope, "
            "  evaluate_presto_claim_boundary, "
            "  PRESTO_REASON_EPISTEMIC_OVERCLAIM, PRESTO_REASON_MISSING_STAT_RECEIPT"
            "); "
            "verdict = evaluate_presto_claim_boundary("
            "  model_or_report_id='probe-no-numpy', "
            "  dataset_kind='travis_torrent', "
            "  claimed_scope='PRODUCTION_UPTIME_CAUSAL'"
            "); "
            "assert isinstance(verdict, PrestoClaimAndStatVerdict); "
            "assert verdict.passed is False; "
            "assert PRESTO_REASON_EPISTEMIC_OVERCLAIM in verdict.reasons; "
            "env = DriftEnvelope(require_presto_claim_boundary=True); "
            "rec_bad = EvalRunRecord("
            "  run_id='run-no-numpy-overclaim', "
            "  experiment_name='presto-stdlib', "
            "  commit_sha='a' * 40, "
            "  model_id='arkhe-sdlc-v1', "
            "  model_version='v1.0.0', "
            "  dataset_manifest_blake3='9' * 64, "
            "  weights_sha256='7' * 64, "
            "  params={'mode': 'stdlib'}, "
            "  metrics={'latency_p99_ms': 40.0, 'embedding_drift_psi': 0.05}, "
            "  recorded_at=1760300000, "
            "  presto_dataset_kind='synthetic_gaussian_copula', "
            "  presto_claimed_scope='PRODUCTION_UPTIME_CAUSAL', "
            "  presto_stat_validation_receipt_digest='c' * 64"
            "); "
            "v_bad = evaluate_drift_envelope(rec_bad, env, checked_at=1760300010); "
            "assert v_bad.passed is False; "
            "assert v_bad.status is DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY; "
            "assert PRESTO_REASON_EPISTEMIC_OVERCLAIM in v_bad.reasons; "
            "rec_missing = EvalRunRecord("
            "  run_id='run-no-numpy-missing-stat', "
            "  experiment_name='presto-stdlib', "
            "  commit_sha='a' * 40, "
            "  model_id='arkhe-sdlc-v1', "
            "  model_version='v1.0.0', "
            "  dataset_manifest_blake3='9' * 64, "
            "  weights_sha256='7' * 64, "
            "  params={'mode': 'stdlib'}, "
            "  metrics={'latency_p99_ms': 40.0, 'embedding_drift_psi': 0.05}, "
            "  recorded_at=1760300000, "
            "  presto_dataset_kind='perfherder', "
            "  presto_claimed_scope='BENCHMARK_DIAGNOSTIC'"
            "); "
            "v_missing = evaluate_drift_envelope(rec_missing, env, checked_at=1760300010); "
            "assert v_missing.passed is False; "
            "assert PRESTO_REASON_MISSING_STAT_RECEIPT in v_missing.reasons; "
            "rec_ok = EvalRunRecord("
            "  run_id='run-no-numpy-ok', "
            "  experiment_name='presto-stdlib', "
            "  commit_sha='a' * 40, "
            "  model_id='arkhe-sdlc-v1', "
            "  model_version='v1.0.0', "
            "  dataset_manifest_blake3='9' * 64, "
            "  weights_sha256='7' * 64, "
            "  params={'mode': 'stdlib'}, "
            "  metrics={'latency_p99_ms': 40.0, 'embedding_drift_psi': 0.05}, "
            "  recorded_at=1760300000, "
            "  presto_dataset_kind='perfherder', "
            "  presto_claimed_scope='BENCHMARK_DIAGNOSTIC', "
            "  presto_stat_validation_receipt_digest='c' * 64"
            "); "
            "v_ok = evaluate_drift_envelope(rec_ok, env, checked_at=1760300010); "
            "assert v_ok.passed is True; "
            "assert v_ok.status is DriftVerdictStatus.PASS"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            env=os.environ.copy(),
            check=False,
        )
        assert proc.returncode == 0, (
            f"Falha na trava PRESTO sem numpy ({label}): {proc.stderr or proc.stdout}"
        )


def test_pdm_epistemic_boundary_single_ssot_without_numpy() -> None:
    """Consumidor PdM em `mlops_tracking` delega ao SSOT único `pdm_epistemic_contract` sem `numpy` e sob `-O`."""
    import os
    import subprocess
    import sys

    probe_ssot = "\n".join(
        [
            "import sys",
            "sys.modules['numpy'] = None",
            "import reality_compiler.presto_telemetry_contract as presto_mod",
            "import reality_compiler.pdm_epistemic_contract as pdm_mod",
            "from arkhe_runtime.mlops_tracking import (",
            "    PDM_REASON_EPISTEMIC_OVERCLAIM,",
            "    PdmEpistemicBoundaryVerdict,",
            "    evaluate_pdm_epistemic_boundary,",
            ")",
            "if hasattr(presto_mod, 'enforce_pdm_epistemic_boundary'):",
            "    raise SystemExit('split-brain: presto_telemetry_contract ainda expoe enforce_pdm_epistemic_boundary')",
            "if not hasattr(pdm_mod, 'enforce_pdm_epistemic_boundary'):",
            "    raise SystemExit('SSOT pdm_epistemic_contract ausente')",
            "v_overclaim = evaluate_pdm_epistemic_boundary(",
            "    model_or_report_id='cmapss-overclaim-probe',",
            "    dataset_context='generic_benchmark_cmapss',",
            "    task_output='rul_estimation',",
            "    claimed_scope='CRITICAL_DOMAIN_DEPLOYMENT',",
            "    metrics={'accuracy': 0.96, 'rmse': 9.1},",
            ")",
            "if not isinstance(v_overclaim, PdmEpistemicBoundaryVerdict):",
            "    raise SystemExit('veredito nao implementa PdmEpistemicBoundaryVerdict')",
            "if v_overclaim.passed is not False or PDM_REASON_EPISTEMIC_OVERCLAIM not in v_overclaim.reasons:",
            "    raise SystemExit(f'overclaim nao bloqueado: {v_overclaim!r}')",
            "v_short = evaluate_pdm_epistemic_boundary(",
            "    model_or_report_id='maritime-short-window-probe',",
            "    dataset_context='critical_domain_maritime',",
            "    task_output='rul_estimation',",
            "    claimed_scope='CRITICAL_DOMAIN_DEPLOYMENT',",
            "    metrics={'mttr_hours': 2.0, 'mtbf': 500.0, 'oee': 0.9, 'operational_efficiency_delta': 0.11, 'false_alarm_rate': 0.02},",
            "    longitudinal_field_days=120,",
            "    observed_failure_cycles=3,",
            "    asset_cohort_size=2,",
            "    xai_disclosure={'method': 'SHAP', 'auditable_artifact_uri': 'sha256:abc', 'human_operator_reviewed': True, 'feature_attribution_summary': ('vib_rms',)},",
            ")",
            "if v_short.passed is not False or PDM_REASON_EPISTEMIC_OVERCLAIM not in v_short.reasons:",
            "    raise SystemExit(f'janela < 180d nao bloqueada em dominio critico: {v_short!r}')",
            "v_ok = evaluate_pdm_epistemic_boundary(",
            "    model_or_report_id='maritime-valid-probe',",
            "    dataset_context='critical_domain_maritime',",
            "    task_output='rul_estimation',",
            "    claimed_scope='CRITICAL_DOMAIN_DEPLOYMENT',",
            "    metrics={'mttr_hours': 2.0, 'mtbf': 500.0, 'oee': 0.9, 'operational_efficiency_delta': 0.11, 'false_alarm_rate': 0.02},",
            "    longitudinal_field_days=180,",
            "    observed_failure_cycles=3,",
            "    asset_cohort_size=2,",
            "    xai_disclosure={'method': 'SHAP', 'auditable_artifact_uri': 'sha256:abc', 'human_operator_reviewed': True, 'feature_attribution_summary': ('vib_rms',)},",
            ")",
            "if v_ok.passed is not True or v_ok.contract_version != pdm_mod.PDM_CONTRACT_VERSION:",
            "    raise SystemExit(f'promocao valida rejeitada: {v_ok!r}')",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-O", "-c", probe_ssot],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    assert proc.returncode == 0, (
        f"Falha no consumidor PdM SSOT sem numpy (-O): {proc.stderr or proc.stdout}"
    )

    probe_unavailable = "\n".join(
        [
            "import sys",
            "sys.modules['numpy'] = None",
            "sys.modules['reality_compiler'] = None",
            "sys.modules['reality_compiler.pdm_epistemic_contract'] = None",
            "from arkhe_runtime.mlops_tracking import (",
            "    PDM_REASON_CONTRACT_UNAVAILABLE,",
            "    evaluate_pdm_epistemic_boundary,",
            ")",
            "v = evaluate_pdm_epistemic_boundary(",
            "    model_or_report_id='pdm-no-ssot-probe',",
            "    dataset_context='longitudinal_field',",
            "    task_output='failure_prediction',",
            "    claimed_scope='OPERATIONAL_FIELD_READY',",
            "    metrics={'mttr_hours': 2.0, 'operational_efficiency_delta': 0.1},",
            "    longitudinal_field_days=120,",
            "    observed_failure_cycles=2,",
            ")",
            "if v.passed is not False or PDM_REASON_CONTRACT_UNAVAILABLE not in v.reasons:",
            "    raise SystemExit(f'falha em modo fail-closed sem SSOT: {v!r}')",
        ]
    )
    proc_unavail = subprocess.run(
        [sys.executable, "-O", "-c", probe_unavailable],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    assert proc_unavail.returncode == 0, (
        f"Falha no fallback fail-closed PdM sem SSOT (-O): {proc_unavail.stderr or proc_unavail.stdout}"
    )
