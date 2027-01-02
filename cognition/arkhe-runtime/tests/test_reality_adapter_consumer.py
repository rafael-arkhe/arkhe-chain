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


def test_action_gate_authorization_rejects_pipe_delimiter_collision_and_control_chars() -> None:
    """Teste consumidor (RC-I11/RC-AC20): assinatura HMAC rejeita colisão por '|' e caracteres de controle."""
    from datetime import UTC, datetime, timedelta

    from reality_compiler.compiler_engine import (
        ActionGateAuthorization,
        ExecutionEngine,
        UnauthorizedPhysicalExecutionError,
    )

    secret = "canonical-rc-hmac-secret"
    engine = ExecutionEngine(signing_secret=secret)
    fixed_now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
    expires_at = (fixed_now + timedelta(hours=1)).isoformat().replace("+00:00", "Z")

    # Assinatura legitimamente emitida para (token_id="t1", scope="a|b")
    original_sig = ExecutionEngine.compute_authorization_signature(
        token_id="t1",
        scope="a|b",
        expires_at_utc=expires_at,
        approved_by="operator-1",
        signing_secret=secret,
    )

    # Reapresentação maliciosa deslocando o delimitador '|' para (token_id="t1|a", scope="b")
    forged_auth = ActionGateAuthorization(
        token_id="t1|a",
        scope="b",
        expires_at_utc=expires_at,
        signature_sha256=original_sig,
        approved_by="operator-1",
    )
    with pytest.raises(UnauthorizedPhysicalExecutionError):
        engine.verify_authorization(
            forged_auth,
            required_scope="b",
            now_utc=fixed_now,
        )

    # Controle negativo: caracteres de controle (\r, \n, \x00) devem ser rejeitados fail-closed
    for bad_token, bad_scope, bad_approver in (
        ("tok\nid", "scope:ok", "operator-1"),
        ("tok-1", "scope\r:bad", "operator-1"),
        ("tok-1", "scope:ok", "op\x00erator"),
    ):
        with pytest.raises(UnauthorizedPhysicalExecutionError):
            ExecutionEngine.compute_authorization_signature(
                token_id=bad_token,
                scope=bad_scope,
                expires_at_utc=expires_at,
                approved_by=bad_approver,
                signing_secret=secret,
            )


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


def test_axis4_unified_comparability_blocks_7718_7729_7733_7444_without_numpy() -> None:
    """Teste consumidor obrigatório (Eixo 4 SSOT): bloqueia 7718/7729/7733/7444 no DriftEnvelope sem numpy e sob -O."""
    import os
    import subprocess
    import sys

    probe = "\n".join(
        [
            "import sys",
            "sys.modules['numpy'] = None",
            "import reality_compiler.metric_comparability_contract as mcc",
            "from arkhe_runtime.mlops_tracking import (",
            "    DriftEnvelope,",
            "    DriftVerdictStatus,",
            "    EvalRunRecord,",
            "    MetricComparabilityVerdict,",
            "    evaluate_drift_envelope,",
            ")",
            "# 1. Ausência de split-brain: helpers duplicados removidos do SSOT",
            "for legacy_helper in (",
            "    '_require_run_non_empty_str',",
            "    '_require_run_strict_int',",
            "    '_require_finite_float',",
            "    '_require_bool',",
            "    '_reject_unknown_keys',",
            "):",
            "    if hasattr(mcc, legacy_helper):",
            "        raise SystemExit(f'split-brain detectado: {legacy_helper} ainda existe')",
            "def _run(run_id, wc):",
            "    return {",
            "        'run_id': run_id,",
            "        'compute': {",
            "            'theoretical_flops': 9.0e14 if run_id != 'base' else 1.0e15,",
            "            'wall_clock_seconds': wc,",
            "            'hardware_profile': 'A100-80GB-SXM4',",
            "            'precision_dtype': 'bf16',",
            "            'batch_size': 32,",
            "            'sequence_length': 2048,",
            "            'sync_regime': 'synchronous',",
            "            'sync_barrier_dropped': False,",
            "            'sync_interval_steps': 1,",
            "            'effective_batch_size': 32,",
            "        },",
            "        'protocol': {",
            "            'metric_name': 'macro_f1',",
            "            'aggregation_mode': 'macro',",
            "            'dataset_split': 'heldout_test',",
            "            'dataset_digest_sha256': 'a' * 64,",
            "            'harness_digest_sha256': 'b' * 64,",
            "            'decision_threshold': 0.5,",
            "            'seeds': [1, 2, 3],",
            "            'eval_sample_count': 200,",
            "            'point_estimate': 0.90,",
            "            'ci_lower': 0.88,",
            "            'ci_upper': 0.92,",
            "        },",
            "        'subgroup_strata': [",
            "            {'stratum_id': 'majority', 'score': 0.91, 'support': 150, 'is_minority_or_protected': False},",
            "            {'stratum_id': 'minority', 'score': 0.86, 'support': 50, 'is_minority_or_protected': True},",
            "        ],",
            "    }",
            "def _valid_inflation():",
            "    return {",
            "        'granularity_holdout': {",
            "            'evaluation_id': 'ev-7718',",
            "            'baseline_granularity': 'whole_frames',",
            "            'candidate_granularity': 'whole_frames',",
            "            'spatial_parity_verified': True,",
            "            'same_location_temporal_holdout': True,",
            "            'baseline_score': 0.82,",
            "            'candidate_score': 0.87,",
            "        },",
            "        'domain_barrier_split': {",
            "            'evaluation_id': 'ev-7733',",
            "            'generalization_claim': 'composite_domain_transfer',",
            "            'domain_barriers': ['sensor_shift', 'weather_shift'],",
            "            'composite_domain_barrier': True,",
            "            'purged_block_split': True,",
            "            'identifier_leakage_checked': True,",
            "            'purge_gap_samples': 64,",
            "        },",
            "        'alarm_reliability': {",
            "            'evaluation_id': 'ev-7729',",
            "            'f1_score': 0.92,",
            "            'false_alarms_per_hour': 0.2,",
            "            'gating_enabled': True,",
            "            'baseline_false_alarms_per_hour': 0.3,",
            "            'max_false_alarms_per_hour': 0.5,",
            "        },",
            "        'sync_subset_ground_truth': {",
            "            'evaluation_id': 'ev-7444',",
            "            'baseline_evaluated_subset_hash': 'sha256:subset-1',",
            "            'candidate_evaluated_subset_hash': 'sha256:subset-1',",
            "            'baseline_sync_drop_rate': 0.01,",
            "            'candidate_sync_drop_rate': 0.01,",
            "            'ground_truth_reference_type': 'INDEPENDENT_GROUND_TRUTH',",
            "            'claims_independent_ground_truth': True,",
            "            'direct_ranking_claimed': True,",
            "        },",
            "    }",
            "def _eval_with_envelope(payload):",
            "    receipt = mcc.audit_metric_comparability_payload(payload)",
            "    if not isinstance(receipt, MetricComparabilityVerdict):",
            "        raise SystemExit('receipt nao implementa MetricComparabilityVerdict')",
            "    env = DriftEnvelope(",
            "        max_latency_p99_ms=100.0,",
            "        max_embedding_drift_psi=0.20,",
            "        comparability_audit_receipt_digest=receipt.receipt_digest,",
            "    )",
            "    rec = EvalRunRecord(",
            "        run_id='axis4-ssot-probe',",
            "        experiment_name='axis4-ssot',",
            "        commit_sha='a' * 40,",
            "        model_id='arkhe-axis4-v1',",
            "        model_version='v1.0.0',",
            "        dataset_manifest_blake3='9' * 64,",
            "        weights_sha256='7' * 64,",
            "        params={'mode': 'stdlib'},",
            "        metrics={'latency_p99_ms': 40.0, 'embedding_drift_psi': 0.05, 'comparability_audit_passed': 1.0 if receipt.passed else 0.0},",
            "        recorded_at=1760300000,",
            "        comparability_audit_receipt_digest=receipt.receipt_digest,",
            "    )",
            "    return evaluate_drift_envelope(rec, env, checked_at=1760300010, comparability_verdict=receipt)",
            "# 2. Caminho feliz completo com todos os controles 7718/7733/7729/7444 -> PASS",
            "v_ok = _eval_with_envelope({'baseline': _run('base', 100.0), 'candidate': _run('cand', 90.0), 'evaluation_inflation': _valid_inflation()})",
            "if not v_ok.passed or v_ok.status is not DriftVerdictStatus.PASS:",
            "    raise SystemExit(f'payload valido deveria passar: {v_ok!r}')",
            "# 3. Violacao 7718 (tiles vs whole_frames sem paridade espacial)",
            "inf_7718 = _valid_inflation()",
            "inf_7718['granularity_holdout']['candidate_granularity'] = 'tiles'",
            "inf_7718['granularity_holdout']['spatial_parity_verified'] = False",
            "v_7718 = _eval_with_envelope({'baseline': _run('base', 100.0), 'candidate': _run('cand', 90.0), 'evaluation_inflation': inf_7718})",
            "if v_7718.passed or v_7718.status is not DriftVerdictStatus.REJECTED_COMPARABILITY_VIOLATION or mcc.REASON_7718_GRANULARITY_PARITY_MISSING not in v_7718.reasons:",
            "    raise SystemExit(f'7718 nao bloqueado no DriftEnvelope: {v_7718!r}')",
            "# 4. Violacao 7733/7734 (zero_shot sob barreira composta + split nao purgado)",
            "inf_7733 = _valid_inflation()",
            "inf_7733['domain_barrier_split']['generalization_claim'] = 'zero_shot'",
            "inf_7733['domain_barrier_split']['purged_block_split'] = False",
            "v_7733 = _eval_with_envelope({'baseline': _run('base', 100.0), 'candidate': _run('cand', 90.0), 'evaluation_inflation': inf_7733})",
            "if v_7733.passed or mcc.REASON_7733_ZERO_SHOT_COMPOSITE_BARRIER not in v_7733.reasons or mcc.REASON_7734_UNPURGED_SPLIT not in v_7733.reasons:",
            "    raise SystemExit(f'7733/7734 nao bloqueado no DriftEnvelope: {v_7733!r}')",
            "# 5. Violacao 7729 (F1 sem false_alarms_per_hour)",
            "inf_7729 = _valid_inflation()",
            "inf_7729['alarm_reliability']['false_alarms_per_hour'] = None",
            "v_7729 = _eval_with_envelope({'baseline': _run('base', 100.0), 'candidate': _run('cand', 90.0), 'evaluation_inflation': inf_7729})",
            "if v_7729.passed or mcc.REASON_7729_MISSING_FALSE_ALARMS_PER_HOUR not in v_7729.reasons:",
            "    raise SystemExit(f'7729 nao bloqueado no DriftEnvelope: {v_7729!r}')",
            "# 6. Violacao 7444 §5.2 (SHARED_MAP_ODOMETRY_AGREEMENT promovido como INDEPENDENT_GROUND_TRUTH)",
            "inf_7444 = _valid_inflation()",
            "inf_7444['sync_subset_ground_truth']['ground_truth_reference_type'] = 'SHARED_MAP_ODOMETRY_AGREEMENT'",
            "inf_7444['sync_subset_ground_truth']['claims_independent_ground_truth'] = True",
            "v_7444 = _eval_with_envelope({'baseline': _run('base', 100.0), 'candidate': _run('cand', 90.0), 'evaluation_inflation': inf_7444})",
            "if v_7444.passed or mcc.REASON_7444_SHARED_MAP_GROUND_TRUTH_LAUNDERING not in v_7444.reasons:",
            "    raise SystemExit(f'7444 §5.2 nao bloqueado no DriftEnvelope: {v_7444!r}')",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-O", "-c", probe],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    assert proc.returncode == 0, (
        f"Falha no consumidor Eixo 4 unificado sem numpy (-O): {proc.stderr or proc.stdout}"
    )


def test_axis4_payload_delegates_to_literature_auditors_without_numpy() -> None:
    """Teste consumidor obrigatório: payload Eixo 4 delega aos 6 auditores do Bloco A sem `numpy` e sob `-O`."""
    import os
    import subprocess
    import sys

    probe = "\n".join(
        [
            "import sys",
            "sys.modules['numpy'] = None",
            "from arkhe_runtime.mlops_tracking import (",
            "    DriftEnvelope,",
            "    DriftVerdictStatus,",
            "    EvalRunRecord,",
            "    MetricComparabilityVerdict,",
            "    evaluate_drift_envelope,",
            ")",
            "from reality_compiler.metric_comparability_contract import (",
            "    REASON_7718_GRANULARITY_PARITY_MISSING,",
            "    REASON_7729_MISSING_FALSE_ALARMS_PER_HOUR,",
            "    MetricComparabilityError,",
            "    audit_metric_comparability_payload,",
            ")",
            "base_payload = {",
            "    'baseline': {",
            "        'run_id': 'axis4-base-no-numpy',",
            "        'compute': {",
            "            'theoretical_flops': 1.0e15,",
            "            'wall_clock_seconds': 100.0,",
            "            'hardware_profile': 'A100-80GB-SXM4',",
            "            'precision_dtype': 'bf16',",
            "            'batch_size': 32,",
            "            'sequence_length': 2048,",
            "            'sync_regime': 'synchronous',",
            "            'sync_barrier_dropped': False,",
            "            'sync_interval_steps': 1,",
            "            'effective_batch_size': 32,",
            "            'max_staleness_steps': 0,",
            "        },",
            "        'protocol': {",
            "            'metric_name': 'macro_f1',",
            "            'aggregation_mode': 'macro',",
            "            'dataset_split': 'heldout_test',",
            "            'dataset_digest_sha256': 'a' * 64,",
            "            'harness_digest_sha256': 'b' * 64,",
            "            'decision_threshold': 0.5,",
            "            'seeds': [1, 2, 3],",
            "            'eval_sample_count': 200,",
            "            'point_estimate': 0.88,",
            "            'ci_lower': 0.86,",
            "            'ci_upper': 0.90,",
            "            'higher_is_better': True,",
            "        },",
            "        'subgroup_strata': [",
            "            {'stratum_id': 'majority', 'score': 0.90, 'support': 150, 'is_minority_or_protected': False},",
            "            {'stratum_id': 'minority', 'score': 0.84, 'support': 50, 'is_minority_or_protected': True},",
            "        ],",
            "    },",
            "    'candidate': {",
            "        'run_id': 'axis4-cand-no-numpy',",
            "        'compute': {",
            "            'theoretical_flops': 9.0e14,",
            "            'wall_clock_seconds': 92.0,",
            "            'hardware_profile': 'A100-80GB-SXM4',",
            "            'precision_dtype': 'bf16',",
            "            'batch_size': 32,",
            "            'sequence_length': 2048,",
            "            'sync_regime': 'synchronous',",
            "            'sync_barrier_dropped': False,",
            "            'sync_interval_steps': 1,",
            "            'effective_batch_size': 32,",
            "            'max_staleness_steps': 0,",
            "        },",
            "        'protocol': {",
            "            'metric_name': 'macro_f1',",
            "            'aggregation_mode': 'macro',",
            "            'dataset_split': 'heldout_test',",
            "            'dataset_digest_sha256': 'a' * 64,",
            "            'harness_digest_sha256': 'b' * 64,",
            "            'decision_threshold': 0.5,",
            "            'seeds': [1, 2, 3],",
            "            'eval_sample_count': 200,",
            "            'point_estimate': 0.90,",
            "            'ci_lower': 0.88,",
            "            'ci_upper': 0.92,",
            "            'higher_is_better': True,",
            "        },",
            "        'subgroup_strata': [",
            "            {'stratum_id': 'majority', 'score': 0.91, 'support': 150, 'is_minority_or_protected': False},",
            "            {'stratum_id': 'minority', 'score': 0.86, 'support': 50, 'is_minority_or_protected': True},",
            "        ],",
            "    },",
            "    'policy': {'require_literature_controls': True},",
            "}",
            "valid_inflation = {",
            "    'granularity_holdout': {",
            "        'evaluation_id': 'c-7718',",
            "        'baseline_granularity': 'whole_frames',",
            "        'candidate_granularity': 'whole_frames',",
            "        'spatial_parity_verified': True,",
            "        'same_location_temporal_holdout': True,",
            "        'baseline_score': 0.81,",
            "        'candidate_score': 0.86,",
            "    },",
            "    'domain_barrier_split': {",
            "        'evaluation_id': 'c-7733-7734',",
            "        'generalization_claim': 'composite_domain_transfer',",
            "        'domain_barriers': ['sensor_shift', 'weather_shift'],",
            "        'composite_domain_barrier': True,",
            "        'purged_block_split': True,",
            "        'identifier_leakage_checked': True,",
            "        'purge_gap_samples': 32,",
            "    },",
            "    'alarm_reliability': {",
            "        'evaluation_id': 'c-7729',",
            "        'f1_score': 0.91,",
            "        'false_alarms_per_hour': 0.2,",
            "        'gating_enabled': True,",
            "        'baseline_false_alarms_per_hour': 0.3,",
            "        'max_false_alarms_per_hour': 0.5,",
            "    },",
            "    'sync_subset_ground_truth': {",
            "        'evaluation_id': 'c-7444',",
            "        'baseline_evaluated_subset_hash': 'sha256:1111',",
            "        'candidate_evaluated_subset_hash': 'sha256:1111',",
            "        'baseline_sync_drop_rate': 0.01,",
            "        'candidate_sync_drop_rate': 0.01,",
            "        'ground_truth_reference_type': 'INDEPENDENT_GROUND_TRUTH',",
            "        'claims_independent_ground_truth': True,",
            "        'direct_ranking_claimed': True,",
            "    },",
            "    'benchmark_runtime': {",
            "        'evaluation_id': 'c-app16042024',",
            "        'baseline_epochs': 100,",
            "        'candidate_epochs': 100,",
            "        'baseline_augmentations': ['crop'],",
            "        'candidate_augmentations': ['crop'],",
            "        'baseline_distillation': 'none',",
            "        'candidate_distillation': 'none',",
            "        'baseline_hardware_profile': 'a100-80gb',",
            "        'candidate_hardware_profile': 'a100-80gb',",
            "        'compute_reporting_mode': 'wall_clock_profile',",
            "        'wall_clock_latency_ms': 10.5,",
            "        'throughput_items_per_sec': 300.0,",
            "        'peak_memory_mb': 2048.0,",
            "        'direct_table_ranking_claimed': True,",
            "    },",
            "    'subgroup_confusion': {",
            "        'evaluation_id': 'c-s25123762',",
            "        'subgroup_metrics': {'group_a': {'recall': 0.88}},",
            "        'minority_class_name': 'rare_fault',",
            "        'minority_class_confusion_matrix': {'tp': 20, 'fp': 2, 'tn': 400, 'fn': 3},",
            "    },",
            "}",
            "# 1. Caminho válido: 6 controles da literatura via evaluation_inflation aceitos pelo DriftEnvelope",
            "ok_receipt = audit_metric_comparability_payload({**base_payload, 'evaluation_inflation': valid_inflation})",
            "if not isinstance(ok_receipt, MetricComparabilityVerdict):",
            "    raise SystemExit('MetricComparabilityReceipt nao implementa MetricComparabilityVerdict')",
            "if ok_receipt.passed is not True or ok_receipt.reasons != ():",
            "    raise SystemExit(f'caminho valido falhou: {ok_receipt!r}')",
            "env_ok = DriftEnvelope(comparability_audit_receipt_digest=ok_receipt.receipt_digest)",
            "rec_ok = EvalRunRecord(",
            "    run_id='run-axis4-bridge-ok',",
            "    experiment_name='axis4-bridge',",
            "    commit_sha='a' * 40,",
            "    model_id='arkhe-axis4-v1',",
            "    model_version='v1.0.0',",
            "    dataset_manifest_blake3='9' * 64,",
            "    weights_sha256='7' * 64,",
            "    params={'bridge': 'evaluation_inflation_ssot'},",
            "    metrics={'latency_p99_ms': 40.0, 'embedding_drift_psi': 0.05, 'comparability_audit_passed': 1.0},",
            "    recorded_at=1760300000,",
            "    comparability_audit_receipt_digest=ok_receipt.receipt_digest,",
            ")",
            "v_ok = evaluate_drift_envelope(rec_ok, env_ok, checked_at=1760300010, comparability_verdict=ok_receipt)",
            "if v_ok.passed is not True or v_ok.status is not DriftVerdictStatus.PASS:",
            "    raise SystemExit(f'DriftEnvelope rejeitou recibo valido: {v_ok!r}')",
            "# 2. Violação nos controles da literatura (7718 + 7729) -> falha fechado no recibo e no DriftEnvelope",
            "bad_inflation = {",
            "    **valid_inflation,",
            "    'granularity_holdout': {**valid_inflation['granularity_holdout'], 'candidate_granularity': 'tiles', 'spatial_parity_verified': False},",
            "    'alarm_reliability': {**valid_inflation['alarm_reliability'], 'false_alarms_per_hour': None},",
            "}",
            "bad_receipt = audit_metric_comparability_payload({**base_payload, 'evaluation_inflation': bad_inflation})",
            "if bad_receipt.passed is not False:",
            "    raise SystemExit(f'inflacao Bloco A nao bloqueada: {bad_receipt!r}')",
            "if REASON_7718_GRANULARITY_PARITY_MISSING not in bad_receipt.reasons:",
            "    raise SystemExit(f'motivo 7718 ausente em reasons: {bad_receipt.reasons!r}')",
            "if REASON_7729_MISSING_FALSE_ALARMS_PER_HOUR not in bad_receipt.reasons:",
            "    raise SystemExit(f'motivo 7729 ausente em reasons: {bad_receipt.reasons!r}')",
            "env_bad = DriftEnvelope(comparability_audit_receipt_digest=bad_receipt.receipt_digest)",
            "rec_bad = EvalRunRecord(",
            "    run_id='run-axis4-bridge-fail',",
            "    experiment_name='axis4-bridge',",
            "    commit_sha='a' * 40,",
            "    model_id='arkhe-axis4-v1',",
            "    model_version='v1.0.0',",
            "    dataset_manifest_blake3='9' * 64,",
            "    weights_sha256='7' * 64,",
            "    params={'bridge': 'evaluation_inflation_ssot'},",
            "    metrics={'latency_p99_ms': 40.0, 'embedding_drift_psi': 0.05, 'comparability_audit_passed': 0.0},",
            "    recorded_at=1760300020,",
            "    comparability_audit_receipt_digest=bad_receipt.receipt_digest,",
            ")",
            "v_bad = evaluate_drift_envelope(rec_bad, env_bad, checked_at=1760300030, comparability_verdict=bad_receipt)",
            "if v_bad.passed is not False or v_bad.status is not DriftVerdictStatus.REJECTED_COMPARABILITY_VIOLATION:",
            "    raise SystemExit(f'DriftEnvelope nao bloqueou violacao Bloco A: {v_bad!r}')",
            "if REASON_7718_GRANULARITY_PARITY_MISSING not in v_bad.reasons or REASON_7729_MISSING_FALSE_ALARMS_PER_HOUR not in v_bad.reasons:",
            "    raise SystemExit(f'motivos Bloco A nao propagados ao DriftEnvelope: {v_bad.reasons!r}')",
            "# 3. Schema fechado rejeita chave removida literature_controls",
            "try:",
            "    audit_metric_comparability_payload({**base_payload, 'literature_controls': {}})",
            "except MetricComparabilityError as exc:",
            "    if exc.reason != 'unknown_comparability_payload_fields':",
            "        raise SystemExit(f'motivo inesperado para literature_controls: {exc.reason!r}')",
            "else:",
            "    raise SystemExit('chave removida literature_controls nao foi rejeitada')",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-O", "-c", probe],
        capture_output=True,
        text=True,
        env=os.environ.copy(),
        check=False,
    )
    assert proc.returncode == 0, (
        f"Falha na ponte Eixo 4 Bloco B -> Bloco A sem numpy (-O): {proc.stderr or proc.stdout}"
    )


def test_action_gate_reality_adapter_blocks_hmac_pipe_delimiter_collision() -> None:
    """Consumidor da fronteira ActionGate -> Reality Compiler rejeita forjamento por colisão de delimitador '|'."""
    from datetime import UTC, datetime, timedelta

    from reality_compiler.compiler_engine import (
        ActionGateAuthorization,
        ExecutionMode,
        ModelSpec,
        UnauthorizedPhysicalExecutionError,
    )

    sim = LocalActionGateSimulator()
    client = ActionGateClient(
        model_id=sim.model_id,
        executor=sim.execute,
        action_scope="a|b",
    )
    adapter = ActionGateRealityCompilerAdapter(
        action_gate_client=client,
        signing_secret="consumer-hmac-pipe-secret",
    )
    fixed_now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
    expires_at = (fixed_now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

    legit_sig = adapter.engine.compute_authorization_signature(
        token_id="t1",
        scope="a|b",
        expires_at_utc=expires_at,
        approved_by="action_gate:0x11",
        signing_secret="consumer-hmac-pipe-secret",
    )
    forged_auth = ActionGateAuthorization(
        token_id="t1|a",
        scope="b",
        expires_at_utc=expires_at,
        signature_sha256=legit_sig,
        approved_by="action_gate:0x11",
    )
    spec = ModelSpec(
        model_id="thermal-chamber-v1",
        name="ThermalChamber",
        expression="2.0 * x",
    )
    actuator_calls = 0

    def physical_executor(_spec: object, xs: list[float]) -> list[tuple[float, float]]:
        nonlocal actuator_calls
        actuator_calls += 1
        return [(float(x), float(x) * 2.0) for x in xs]

    with pytest.raises(UnauthorizedPhysicalExecutionError, match="assinatura"):
        adapter.engine.execute(
            spec,
            [1.0],
            ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION,
            authorization=forged_auth,
            required_scope="b",
            now_utc=fixed_now,
            physical_executor=physical_executor,
        )
    assert actuator_calls == 0


def test_action_gate_reality_adapter_rejects_whitespace_padded_scope() -> None:
    """Consumidor (RC-M10/RC-I11): rejeita fail-closed scope ou required_scope com whitespace nas bordas."""
    from datetime import UTC, datetime, timedelta

    from reality_compiler.compiler_engine import (
        ActionGateAuthorization,
        ExecutionEngine,
        UnauthorizedPhysicalExecutionError,
    )

    secret = "consumer-scope-whitespace-secret"
    engine = ExecutionEngine(signing_secret=secret)
    fixed_now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
    expires_at = (fixed_now + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

    # 1. authorization.scope com espaços nas bordas -> rejeitado fail-closed
    padded_scope = "  lab:phys:1  "
    sig_padded = ExecutionEngine.compute_authorization_signature(
        token_id="tok-ws-1",
        scope=padded_scope,
        expires_at_utc=expires_at,
        approved_by="operator-1",
        signing_secret=secret,
    )
    auth_padded = ActionGateAuthorization(
        token_id="tok-ws-1",
        scope=padded_scope,
        expires_at_utc=expires_at,
        signature_sha256=sig_padded,
        approved_by="operator-1",
    )
    with pytest.raises(UnauthorizedPhysicalExecutionError):
        engine.verify_authorization(auth_padded, required_scope="lab:phys:1", now_utc=fixed_now)
    with pytest.raises(UnauthorizedPhysicalExecutionError):
        engine.verify_authorization(auth_padded, required_scope=padded_scope, now_utc=fixed_now)

    # 2. required_scope com espaços nas bordas -> rejeitado fail-closed
    sig_clean = ExecutionEngine.compute_authorization_signature(
        token_id="tok-ws-2",
        scope="lab:phys:1",
        expires_at_utc=expires_at,
        approved_by="operator-1",
        signing_secret=secret,
    )
    auth_clean = ActionGateAuthorization(
        token_id="tok-ws-2",
        scope="lab:phys:1",
        expires_at_utc=expires_at,
        signature_sha256=sig_clean,
        approved_by="operator-1",
    )
    with pytest.raises(UnauthorizedPhysicalExecutionError):
        engine.verify_authorization(auth_clean, required_scope=padded_scope, now_utc=fixed_now)
