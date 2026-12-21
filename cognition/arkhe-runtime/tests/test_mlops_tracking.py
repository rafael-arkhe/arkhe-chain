"""Testes consumidores e fail-closed de `ExperimentTracker` e `MlflowOrLocalTracker`.

Valida:
1. Consumo direto dos digests verificados de `ModelArtifactManifest` (`dataset_manifest_blake3`,
   `weights_sha256` e `manifest_digest`) sem duplicar `PretrainingPromotionGate`;
2. Persistência determinística em ledger local JSONL para CI offline (sem servidor MLflow);
3. Detecção fail-closed de regressões de drift (PSI), latência p99 (absoluta e relativa ao
   baseline), qualidade RAG (`rag_faithfulness`), delta de recusa e custo por requisição;
4. Controles negativos: adulteração do ledger local, aliases mutáveis proibidos, métricas NaN/Inf,
   métricas obrigatórias ausentes, veredito forjado e integração MLflow opt-in com stub injetado.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.mlops_tracking import (
    DriftCheckVerdict,
    DriftEnvelope,
    DriftVerdictStatus,
    EvalRunRecord,
    ExperimentTracker,
    MlflowOrLocalTracker,
    MlopsTrackingError,
)
from arkhe_runtime.model_artifact_manifest import (
    ModelArtifactManifest,
    PretrainingArchitectureMetadata,
    PretrainingScaleTier,
    QatProfileMetadata,
)

COMMIT_SHA = "a" * 40
RECORDED_AT = 1_760_300_000


def _hex64(char: str) -> str:
    return char * 64


def _sample_model_manifest() -> ModelArtifactManifest:
    return ModelArtifactManifest(
        model_id="arkhe-10m-bitllm",
        model_version="v0.1.0-rc1",
        scale_tier=PretrainingScaleTier.TIER_10M.value,
        architecture=PretrainingArchitectureMetadata(
            attention_type="GQA",
            qk_norm=True,
            rope_enabled=True,
            rope_theta=10_000.0,
            d_model=256,
            n_layers=6,
            n_heads=8,
            n_kv_heads=2,
            ffn_hidden_dim=768,
            vocab_size=32_000,
            max_seq_len=2048,
            total_params=10_500_000,
            active_params=10_500_000,
            mup_enabled=True,
        ),
        qat_profile=QatProfileMetadata(
            scheme="1.58-bit/BitLLM",
            weight_bits=1.58,
            quantization_levels=(-1, 0, 1),
            absmean_scaling=True,
            quantized_layer_count=12,
            quantized_params=8_400_000,
            export_digest=_hex64("e"),
        ),
        weights_sha256=_hex64("7"),
        dataset_manifest_blake3=_hex64("9"),
        mup_coordinate_digest=_hex64("2"),
        shard_report_digest=_hex64("3"),
        arch_contract_digest=_hex64("4"),
        seed=42,
    )


class _StubMlflowModule:
    """Stub determinístico de MLflow para testar o caminho opt-in sem servidor externo."""

    def __init__(self) -> None:
        self.tracking_uri: str | None = None
        self.experiment_name: str | None = None
        self.run_names: list[str] = []
        self.logged_params: list[dict[str, Any]] = []
        self.logged_metrics: list[dict[str, float]] = []
        self.logged_tags: list[dict[str, str]] = []

    def set_tracking_uri(self, uri: str) -> None:
        self.tracking_uri = uri

    def set_experiment(self, name: str) -> None:
        self.experiment_name = name

    @contextmanager
    def start_run(self, *, run_name: str):
        self.run_names.append(run_name)
        yield self

    def log_params(self, params: dict[str, Any]) -> None:
        self.logged_params.append(dict(params))

    def log_metrics(self, metrics: dict[str, float]) -> None:
        self.logged_metrics.append(dict(metrics))

    def set_tags(self, tags: dict[str, str]) -> None:
        self.logged_tags.append(dict(tags))


def test_experiment_tracker_logs_eval_metrics_and_blocks_drift_regression(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor canônico: registra `ModelArtifactManifest` e bloqueia regressão de drift/latência."""
    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    manifest = _sample_model_manifest()
    tracker = MlflowOrLocalTracker(tmp_path / "mlops_ledger.jsonl")

    assert isinstance(tracker, ExperimentTracker)
    assert tracker.backend_name == "local_ledger"

    envelope = DriftEnvelope(
        max_latency_p99_ms=95.0,
        max_latency_regression_pct=10.0,
        max_embedding_drift_psi=0.18,
        max_refusal_rate_delta=0.04,
        min_rag_faithfulness=0.85,
        baseline_latency_p99_ms=70.0,
        baseline_refusal_rate=0.06,
    )

    # 1. Execução saudável dentro do envelope -> aprovada (PASS) e registrada no ledger local.
    healthy_record = EvalRunRecord.from_model_manifest(
        run_id="eval-rag-2026-001",
        experiment_name="arkhe-rag-serving-eval",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"top_k": 5, "reranker": "rrf-bm25", "temperature": 0.0},
        metrics={
            "latency_p99_ms": 74.5,
            "embedding_drift_psi": 0.08,
            "rag_faithfulness": 0.91,
            "fail_closed_refusal_rate": 0.07,
        },
        recorded_at=RECORDED_AT,
        artifact_digests={"dvc_benchmark_dataset_blake3": _hex64("d")},
        tags={"suite": "v2-rag-eval"},
    )
    healthy_digest = tracker.log_run(healthy_record)
    assert healthy_digest == healthy_record.compute_record_digest()

    healthy_verdict = tracker.evaluate_drift(
        healthy_record,
        envelope,
        checked_at=RECORDED_AT + 10,
    )
    assert isinstance(healthy_verdict, DriftCheckVerdict)
    assert healthy_verdict.passed is True
    assert healthy_verdict.status is DriftVerdictStatus.PASS
    assert healthy_verdict.reasons == ()
    assert healthy_verdict.record_digest == healthy_digest

    # 2. Execução com regressão de drift PSI e latência p99 acima do envelope -> bloqueio fail-closed.
    drifted_record = EvalRunRecord.from_model_manifest(
        run_id="eval-rag-2026-002-drift",
        experiment_name="arkhe-rag-serving-eval",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"top_k": 5, "reranker": "rrf-bm25", "temperature": 0.0},
        metrics={
            "latency_p99_ms": 112.0,
            "embedding_drift_psi": 0.34,
            "rag_faithfulness": 0.72,
            "fail_closed_refusal_rate": 0.19,
        },
        recorded_at=RECORDED_AT + 20,
    )
    drifted_digest = tracker.log_run(drifted_record)
    drifted_verdict = tracker.evaluate_drift(
        drifted_record,
        envelope,
        checked_at=RECORDED_AT + 30,
    )

    assert drifted_verdict.passed is False
    assert drifted_verdict.status is DriftVerdictStatus.REJECTED_DRIFT_REGRESSION
    assert drifted_verdict.record_digest == drifted_digest
    assert "embedding_drift_psi_exceeds_envelope" in drifted_verdict.reasons
    assert "latency_p99_exceeds_envelope" in drifted_verdict.reasons
    assert "latency_regression_exceeds_envelope" in drifted_verdict.reasons
    assert "rag_faithfulness_below_envelope" in drifted_verdict.reasons
    assert "refusal_rate_delta_exceeds_envelope" in drifted_verdict.reasons

    # 3. Verificação de leitura determinística e vínculo de digests do ModelArtifactManifest.
    persisted = tracker.read_records()
    assert len(persisted) == 2
    assert persisted[0].dataset_manifest_blake3 == manifest.dataset_manifest_blake3
    assert persisted[0].weights_sha256 == manifest.weights_sha256
    assert persisted[0].manifest_digest == manifest.compute_manifest_digest()
    assert persisted[1].run_id == "eval-rag-2026-002-drift"


def test_latency_only_regression_returns_latency_rejection(tmp_path: Path) -> None:
    """Regressão de latência acima da margem relativa bloqueia mesmo abaixo do teto absoluto."""
    manifest = _sample_model_manifest()
    tracker = MlflowOrLocalTracker(tmp_path / "ledger.jsonl")
    envelope = DriftEnvelope(
        max_latency_p99_ms=100.0,
        max_latency_regression_pct=10.0,
        max_embedding_drift_psi=0.20,
        baseline_latency_p99_ms=60.0,
    )
    record = EvalRunRecord.from_model_manifest(
        run_id="eval-latency-reg-001",
        experiment_name="serving-slo",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"batch_size": 8},
        metrics={"latency_p99_ms": 72.0, "embedding_drift_psi": 0.05},
        recorded_at=RECORDED_AT,
    )
    verdict = tracker.evaluate_drift(record, envelope, checked_at=RECORDED_AT + 5)
    assert verdict.passed is False
    assert verdict.status is DriftVerdictStatus.REJECTED_LATENCY_REGRESSION
    assert verdict.reasons == ("latency_regression_exceeds_envelope",)


def test_missing_required_metrics_rejected_fail_closed(tmp_path: Path) -> None:
    """Métricas obrigatórias ausentes (`latency_p99_ms` ou `embedding_drift_psi`) falham fechadas."""
    manifest = _sample_model_manifest()
    tracker = MlflowOrLocalTracker(tmp_path / "ledger.jsonl")
    record = EvalRunRecord.from_model_manifest(
        run_id="eval-missing-metrics",
        experiment_name="serving-slo",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"mode": "smoke"},
        metrics={"rag_faithfulness": 0.95},
        recorded_at=RECORDED_AT,
    )
    verdict = tracker.evaluate_drift(record, DriftEnvelope(), checked_at=RECORDED_AT + 5)
    assert verdict.passed is False
    assert verdict.status is DriftVerdictStatus.REJECTED_INVALID_RECORD
    assert "missing_latency_p99_ms" in verdict.reasons
    assert "missing_embedding_drift_psi" in verdict.reasons


def test_mlflow_opt_in_logs_params_metrics_and_tags_alongside_local_ledger(tmp_path: Path) -> None:
    """Quando `tracking_uri` e `mlflow_module` estão presentes, registra no MLflow e no ledger."""
    manifest = _sample_model_manifest()
    stub_mlflow = _StubMlflowModule()
    tracker = MlflowOrLocalTracker(
        tmp_path,
        tracking_uri="http://127.0.0.1:5000",
        mlflow_module=stub_mlflow,
    )
    assert tracker.backend_name == "mlflow+local"

    record = EvalRunRecord.from_model_manifest(
        run_id="eval-mlflow-optin-001",
        experiment_name="arkhe-mlflow-eval",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"quantization": "1.58-bit"},
        metrics={"latency_p99_ms": 42.5, "embedding_drift_psi": 0.03},
        recorded_at=RECORDED_AT,
    )
    digest = tracker.log_run(record)

    assert stub_mlflow.tracking_uri == "http://127.0.0.1:5000"
    assert stub_mlflow.experiment_name == "arkhe-mlflow-eval"
    assert stub_mlflow.run_names == ["eval-mlflow-optin-001"]
    assert (
        stub_mlflow.logged_params[0]["dataset_manifest_blake3"] == manifest.dataset_manifest_blake3
    )
    assert stub_mlflow.logged_params[0]["weights_sha256"] == manifest.weights_sha256
    assert stub_mlflow.logged_params[0]["record_digest"] == digest
    assert stub_mlflow.logged_metrics[0]["latency_p99_ms"] == 42.5
    assert stub_mlflow.logged_tags[0]["arkhe.manifest_digest"] == manifest.compute_manifest_digest()
    assert len(tracker.read_records()) == 1


def test_ledger_tampering_is_detected_fail_closed(tmp_path: Path) -> None:
    """Adulteração de qualquer campo no ledger JSONL local falha em `read_records()`."""
    manifest = _sample_model_manifest()
    ledger_file = tmp_path / "tamper_ledger.jsonl"
    tracker = MlflowOrLocalTracker(ledger_file)
    record = EvalRunRecord.from_model_manifest(
        run_id="eval-tamper-001",
        experiment_name="arkhe-integrity",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"seed": 42},
        metrics={"latency_p99_ms": 50.0, "embedding_drift_psi": 0.04},
        recorded_at=RECORDED_AT,
    )
    tracker.log_run(record)

    payload = json.loads(ledger_file.read_text(encoding="utf-8").strip())
    payload["record"]["metrics"]["latency_p99_ms"] = 10.0
    ledger_file.write_text(json.dumps(payload) + "\n", encoding="utf-8")

    with pytest.raises(MlopsTrackingError) as exc_info:
        tracker.read_records()
    assert exc_info.value.reason == "ledger_integrity_mismatch"


def test_rejects_mutable_aliases_non_finite_metrics_and_forged_verdicts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rejeita aliases mutáveis, métricas NaN/Inf, veredito forjado e MLflow exigido ausente."""
    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    with pytest.raises(MlopsTrackingError) as exc_uri:
        MlflowOrLocalTracker(tmp_path / "l.jsonl", require_mlflow=True)
    assert exc_uri.value.reason == "mlflow_tracking_uri_missing"

    bad_alias_record = EvalRunRecord(
        run_id="eval-bad-alias",
        experiment_name="arkhe-eval",
        commit_sha=COMMIT_SHA,
        model_id="arkhe-10m",
        model_version="latest",
        dataset_manifest_blake3=_hex64("9"),
        weights_sha256=_hex64("7"),
        params={},
        metrics={"latency_p99_ms": 40.0},
        recorded_at=RECORDED_AT,
    )
    with pytest.raises(MlopsTrackingError) as exc_alias:
        bad_alias_record.to_canonical_dict()
    assert exc_alias.value.reason == "mutable_alias_forbidden_model_version"

    nan_record = EvalRunRecord(
        run_id="eval-nan",
        experiment_name="arkhe-eval",
        commit_sha=COMMIT_SHA,
        model_id="arkhe-10m",
        model_version="v1.0.0",
        dataset_manifest_blake3=_hex64("9"),
        weights_sha256=_hex64("7"),
        params={},
        metrics={"latency_p99_ms": float("nan")},
        recorded_at=RECORDED_AT,
    )
    with pytest.raises(MlopsTrackingError) as exc_nan:
        nan_record.to_canonical_dict()
    assert exc_nan.value.reason == "non_finite_metrics.latency_p99_ms"

    forged_verdict = DriftCheckVerdict(
        run_id="eval-forged",
        record_digest=_hex64("a"),
        passed=True,
        status=DriftVerdictStatus.PASS,
        reasons=("embedding_drift_psi_exceeds_envelope",),
        observed_metrics={"latency_p99_ms": 50.0},
        envelope_digest=_hex64("b"),
        checked_at=RECORDED_AT,
    )
    with pytest.raises(MlopsTrackingError) as exc_forged:
        forged_verdict.verify_fail_closed()
    assert exc_forged.value.reason == "inconsistent_passing_verdict"
