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

import ast
import hashlib
import importlib.util
import json
import re
import sys
import threading
import urllib.parse
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.mlops_tracking import (
    MLFLOW_TAG_SCHEMA_VERSION,
    REQUIRED_MLFLOW_TAG_KEYS,
    DriftCheckVerdict,
    DriftEnvelope,
    DriftVerdictStatus,
    EvalRunRecord,
    ExperimentTracker,
    MlflowHttpTracker,
    MlflowOrLocalTracker,
    MlflowRestTracker,
    MlflowTagSchema,
    MlflowTrackingError,
    MlopsConfigError,
    MlopsTrackingError,
    build_tracking_client_for_repo,
    compute_dvc_manifest_sha256,
    load_dvc_remote_config,
)
from arkhe_runtime.model_artifact_manifest import (
    HarnessArtifactBlock,
    ModelArtifactManifest,
    PretrainingArchitectureMetadata,
    PretrainingScaleTier,
    QatProfileMetadata,
    sign_model_artifact_manifest,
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
        tokenizer_digest=_hex64("5"),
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


# ---------------------------------------------------------------------------
# Testes de integração do stack MLflow HTTP Server + MinIO + DVC S3 remote
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[3]
DVC_CONFIG_PATH = REPO_ROOT / ".dvc" / "config"
MLOPS_COMPOSE_PATH = REPO_ROOT / "ops" / "mlops" / "docker-compose.yml"
ROOT_DOCKER_COMPOSE_PATH = REPO_ROOT / "docker-compose.yml"
QUADRATIC_AGI_MLOPS_PATH = (
    REPO_ROOT / "python" / "packages" / "quadratic-agi" / "src" / "quadratic_agi" / "mlops.py"
)


def _load_quadratic_agi_reporter_cls() -> type[Any]:
    try:
        from quadratic_agi.mlops import QuadraticAgiMlflowReporter

        return QuadraticAgiMlflowReporter
    except ModuleNotFoundError:
        spec = importlib.util.spec_from_file_location(
            "quadratic_agi_mlops_standalone", QUADRATIC_AGI_MLOPS_PATH
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module.QuadraticAgiMlflowReporter


QuadraticAgiMlflowReporter = _load_quadratic_agi_reporter_cls()


class _InMemoryMlflowServer:
    """Servidor HTTP local que implementa o subconjunto da API REST MLflow 2.0."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._exp_seq = 0
        self._run_seq = 0
        self.experiments_by_name: dict[str, dict[str, Any]] = {}
        self.runs: dict[str, dict[str, Any]] = {}
        self.fail_next_request = False
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._httpd.server_address
        return f"http://{host}:{port}"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5.0)

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        state = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(status_code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def _read_json(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                return json.loads(raw.decode("utf-8"))

            def do_GET(self) -> None:  # noqa: N802
                if state.fail_next_request:
                    state.fail_next_request = False
                    self._send_json(500, {"error_code": "INTERNAL_ERROR", "message": "injected"})
                    return

                parsed = urllib.parse.urlparse(self.path)
                query = urllib.parse.parse_qs(parsed.query)

                if parsed.path == "/health":
                    body = b"OK"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parsed.path == "/api/2.0/mlflow/experiments/get-by-name":
                    exp_name = query.get("experiment_name", [""])[0]
                    with state._lock:
                        exp = state.experiments_by_name.get(exp_name)
                    if exp is None:
                        self._send_json(
                            404,
                            {"error_code": "RESOURCE_DOES_NOT_EXIST", "message": exp_name},
                        )
                        return
                    self._send_json(200, {"experiment": exp})
                    return

                if parsed.path == "/api/2.0/mlflow/runs/get":
                    run_id = query.get("run_id", [""])[0]
                    with state._lock:
                        run = state.runs.get(run_id)
                    if run is None:
                        self._send_json(
                            404,
                            {"error_code": "RESOURCE_DOES_NOT_EXIST", "message": run_id},
                        )
                        return
                    self._send_json(200, {"run": run})
                    return

                self._send_json(404, {"error_code": "ENDPOINT_NOT_FOUND", "path": parsed.path})

            def do_POST(self) -> None:  # noqa: N802
                if state.fail_next_request:
                    state.fail_next_request = False
                    self._send_json(500, {"error_code": "INTERNAL_ERROR", "message": "injected"})
                    return

                parsed = urllib.parse.urlparse(self.path)
                payload = self._read_json()

                if parsed.path == "/api/2.0/mlflow/experiments/create":
                    name = str(payload["name"])
                    with state._lock:
                        state._exp_seq += 1
                        exp_id = str(state._exp_seq)
                        state.experiments_by_name[name] = {
                            "experiment_id": exp_id,
                            "name": name,
                            "lifecycle_stage": "active",
                        }
                    self._send_json(200, {"experiment_id": exp_id})
                    return

                if parsed.path == "/api/2.0/mlflow/runs/create":
                    with state._lock:
                        state._run_seq += 1
                        run_id = f"run-{state._run_seq:04d}"
                        run_obj = {
                            "info": {
                                "run_id": run_id,
                                "experiment_id": str(payload["experiment_id"]),
                                "run_name": str(payload.get("run_name", "")),
                                "status": "RUNNING",
                                "start_time": int(payload.get("start_time", 0)),
                            },
                            "data": {
                                "params": [],
                                "metrics": [],
                                "tags": list(payload.get("tags", [])),
                            },
                        }
                        state.runs[run_id] = run_obj
                    self._send_json(200, {"run": run_obj})
                    return

                if parsed.path == "/api/2.0/mlflow/runs/log-batch":
                    run_id = str(payload["run_id"])
                    with state._lock:
                        run = state.runs.get(run_id)
                        if run is None:
                            self._send_json(
                                404, {"error_code": "RESOURCE_DOES_NOT_EXIST", "message": run_id}
                            )
                            return
                        run["data"]["params"].extend(payload.get("params", []))
                        run["data"]["metrics"].extend(payload.get("metrics", []))
                        run["data"]["tags"].extend(payload.get("tags", []))
                    self._send_json(200, {})
                    return

                if parsed.path == "/api/2.0/mlflow/runs/update":
                    run_id = str(payload["run_id"])
                    with state._lock:
                        run = state.runs.get(run_id)
                        if run is None:
                            self._send_json(
                                404, {"error_code": "RESOURCE_DOES_NOT_EXIST", "message": run_id}
                            )
                            return
                        run["info"]["status"] = str(payload.get("status", "FINISHED"))
                        run["info"]["end_time"] = int(payload.get("end_time", 0))
                    self._send_json(200, {"run_info": run["info"]})
                    return

                self._send_json(404, {"error_code": "ENDPOINT_NOT_FOUND", "path": parsed.path})

        return Handler


def _extract_compose_service_block(compose_text: str, service_name: str) -> str:
    pattern = rf"(?ms)^  {re.escape(service_name)}:\r?\n(.*?)(?=^  [A-Za-z0-9_-]+:\r?\n|^[A-Za-z0-9_-]+:\r?\n|\Z)"
    match = re.search(pattern, compose_text)
    assert match is not None, f"Serviço '{service_name}' ausente em ops/mlops/docker-compose.yml"
    return match.group(1)


def test_mlflow_server_roundtrip_and_dvc_manifest_hash() -> None:
    """Valida `.dvc/config`, perfil `mlops` no compose e roundtrip HTTP MLflow (arkhe-chain + quadratic-agi)."""
    # 1. Validar .dvc/config canônico do repositório
    remote_cfg = load_dvc_remote_config(DVC_CONFIG_PATH)
    assert remote_cfg.remote_name == "local-minio"
    assert remote_cfg.url == "s3://arkhe-mlops/dvc"
    assert remote_cfg.endpoint_url == "http://127.0.0.1:9000"

    # 2. Validar determinismo e sensibilidade a adulteração do manifesto DVC
    sample_artifacts = {
        "cognition/benchmarks/v1/suite.jsonl": hashlib.sha256(b"v1-suite").hexdigest(),
        "cognition/benchmarks/v2/suite.jsonl": hashlib.sha256(b"v2-suite").hexdigest(),
    }
    manifest_hash_a = compute_dvc_manifest_sha256(DVC_CONFIG_PATH, sample_artifacts)
    manifest_hash_b = compute_dvc_manifest_sha256(DVC_CONFIG_PATH, sample_artifacts)
    assert manifest_hash_a == manifest_hash_b
    assert len(manifest_hash_a) == 64

    tampered_artifacts = dict(sample_artifacts)
    tampered_artifacts["cognition/benchmarks/v2/suite.jsonl"] = hashlib.sha256(
        b"v2-suite-tampered"
    ).hexdigest()
    assert compute_dvc_manifest_sha256(DVC_CONFIG_PATH, tampered_artifacts) != manifest_hash_a

    # 3. Validar serviços `minio` e `mlflow` isolados em ops/mlops/docker-compose.yml
    assert MLOPS_COMPOSE_PATH.is_file(), "Manifesto dedicado ops/mlops/docker-compose.yml ausente"
    compose_text = MLOPS_COMPOSE_PATH.read_text(encoding="utf-8")
    minio_block = _extract_compose_service_block(compose_text, "minio")
    mlflow_block = _extract_compose_service_block(compose_text, "mlflow")

    for svc_name, block in (("minio", minio_block), ("mlflow", mlflow_block)):
        assert 'profiles: ["mlops"]' in block, f"Serviço '{svc_name}' deve declarar profile mlops"
        assert "healthcheck:" in block, f"Serviço '{svc_name}' deve declarar healthcheck"
        assert 'security_opt: ["no-new-privileges:true"]' in block, (
            f"Serviço '{svc_name}' deve declarar security_opt no-new-privileges:true"
        )
        assert "ARKHE_MINIO_ROOT_PASSWORD:?" in block, (
            f"Serviço '{svc_name}' deve exigir ARKHE_MINIO_ROOT_PASSWORD em modo fail-closed"
        )
        assert ":latest" not in block, f"Serviço '{svc_name}' não pode usar tag mutável :latest"

    assert "MLFLOW_S3_ENDPOINT_URL: http://minio:9000" in mlflow_block
    assert "minio-data:" in compose_text
    assert "mlflow-data:" in compose_text

    root_compose_text = ROOT_DOCKER_COMPOSE_PATH.read_text(encoding="utf-8")
    assert "ARKHE_MINIO_ROOT_PASSWORD" not in root_compose_text
    assert "\n  minio:\n" not in root_compose_text
    assert "\n  mlflow:\n" not in root_compose_text

    # 4. Roundtrip HTTP real na API REST MLflow 2.0 para `arkhe-chain` e `quadratic-agi`
    server = _InMemoryMlflowServer()
    server.start()
    try:
        commit_sha = "a" * 40
        tracker = build_tracking_client_for_repo("arkhe-chain", tracking_uri=server.base_url)
        assert isinstance(tracker, MlflowRestTracker)
        assert tracker.check_health() is True

        exp_id = tracker.ensure_experiment("arkhe-chain-cognitive-eval")
        # Idempotência de ensure_experiment
        assert tracker.ensure_experiment("arkhe-chain-cognitive-eval") == exp_id

        chain_tags = MlflowTagSchema(
            repo="arkhe-chain",
            git_commit=commit_sha,
            dvc_manifest_sha256=manifest_hash_a,
            dvc_remote=remote_cfg.remote_name,
            dvc_bucket_url=remote_cfg.url,
            eval_gate_status="independent_pass",
            model_id="arkhe-10m-bitllm",
            model_version="v0.1.0",
        )
        assert chain_tags.can_promote_to_registry() is True

        run_id = tracker.start_run(exp_id, run_name="arkhe-chain-roundtrip", tags=chain_tags)
        tracker.log_batch(
            run_id,
            params={"learning_rate": "0.0003", "seed": "42"},
            metrics={"brier_score": 0.08, "fail_closed_refusal_rate": 1.0},
            step=1,
        )
        tracker.end_run(run_id, status="FINISHED")

        persisted_run = tracker.get_run(run_id)
        assert persisted_run["info"]["status"] == "FINISHED"
        persisted_tags = {item["key"]: item["value"] for item in persisted_run["data"]["tags"]}
        for required_key in REQUIRED_MLFLOW_TAG_KEYS:
            assert required_key in persisted_tags
        assert persisted_tags["arkhe.schema_version"] == MLFLOW_TAG_SCHEMA_VERSION
        assert persisted_tags["arkhe.repo"] == "arkhe-chain"
        assert persisted_tags["arkhe.dvc_manifest_sha256"] == manifest_hash_a
        assert persisted_tags["arkhe.dvc_bucket_url"] == "s3://arkhe-mlops/dvc"

        # Acoplamento do pacote `quadratic-agi` ao mesmo servidor MLflow HTTP
        qagi_reporter = QuadraticAgiMlflowReporter(tracking_uri=server.base_url)
        qagi_record = qagi_reporter.log_audit_run(
            run_name="quadratic-agi-k3-k4",
            git_commit=commit_sha,
            dvc_config_path=DVC_CONFIG_PATH,
            k_values=[3, 4],
            metrics={"solutions_found": 12.0, "elapsed_seconds": 0.42},
            tracked_artifacts=sample_artifacts,
            eval_gate_status="independent_pass",
        )
        assert qagi_record.dvc_manifest_sha256 == manifest_hash_a

        qagi_run = tracker.get_run(qagi_record.run_id)
        qagi_tags = {item["key"]: item["value"] for item in qagi_run["data"]["tags"]}
        qagi_params = {item["key"]: item["value"] for item in qagi_run["data"]["params"]}
        assert qagi_run["info"]["status"] == "FINISHED"
        assert qagi_tags["arkhe.repo"] == "quadratic-agi"
        assert qagi_tags["arkhe.dvc_manifest_sha256"] == manifest_hash_a
        assert qagi_params["k_values"] == "3,4"
    finally:
        server.stop()


def test_dvc_config_rejects_plaintext_credentials(tmp_path: Path) -> None:
    """Rejeita fail-closed qualquer `.dvc/config` contendo credenciais S3 em texto claro."""
    bad_cfg = tmp_path / "config"
    bad_cfg.write_text(
        "[core]\n    remote = local-minio\n['remote \"local-minio\"']\n"
        "    url = s3://arkhe-mlops/dvc\n"
        "    endpointurl = http://127.0.0.1:9000\n"
        "    secret_access_key = segredo-inseguro\n",
        encoding="utf-8",
    )
    with pytest.raises(MlopsConfigError, match="Credencial proibida"):
        load_dvc_remote_config(bad_cfg)


def test_mlflow_tag_schema_fail_closed_and_promotion_gate() -> None:
    """Garante validação fail-closed das tags e bloqueio de promoção sem avaliação independente."""
    valid_hash = hashlib.sha256(b"manifest").hexdigest()
    pending_schema = MlflowTagSchema(
        repo="arkhe-chain",
        git_commit="b" * 40,
        dvc_manifest_sha256=valid_hash,
        dvc_remote="local-minio",
        dvc_bucket_url="s3://arkhe-mlops/dvc",
        eval_gate_status="pending",
    )
    assert pending_schema.can_promote_to_registry() is False

    with pytest.raises(MlopsConfigError, match="digest nulo"):
        MlflowTagSchema(
            repo="arkhe-chain",
            git_commit="b" * 40,
            dvc_manifest_sha256="0" * 64,
            dvc_remote="local-minio",
            dvc_bucket_url="s3://arkhe-mlops/dvc",
        )

    with pytest.raises(MlopsConfigError, match="portão de avaliação inválido"):
        MlflowTagSchema(
            repo="arkhe-chain",
            git_commit="b" * 40,
            dvc_manifest_sha256=valid_hash,
            dvc_remote="local-minio",
            dvc_bucket_url="s3://arkhe-mlops/dvc",
            eval_gate_status="train_loss_only",
        )


def test_mlflow_http_tracker_fail_closed_on_server_error() -> None:
    """Falha de forma fechada (`MlflowTrackingError`) quando o servidor MLflow retorna HTTP 500."""
    server = _InMemoryMlflowServer()
    server.start()
    try:
        tracker = MlflowHttpTracker(tracking_uri=server.base_url)
        server.fail_next_request = True
        with pytest.raises(MlflowTrackingError, match="HTTP 500"):
            tracker.ensure_experiment("arkhe-error-case")
    finally:
        server.stop()


def test_eval_runner_logs_record_and_enforces_drift_envelope(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório: falha se `eval_runner` deixar de acoplar `MlflowOrLocalTracker` / `evaluate_drift_envelope`."""
    from arkhe_runtime.eval_receipt import generate_evaluator_keypair
    from arkhe_runtime.eval_runner import evaluate_checkpoints_and_sign

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    priv_hex, _ = generate_evaluator_keypair()

    parent_ckpt = {"weights": [1.0, -2.0, 0.5, 0.25]}
    healthy_ckpt = {"weights": [1.02, -2.0, 0.5, 0.25]}
    degraded_ckpt = {"weights": [2.8, -0.2, -0.5, 1.25]}
    heldout_suite = {
        "suite_id": "heldout-mlops-consumer-v1",
        "probes": [
            {"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0},
            {"input": [0.0, 1.0, 0.0, 0.0], "target": -2.0},
            {"input": [0.0, 0.0, 1.0, 0.0], "target": 0.5},
            {"input": [0.0, 0.0, 0.0, 1.0], "target": 0.25},
        ],
    }

    ledger_path = tmp_path / "eval_runner_ledger.jsonl"
    tracker = MlflowOrLocalTracker(ledger_path)
    envelope = DriftEnvelope(
        max_latency_p99_ms=100.0,
        max_embedding_drift_psi=0.20,
    )

    # 1. Caminho saudável: registra EvalRunRecord + DriftCheckVerdict(PASS) e retorna recibo assinado.
    receipt = evaluate_checkpoints_and_sign(
        parent_checkpoint=parent_ckpt,
        candidate_checkpoint=healthy_ckpt,
        heldout_suite=heldout_suite,
        private_key_hex=priv_hex,
        receipt_id="eval-runner-healthy-001",
        issued_at=RECORDED_AT,
        tracker=tracker,
        drift_envelope=envelope,
        experiment_name="arkhe-eval-runner-consumer",
        commit_sha=COMMIT_SHA,
        model_id="arkhe-10m-bitllm",
        model_version="v0.2.0",
        latency_p99_ms=25.0,
        embedding_drift_psi=0.05,
    )
    records = tracker.read_records()
    assert len(records) == 1
    assert records[0].run_id == "eval-runner-healthy-001"
    assert records[0].weights_sha256 == receipt.checkpoint_digest
    assert records[0].dataset_manifest_blake3 == receipt.benchmark_suite_digest
    assert records[0].metrics["latency_p99_ms"] == 25.0
    assert records[0].metrics["embedding_drift_psi"] == 0.05

    # 2. Regressão de drift / latência acima do envelope -> falha fechada (MlopsTrackingError) e persiste auditoria.
    with pytest.raises(MlopsTrackingError) as exc_info:
        evaluate_checkpoints_and_sign(
            parent_checkpoint=parent_ckpt,
            candidate_checkpoint=degraded_ckpt,
            heldout_suite=heldout_suite,
            private_key_hex=priv_hex,
            receipt_id="eval-runner-drifted-002",
            issued_at=RECORDED_AT + 10,
            tracker=tracker,
            drift_envelope=envelope,
            experiment_name="arkhe-eval-runner-consumer",
            commit_sha=COMMIT_SHA,
            model_id="arkhe-10m-bitllm",
            model_version="v0.2.1",
            latency_p99_ms=145.0,
            embedding_drift_psi=0.45,
        )
    assert exc_info.value.reason == DriftVerdictStatus.REJECTED_DRIFT_REGRESSION.value
    assert len(tracker.read_records()) == 2

    ledger_entries = [
        json.loads(line)
        for line in ledger_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    verdict_entries = [e for e in ledger_entries if e.get("entry_kind") == "drift_verdict"]
    assert len(verdict_entries) == 2
    assert verdict_entries[0]["verdict"]["passed"] is True
    assert verdict_entries[1]["verdict"]["passed"] is False
    assert (
        verdict_entries[1]["verdict"]["status"]
        == DriftVerdictStatus.REJECTED_DRIFT_REGRESSION.value
    )

    # 3. Contrato dvc.yaml vinculado a .dvc/config e aos corpora dourados do repositório.
    dvc_yaml_path = REPO_ROOT / "dvc.yaml"
    assert dvc_yaml_path.is_file(), "dvc.yaml ausente na raiz de arkhe-chain"
    dvc_yaml_text = dvc_yaml_path.read_text(encoding="utf-8")
    assert ".dvc/config" in dvc_yaml_text
    assert "tests/evaluation/live-retrieval-local-corpus-v1.json" in dvc_yaml_text
    assert "apps/arkhe-ask/tests/fixtures/" in dvc_yaml_text


def test_eval_run_rejects_unpinned_or_tampered_harness_digest(tmp_path: Path) -> None:
    """Teste consumidor obrigatório: exige `HarnessArtifactBlock` pinado e bloqueia adulteração."""
    base_manifest = _sample_model_manifest()

    # 1. Manifesto sem HarnessArtifactBlock com require_harness=True deve falhar fechado.
    with pytest.raises(MlopsTrackingError) as exc_unpinned:
        EvalRunRecord.from_model_manifest(
            run_id="eval-harness-unpinned-001",
            experiment_name="arkhe-harness-eval",
            commit_sha=COMMIT_SHA,
            manifest=base_manifest,
            params={"suite": "harness"},
            metrics={"latency_p99_ms": 45.0, "embedding_drift_psi": 0.04},
            recorded_at=RECORDED_AT,
            require_harness=True,
        )
    assert exc_unpinned.value.reason == "unpinned_harness_artifact"

    # 2. Harness com digest nulo (all-zeros) ou malformado deve falhar fechado.
    zero_harness_manifest = replace(
        base_manifest,
        harness=HarnessArtifactBlock(
            prompt_bundle_sha256="0" * 64,
            skills_digest_sha256=_hex64("b"),
            tool_policy_sha256=_hex64("c"),
        ),
    )
    with pytest.raises(MlopsTrackingError) as exc_zero:
        EvalRunRecord.from_model_manifest(
            run_id="eval-harness-zero-001",
            experiment_name="arkhe-harness-eval",
            commit_sha=COMMIT_SHA,
            manifest=zero_harness_manifest,
            params={"suite": "harness"},
            metrics={"latency_p99_ms": 45.0, "embedding_drift_psi": 0.04},
            recorded_at=RECORDED_AT,
            require_harness=True,
        )
    assert exc_zero.value.reason == "zero_prompt_bundle_sha256"

    # 3. Manifesto assinado com HarnessArtifactBlock válido propaga digests para EvalRunRecord,
    #    ledger local e MlflowTagSchema.
    valid_harness = HarnessArtifactBlock(
        prompt_bundle_sha256=_hex64("1"),
        skills_digest_sha256=_hex64("2"),
        tool_policy_sha256=_hex64("3"),
    )
    expected_harness_digest = valid_harness.compute_harness_digest()
    signed_manifest = sign_model_artifact_manifest(
        replace(base_manifest, harness=valid_harness),
        private_key_hex=_hex64("5"),
        signer_id="arkhe-release-signer-01",
        signed_at=RECORDED_AT,
    )

    record = EvalRunRecord.from_model_manifest(
        run_id="eval-harness-pinned-001",
        experiment_name="arkhe-harness-eval",
        commit_sha=COMMIT_SHA,
        manifest=signed_manifest,
        params={"suite": "harness"},
        metrics={"latency_p99_ms": 42.0, "embedding_drift_psi": 0.03},
        recorded_at=RECORDED_AT,
        require_harness=True,
        expected_harness_digest=expected_harness_digest,
    )
    assert record.harness_digest_sha256 == expected_harness_digest
    assert record.artifact_digests["harness_digest_sha256"] == expected_harness_digest
    assert record.artifact_digests["prompt_bundle_sha256"] == valid_harness.prompt_bundle_sha256
    assert record.artifact_digests["skills_digest_sha256"] == valid_harness.skills_digest_sha256
    assert record.artifact_digests["tool_policy_sha256"] == valid_harness.tool_policy_sha256
    assert record.tags["arkhe.harness_digest_sha256"] == expected_harness_digest

    tracker = MlflowOrLocalTracker(tmp_path / "harness_ledger.jsonl")
    tracker.log_run(record)
    persisted = tracker.read_records()
    assert len(persisted) == 1
    assert persisted[0].harness_digest_sha256 == expected_harness_digest

    tag_schema = MlflowTagSchema(
        repo="arkhe-chain",
        git_commit=COMMIT_SHA,
        dvc_manifest_sha256=_hex64("d"),
        dvc_remote="local-minio",
        dvc_bucket_url="s3://arkhe-mlops/dvc",
        eval_gate_status="independent_pass",
        harness_digest_sha256=expected_harness_digest,
        prompt_bundle_sha256=valid_harness.prompt_bundle_sha256,
        skills_digest_sha256=valid_harness.skills_digest_sha256,
        tool_policy_sha256=valid_harness.tool_policy_sha256,
    )
    mlflow_tags = tag_schema.to_mlflow_tags()
    assert mlflow_tags["arkhe.harness_digest_sha256"] == expected_harness_digest
    assert mlflow_tags["arkhe.prompt_bundle_sha256"] == valid_harness.prompt_bundle_sha256
    assert mlflow_tags["arkhe.skills_digest_sha256"] == valid_harness.skills_digest_sha256
    assert mlflow_tags["arkhe.tool_policy_sha256"] == valid_harness.tool_policy_sha256

    # 4. Adulteração do HarnessArtifactBlock em manifesto assinado sem re-assinatura falha fechado.
    tampered_harness = replace(valid_harness, tool_policy_sha256=_hex64("f"))
    tampered_signed_manifest = replace(signed_manifest, harness=tampered_harness)
    with pytest.raises(MlopsTrackingError) as exc_tampered_signed:
        EvalRunRecord.from_model_manifest(
            run_id="eval-harness-tampered-signed",
            experiment_name="arkhe-harness-eval",
            commit_sha=COMMIT_SHA,
            manifest=tampered_signed_manifest,
            params={"suite": "harness"},
            metrics={"latency_p99_ms": 42.0, "embedding_drift_psi": 0.03},
            recorded_at=RECORDED_AT,
            require_harness=True,
        )
    assert exc_tampered_signed.value.reason == "tampered_manifest_harness_digest"

    # 5. Divergência de `expected_harness_digest` ou de `artifact_digests["tool_policy_sha256"]` falha fechado.
    with pytest.raises(MlopsTrackingError) as exc_tampered_expected:
        EvalRunRecord.from_model_manifest(
            run_id="eval-harness-tampered-expected",
            experiment_name="arkhe-harness-eval",
            commit_sha=COMMIT_SHA,
            manifest=signed_manifest,
            params={"suite": "harness"},
            metrics={"latency_p99_ms": 42.0, "embedding_drift_psi": 0.03},
            recorded_at=RECORDED_AT,
            require_harness=True,
            expected_harness_digest=_hex64("e"),
        )
    assert exc_tampered_expected.value.reason == "tampered_harness_digest"

    with pytest.raises(MlopsTrackingError) as exc_tampered_artifact:
        EvalRunRecord.from_model_manifest(
            run_id="eval-harness-tampered-artifact",
            experiment_name="arkhe-harness-eval",
            commit_sha=COMMIT_SHA,
            manifest=signed_manifest,
            params={"suite": "harness"},
            metrics={"latency_p99_ms": 42.0, "embedding_drift_psi": 0.03},
            recorded_at=RECORDED_AT,
            artifact_digests={"tool_policy_sha256": _hex64("e")},
            require_harness=True,
        )
    assert exc_tampered_artifact.value.reason == "tampered_harness_digest"

    # 6. `MlflowTagSchema` rejeita `harness_digest_sha256` divergente dos 3 digests componentes.
    with pytest.raises(MlopsConfigError, match="harness_digest_sha256 diverge"):
        MlflowTagSchema(
            repo="arkhe-chain",
            git_commit=COMMIT_SHA,
            dvc_manifest_sha256=_hex64("d"),
            dvc_remote="local-minio",
            dvc_bucket_url="s3://arkhe-mlops/dvc",
            harness_digest_sha256=_hex64("e"),
            prompt_bundle_sha256=valid_harness.prompt_bundle_sha256,
            skills_digest_sha256=valid_harness.skills_digest_sha256,
            tool_policy_sha256=valid_harness.tool_policy_sha256,
        )


def test_cli_wrapper_ingests_eval_receipt_and_fails_on_drift(
    tmp_path: Path,
) -> None:
    """Teste consumidor obrigatório: valida `dvc.yaml`, ingestão via CLI e bloqueio fail-closed em drift."""
    import os
    import subprocess

    from arkhe_runtime.eval_receipt import generate_evaluator_keypair
    from arkhe_runtime.eval_runner import evaluate_checkpoints_and_sign

    dvc_pipeline_path = REPO_ROOT / "dvc.yaml"
    cli_script_path = REPO_ROOT / "scripts" / "record_mlops_eval.py"
    assert dvc_pipeline_path.is_file(), "Pipeline dvc.yaml ausente na raiz do repositório"
    assert cli_script_path.is_file(), "Wrapper CLI scripts/record_mlops_eval.py ausente"

    dvc_text = dvc_pipeline_path.read_text(encoding="utf-8")
    assert "record_mlops_eval:" in dvc_text
    assert "scripts/record_mlops_eval.py" in dvc_text
    assert "--receipt" in dvc_text
    assert "--envelope" in dvc_text
    assert "--ledger" in dvc_text

    try:
        import yaml

        dvc_parsed = yaml.safe_load(dvc_text)
        stage = dvc_parsed["stages"]["record_mlops_eval"]
        assert "scripts/record_mlops_eval.py" in stage["cmd"]
        assert "scripts/record_mlops_eval.py" in stage["deps"]
        assert "cognition/arkhe-runtime/arkhe_runtime/mlops_tracking.py" in stage["deps"]
        assert ".dvc/config" in stage["deps"]
    except ModuleNotFoundError:
        pass

    # Gera um EvaluationReceipt real e assinado via eval_runner.
    eval_priv_hex, eval_pub_hex = generate_evaluator_keypair()
    receipt = evaluate_checkpoints_and_sign(
        parent_checkpoint={"weights": [1.0, -2.0, 0.5, 0.25]},
        candidate_checkpoint={"weights": [1.05, -2.0, 0.5, 0.25]},
        heldout_suite={
            "suite_id": "heldout-mlops-cli-v1",
            "probes": [
                {"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0},
                {"input": [0.0, 1.0, 0.0, 0.0], "target": -2.0},
                {"input": [0.0, 0.0, 1.0, 0.0], "target": 0.5},
                {"input": [0.0, 0.0, 0.0, 1.0], "target": 0.25},
            ],
        },
        private_key_hex=eval_priv_hex,
        evaluator_key_id="eval-kms-cli-test",
        receipt_id="eval-cli-2026-001",
        issued_at=RECORDED_AT,
    )

    envelope_path = tmp_path / "drift_envelope.json"
    envelope_path.write_text(
        json.dumps(
            {
                "max_latency_p99_ms": 95.0,
                "max_latency_regression_pct": 10.0,
                "max_embedding_drift_psi": 0.18,
                "max_refusal_rate_delta": 0.04,
                "min_rag_faithfulness": 0.85,
                "baseline_latency_p99_ms": 70.0,
                "baseline_refusal_rate": 0.06,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    ledger_path = tmp_path / "experiment_ledger.jsonl"
    healthy_receipt_path = tmp_path / "eval_receipt_healthy.json"
    healthy_receipt_path.write_text(
        json.dumps(
            {
                "receipt": receipt.to_dict(),
                "receipt_hash": receipt.receipt_hash(),
                "metrics": {
                    "latency_p99_ms": 74.0,
                    "embedding_drift_psi": 0.07,
                    "rag_faithfulness": 0.92,
                    "fail_closed_refusal_rate": 0.07,
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    cli_env = dict(os.environ)
    cli_env.pop("MLFLOW_TRACKING_URI", None)

    # 1. Caminho saudável -> código 0, veredito PASS e registro persistido no ledger.
    healthy_verdict_out = tmp_path / "verdict_healthy.json"
    proc_ok = subprocess.run(
        [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(healthy_receipt_path),
            "--envelope",
            str(envelope_path),
            "--ledger",
            str(ledger_path),
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
            "--verdict-out",
            str(healthy_verdict_out),
        ],
        capture_output=True,
        text=True,
        env=cli_env,
        check=False,
    )
    assert proc_ok.returncode == 0, f"CLI falhou no caminho saudável: {proc_ok.stderr}"
    ok_summary = json.loads(proc_ok.stdout)
    assert ok_summary["verdict"]["passed"] is True
    assert ok_summary["verdict"]["status"] == DriftVerdictStatus.PASS.value
    assert healthy_verdict_out.is_file()
    persisted_verdict = json.loads(healthy_verdict_out.read_text(encoding="utf-8"))
    assert persisted_verdict["status"] == DriftVerdictStatus.PASS.value

    tracker = MlflowOrLocalTracker(ledger_path)
    records = tracker.read_records()
    assert len(records) == 1
    assert records[0].run_id == receipt.receipt_id
    assert records[0].weights_sha256 == receipt.checkpoint_digest
    assert records[0].dataset_manifest_blake3 == receipt.benchmark_suite_digest
    assert records[0].artifact_digests["evaluation_receipt_sha256"] == receipt.receipt_hash()

    # 2. Regressão de drift PSI e latência p99 -> código 2 (fail-closed) e veredito persistido.
    drifted_verdict_out = tmp_path / "verdict_drifted.json"
    proc_drift = subprocess.run(
        [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(healthy_receipt_path),
            "--envelope",
            str(envelope_path),
            "--ledger",
            str(ledger_path),
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
            "--metric",
            "embedding_drift_psi=0.36",
            "--metric",
            "latency_p99_ms=118.0",
            "--verdict-out",
            str(drifted_verdict_out),
        ],
        capture_output=True,
        text=True,
        env=cli_env,
        check=False,
    )
    assert proc_drift.returncode == 2, (
        f"CLI deveria falhar com código 2 sob drift; obtido {proc_drift.returncode}: "
        f"{proc_drift.stdout} {proc_drift.stderr}"
    )
    drift_summary = json.loads(proc_drift.stdout)
    assert drift_summary["verdict"]["passed"] is False
    assert drift_summary["verdict"]["status"] == DriftVerdictStatus.REJECTED_DRIFT_REGRESSION.value
    assert "embedding_drift_psi_exceeds_envelope" in drift_summary["verdict"]["reasons"]
    assert "latency_p99_exceeds_envelope" in drift_summary["verdict"]["reasons"]
    assert len(tracker.read_records()) == 2

    # 3. Controle negativo: recibo puro sem métricas obrigatórias de serving -> falha fechada (2).
    raw_receipt_path = tmp_path / "eval_receipt_raw.json"
    raw_receipt_path.write_text(json.dumps(receipt.to_dict(), sort_keys=True), encoding="utf-8")
    proc_missing = subprocess.run(
        [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(raw_receipt_path),
            "--envelope",
            str(envelope_path),
            "--ledger",
            str(ledger_path),
            "--commit-sha",
            COMMIT_SHA,
        ],
        capture_output=True,
        text=True,
        env=cli_env,
        check=False,
    )
    assert proc_missing.returncode == 2
    missing_summary = json.loads(proc_missing.stdout)
    assert missing_summary["verdict"]["passed"] is False
    assert missing_summary["verdict"]["status"] == DriftVerdictStatus.REJECTED_INVALID_RECORD.value
    assert "missing_latency_p99_ms" in missing_summary["verdict"]["reasons"]
    assert "missing_embedding_drift_psi" in missing_summary["verdict"]["reasons"]

    # 4. Controle negativo: receipt_hash adulterado -> rejeição de contrato (1).
    tampered_path = tmp_path / "eval_receipt_tampered.json"
    tampered_path.write_text(
        json.dumps(
            {
                "receipt": receipt.to_dict(),
                "receipt_hash": "f" * 64,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    proc_tampered = subprocess.run(
        [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(tampered_path),
            "--envelope",
            str(envelope_path),
            "--ledger",
            str(ledger_path),
            "--commit-sha",
            COMMIT_SHA,
        ],
        capture_output=True,
        text=True,
        env=cli_env,
        check=False,
    )
    assert proc_tampered.returncode == 1
    assert "FAIL_CLOSED:" in proc_tampered.stderr


def test_ray_finetuning_pipeline_logs_mlflow_and_gates_model_registry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório: valida Ray + MLflow + DVC F1 + gate no `PretrainingModelRegistry`."""
    from arkhe_runtime.aaca_algorithm_card import build_canonical_competence_graph
    from arkhe_runtime.aaca_gates import (
        AacaEpistemicState,
        AacaGateId,
        AacaGateVerdict,
        GateEvidenceBundle,
        derive_epistemic_state,
        sign_gate_evidence,
    )
    from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry, generate_evaluator_keypair
    from arkhe_runtime.experiment_contract import DependencyGraph
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningJobSpec,
        FineTuningMethod,
        FineTuningPipelineError,
        OodF6EvaluationEvidence,
        RayFineTuningPipeline,
    )
    from arkhe_runtime.independent_assurance import (
        REASON_MISSING_ALGORITHM_CARD_V1,
        AssuranceGateStatus,
        PretrainingPromotionGate,
        build_negative_boundary_case,
        evaluate_s5_permutation_composition,
    )
    from arkhe_runtime.model_artifact_manifest import (
        AiArtifactPin,
        AibomDocument,
        ExpressivityClass,
        ModelRegistryLifecycleError,
        NegativeBenchmarkReport,
    )
    from arkhe_runtime.pretraining_pipeline import PretrainingModelRegistry
    from arkhe_runtime.ray_executor import RayExecutorAdapter

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)

    # 1. Contrato dvc.yaml deve declarar o estágio F1 de fine-tuning vinculado a .dvc/config
    dvc_yaml_path = REPO_ROOT / "dvc.yaml"
    assert dvc_yaml_path.is_file()
    dvc_yaml_text = dvc_yaml_path.read_text(encoding="utf-8")
    assert "verify_f1_finetuning_dataset:" in dvc_yaml_text
    assert "cognition/benchmarks/v2/ptbr_tech_code_fertility.jsonl" in dvc_yaml_text

    f1_dataset_path = (
        REPO_ROOT / "cognition" / "benchmarks" / "v2" / "ptbr_tech_code_fertility.jsonl"
    )
    f1_dataset_sha256 = hashlib.sha256(f1_dataset_path.read_bytes()).hexdigest()
    expected_dvc_manifest = compute_dvc_manifest_sha256(
        DVC_CONFIG_PATH,
        {f1_dataset_path.relative_to(REPO_ROOT).as_posix(): f1_dataset_sha256},
    )

    priv_hex, pub_hex = generate_evaluator_keypair()
    key_registry = EvaluatorKeyRegistry(trusted_pubkeys=[pub_hex])
    registry = PretrainingModelRegistry(
        key_registry=key_registry,
        promotion_gate=PretrainingPromotionGate(min_external_replications=1),
    )

    base_manifest = sign_model_artifact_manifest(
        replace(_sample_model_manifest(), expressivity_class=ExpressivityClass.TC0),
        private_key_hex=priv_hex,
        signer_id="arkhe-base-signer",
        signed_at=RECORDED_AT,
    )

    # Stub Ray para exercitar o caminho backend='ray' sem depender de cluster externo
    class _StubRayFuture:
        def __init__(self, value: Any) -> None:
            self.value = value

    class _StubRayRemoteFn:
        def __init__(self, fn: Any) -> None:
            self._fn = fn

        def remote(self, item: Any) -> _StubRayFuture:
            return _StubRayFuture(self._fn(item))

    class _StubRayModule:
        def __init__(self) -> None:
            self.initialized = False
            self.remote_calls = 0

        def is_initialized(self) -> bool:
            return self.initialized

        def init(self, **_kwargs: Any) -> None:
            self.initialized = True

        def shutdown(self) -> None:
            self.initialized = False

        def remote(self, fn: Any = None, **_kwargs: Any) -> Any:
            self.remote_calls += 1
            if fn is not None:
                return _StubRayRemoteFn(fn)
            return lambda wrapped: _StubRayRemoteFn(wrapped)

        def get(self, futures: list[_StubRayFuture]) -> list[Any]:
            return [f.value for f in futures]

    stub_ray = _StubRayModule()
    stub_mlflow = _StubMlflowModule()
    tracker = MlflowOrLocalTracker(
        tmp_path / "ft_mlflow_ledger.jsonl",
        tracking_uri="http://127.0.0.1:5000",
        mlflow_module=stub_mlflow,
    )

    # FineTuningJobSpec sem tokenizer_digest obrigatório -> rejeitado fail-closed
    with pytest.raises(TypeError):
        FineTuningJobSpec(  # type: ignore[call-arg]
            job_id="ft-dpo-mlflow-missing-tok",
            method=FineTuningMethod.DPO,
            base_model_id=base_manifest.model_id,
            target_model_id="arkhe-10m-bitllm-dpo",
            target_model_version="v0.2.0-dpo",
            base_weights_sha256=base_manifest.weights_sha256,
            f1_dataset_manifest_blake3=f1_dataset_sha256,
            f1_experiment_hash=_hex64("c"),
            dvc_manifest_sha256=expected_dvc_manifest,
            commit_sha=COMMIT_SHA,
            experiment_name="arkhe-ray-dpo-tracking",
        )

    spec = FineTuningJobSpec(
        job_id="ft-dpo-mlflow-001",
        method=FineTuningMethod.DPO,
        base_model_id=base_manifest.model_id,
        target_model_id="arkhe-10m-bitllm-dpo",
        target_model_version="v0.2.0-dpo",
        base_weights_sha256=base_manifest.weights_sha256,
        f1_dataset_manifest_blake3=f1_dataset_sha256,
        f1_experiment_hash=_hex64("c"),
        dvc_manifest_sha256=expected_dvc_manifest,
        commit_sha=COMMIT_SHA,
        experiment_name="arkhe-ray-dpo-tracking",
        tokenizer_digest=base_manifest.tokenizer_digest,
        learning_rate=1e-4,
        num_epochs=2,
        batch_size=4,
        dpo_beta=0.15,
        num_shards=2,
        min_ood_f6_score=0.75,
    )

    with RayExecutorAdapter(ray_module=stub_ray, allow_local_fallback=False) as ray_exec:
        pipeline = RayFineTuningPipeline(
            ray_executor=ray_exec,
            tracker=tracker,
            dvc_config_path=DVC_CONFIG_PATH,
        )

        # Sem OOD F6 aprovado -> falha fechada (não emite bundle), mas registra trilha no MLflow/ledger
        with pytest.raises(FineTuningPipelineError) as exc_no_ood:
            pipeline.run(
                spec,
                base_manifest=base_manifest,
                ood_evidence=OodF6EvaluationEvidence(
                    f2_independent_eval_digest=_hex64("f"),
                    f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
                    f6_decision_digest=_hex64("a"),
                    ood_score=0.55,
                    retention_score=0.95,
                    ece=0.05,
                    external_replication_count=1,
                    eval_contamination_rate_pct=0.0,
                ),
                signing_private_key_hex=priv_hex,
                signer_id="arkhe-ft-signer",
                recorded_at=RECORDED_AT + 5,
            )
        assert exc_no_ood.value.reason == "ood_f6_score_below_threshold"
        assert stub_mlflow.logged_tags[-1]["arkhe.eval_gate_status"] == "independent_fail"

        # Sem taxa medida de contaminação -> bloqueado fail-closed
        with pytest.raises(FineTuningPipelineError) as exc_missing_contam:
            pipeline.run(
                spec,
                base_manifest=base_manifest,
                ood_evidence=OodF6EvaluationEvidence(
                    f2_independent_eval_digest=_hex64("f"),
                    f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
                    f6_decision_digest=_hex64("a"),
                    ood_score=0.88,
                    retention_score=0.98,
                    ece=0.02,
                    external_replication_count=1,
                ),
                signing_private_key_hex=priv_hex,
                signer_id="arkhe-ft-signer",
                recorded_at=RECORDED_AT + 7,
            )
        assert exc_missing_contam.value.reason == "missing_eval_contamination_evidence"
        assert stub_mlflow.logged_tags[-1]["arkhe.eval_gate_status"] == "independent_fail"

        # Com taxa medida de contaminação > 0.0 -> bloqueado fail-closed
        with pytest.raises(FineTuningPipelineError) as exc_contaminated:
            pipeline.run(
                spec,
                base_manifest=base_manifest,
                ood_evidence=OodF6EvaluationEvidence(
                    f2_independent_eval_digest=_hex64("f"),
                    f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
                    f6_decision_digest=_hex64("a"),
                    ood_score=0.88,
                    retention_score=0.98,
                    ece=0.02,
                    external_replication_count=1,
                    eval_contamination_rate_pct=0.5,
                ),
                signing_private_key_hex=priv_hex,
                signer_id="arkhe-ft-signer",
                recorded_at=RECORDED_AT + 8,
            )
        assert exc_contaminated.value.reason == "finetuning_eval_contamination_detected"
        assert stub_mlflow.logged_tags[-1]["arkhe.eval_gate_status"] == "independent_fail"
        assert stub_mlflow.logged_metrics[-1]["eval_contamination_rate_pct"] == 0.5

        aaca_card = replace(
            build_canonical_competence_graph().card_by_id("A22"),
            evidence_digests=(_hex64("f"),),
        )
        aaca_dep_graph = DependencyGraph(
            model_digest=spec.f1_experiment_hash,
            code_digest=f1_dataset_sha256,
            prompt_config_digest=base_manifest.shard_report_digest,
            dataset_seed_digest=base_manifest.tokenizer_digest,
            environment_digest=_hex64("f"),
            evaluator_digest=_hex64("9"),
        )
        aaca_g8_evidence = sign_gate_evidence(
            evidence_id="ev-a-g8-a22-mlops",
            algorithm_id="A22",
            gate_id=AacaGateId.A_G8,
            outcome=AacaGateVerdict.PASS,
            dependency_root_digest=aaca_dep_graph.root_digest(),
            artifact_digest=_hex64("f"),
            metrics={"ood_score": 0.88, "ece": 0.02},
            evaluated_at=RECORDED_AT - 10,
            expires_at=RECORDED_AT + 10_000,
            evaluator_id="independent-aaca-evaluator-01",
            executor_id="arkhe-ft-signer",
            evaluator_private_key_hex=priv_hex,
            provenance="verified_artifact",
        )
        aaca_gate_bundle = GateEvidenceBundle(
            algorithm_id="A22",
            dependency_graph=aaca_dep_graph,
            gate_evidences={AacaGateId.A_G8: aaca_g8_evidence},
            raw_payload={},
        )
        aaca_derivation = derive_epistemic_state(
            aaca_gate_bundle,
            key_registry=key_registry,
            now=RECORDED_AT + 10,
            required_gates=(AacaGateId.A_G8,),
        )

        # Com OOD F6 aprovado e contaminação verificada == 0.0 -> executa no stub Ray, registra MLflow/ledger e promove
        result = pipeline.run(
            spec,
            base_manifest=base_manifest,
            ood_evidence=OodF6EvaluationEvidence(
                f2_independent_eval_digest=_hex64("f"),
                f6_assurance_verdict=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
                f6_decision_digest=_hex64("a"),
                ood_score=0.88,
                retention_score=0.98,
                ece=0.02,
                external_replication_count=1,
                eval_contamination_rate_pct=0.0,
                s5_permutation_verdict=evaluate_s5_permutation_composition(
                    lambda _chain: (0, 1, 2, 3, 4),
                    seed=20260401,
                    chain_lengths=(4, 8),
                    cases_per_length=2,
                    out_of_class_declared=True,
                ),
                out_of_class_declared=True,
                negative_boundary_cases=(
                    build_negative_boundary_case(
                        case_id="neg-boundary-mlops-ft-v1",
                        task_family="parity_length_extrapolation",
                        failure_mode="Colapso empírico fora da janela de comprimento >= 64 bits",
                        observed_accuracy=0.51,
                        expected_upper_bound=0.55,
                    ),
                ),
            ),
            signing_private_key_hex=priv_hex,
            signer_id="arkhe-ft-signer",
            recorded_at=RECORDED_AT + 10,
            algorithm_card=aaca_card,
            epistemic_derivation=aaca_derivation,
            generalization_hypothesis_digest=_hex64("c"),
            generalization_gate_passed=True,
            training_data_provenance_digest=_hex64("d"),
            versioned_data_card_digest=_hex64("e"),
        )

    assert stub_ray.remote_calls >= 2
    assert result.ray_backend == "ray"
    assert result.promotion_bundle.eval_contamination_rate_pct == 0.0
    assert result.promotion_bundle.algorithm_card_digest == aaca_card.canonical_digest()
    assert result.promotion_bundle.algorithm_id == aaca_card.algorithm_id
    assert (
        result.promotion_bundle.derived_epistemic_state
        == AacaEpistemicState.EMPIRICALLY_TESTED.value
    )
    assert result.promotion_bundle.epistemic_derivation_digest == aaca_derivation.derivation_digest
    assert stub_mlflow.experiment_name == "arkhe-ray-dpo-tracking"
    assert stub_mlflow.logged_params[-1]["dataset_manifest_blake3"] == f1_dataset_sha256
    assert (
        stub_mlflow.logged_params[-1]["artifact_digest.dvc_manifest_sha256"]
        == expected_dvc_manifest
    )
    assert stub_mlflow.logged_metrics[-1]["ood_score"] == 0.88
    assert stub_mlflow.logged_metrics[-1]["eval_contamination_rate_pct"] == 0.0
    assert "latency_p99_ms" not in stub_mlflow.logged_metrics[-1]
    assert "embedding_drift_psi" not in stub_mlflow.logged_metrics[-1]
    assert stub_mlflow.logged_metrics[-1]["shard_execution_elapsed_ms"] >= 0.0
    assert stub_mlflow.logged_tags[-1]["arkhe.eval_gate_status"] == "independent_pass"
    assert stub_mlflow.logged_tags[-1]["arkhe.ray_backend"] == "ray"

    registry.pin(
        result.manifest,
        actor_id="mlops-pinner",
        weights_bytes=result.weights_bytes,
        now=RECORDED_AT + 15,
    )

    # Divergência no dvc_manifest_sha256 esperado bloqueia promoção fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_dvc:
        registry.promote(
            result.manifest.model_id,
            promotion_bundle=result.promotion_bundle,
            actor_id="mlops-promoter",
            weights_bytes=result.weights_bytes,
            expected_dvc_manifest_sha256=_hex64("1"),
            now=RECORDED_AT + 16,
        )
    assert exc_dvc.value.reason == "dvc_manifest_sha256_mismatch"

    valid_aibom = AibomDocument(
        artifacts=(
            AiArtifactPin(
                model_id=result.manifest.model_id,
                hf_commit_sha="1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d",
                weights_sha256=result.weights_sha256,
                policy_epoch=3,
                safety_plane_epoch=5,
                signature_ref="sig:ed25519:h5-v2-mlops",
            ),
        ),
        v0_formal_anchor_digest=_hex64("9"),
        signature_ref="sig:ed25519:h5-v2-mlops",
    )

    # Sem AlgorithmCardV1 obrigatório (gate A-G8 / INV-ARKHE-09) -> bloqueado fail-closed
    with pytest.raises(ModelRegistryLifecycleError) as exc_no_card:
        registry.promote(
            result.manifest.model_id,
            promotion_bundle=result.promotion_bundle,
            actor_id="mlops-promoter",
            weights_bytes=result.weights_bytes,
            aibom_document=valid_aibom,
            expected_dvc_manifest_sha256=expected_dvc_manifest,
            now=RECORDED_AT + 18,
        )
    assert exc_no_card.value.reason == REASON_MISSING_ALGORITHM_CARD_V1

    # Promoção com todos os vínculos íntegros (AIBOM + AACA A-G8 + ARCH-G2) é aprovada e resolvida
    valid_negative_benchmark = NegativeBenchmarkReport(
        benchmark_id="neg-bench-s5-composition-v1",
        expressivity_class=ExpressivityClass.TC0,
        task_family="permutation_composition",
        permutation_group_order=5,
        sequence_length=32,
        measured_accuracy=0.0083,
        chance_baseline=0.0083,
        claims_permutation_composition=False,
        has_explicit_external_state=False,
        unresolved_failure_modes=(
            "s5_permutation_composition_depth_gt_2_out_of_tc0",
            "unbounded_parity_and_state_tracking_without_external_scratchpad",
        ),
    )
    from arkhe_runtime.arch_expressivity_bench import PermutationCompositionSuite
    from arkhe_runtime.experiment_contract import GeneralizationGateReport

    valid_perm_report = PermutationCompositionSuite(seed=20260401, instances_per_length=4).evaluate(
        lambda _seq: (0, 1, 2, 3, 4)
    )
    valid_gen_report = GeneralizationGateReport(
        gen_g1_hypothesis_preregistered=True,
        gen_g2_grokking_verified=True,
        gen_g3_ood_evidence_compliant=True,
        promotion_allowed=True,
        hypothesis_digest=_hex64("c"),
    )
    promo = registry.promote(
        result.manifest.model_id,
        promotion_bundle=result.promotion_bundle,
        actor_id="mlops-promoter",
        weights_bytes=result.weights_bytes,
        aibom_document=valid_aibom,
        algorithm_card=aaca_card,
        gate_evidence_bundle=aaca_gate_bundle,
        permutation_composition_report=valid_perm_report,
        negative_benchmark_report=valid_negative_benchmark,
        generalization_gate_report=valid_gen_report,
        expected_dvc_manifest_sha256=expected_dvc_manifest,
        now=RECORDED_AT + 20,
    )
    assert promo.model_id == result.manifest.model_id
    assert promo.global_agi_validated is False
    assert promo.algorithm_card_digest == aaca_card.canonical_digest()
    assert promo.derived_epistemic_state == aaca_derivation.epistemic_state.value
    assert promo.expressivity_class == ExpressivityClass.TC0.value
    resolved = registry.resolve(result.manifest.model_id, weights_bytes=result.weights_bytes)
    assert resolved.verified is True
    assert resolved.negative_benchmark_report is not None
    assert promo.negative_benchmark_digest == resolved.negative_benchmark_report.report_digest


def test_mlops_drift_gate_enforces_algorithm_card_ece_conformal_and_derives_epistemic_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório: impõe AlgorithmCard, ECE, conformal sob shift e deriva epistemic_state."""
    import os
    import subprocess

    from arkhe_runtime.aaca_algorithm_card import (
        EpistemicState,
        build_canonical_competence_graph,
    )
    from arkhe_runtime.aaca_calibration_conformal import (
        BinningStrategy,
        ConformalMethod,
        ConformalShiftSpec,
        DeterministicCalibrationShiftEvaluator,
        EceBinningSpec,
        ShiftKind,
    )
    from arkhe_runtime.eval_receipt import generate_evaluator_keypair, sha256_canonical
    from arkhe_runtime.eval_runner import evaluate_checkpoints_and_sign

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    manifest = _sample_model_manifest()
    tracker = MlflowOrLocalTracker(tmp_path / "aaca_mlops_ledger.jsonl")

    # Cartão AACA canônico A3 (Logistic Regression) com evidência empírica e digest verificado.
    base_card = build_canonical_competence_graph().card_by_id("A3")
    empirical_card = replace(base_card, evidence_digests=(_hex64("c"),))
    card_digest = empirical_card.canonical_digest()
    formal_card = replace(
        empirical_card,
        formal_proof_digest=_hex64("f"),
    )
    formal_card_digest = formal_card.canonical_digest()

    # Evidência real auditada de ECE + conformal prediction sob covariate shift.
    evaluator = DeterministicCalibrationShiftEvaluator()
    good_confidences = (0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.05)
    good_outcomes = (True, True, True, True, True, True, True, True, True, False)
    ece_audit = evaluator.audit_ece(
        good_confidences,
        good_outcomes,
        spec=EceBinningSpec(num_bins=5, strategy=BinningStrategy.UNIFORM, max_ece=0.10),
    )
    assert ece_audit.passed is True

    cal_scores = (0.05, 0.08, 0.10, 0.12, 0.15, 0.18, 0.20, 0.22, 0.25, 0.30)
    cal_weights = (1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0)
    good_eval_scores = (0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.23, 0.24, 0.26)
    good_eval_weights = (1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0)
    baseline_scores = (0.05, 0.09, 0.11, 0.13, 0.16, 0.19, 0.20, 0.22, 0.24, 0.25)
    conformal_report = evaluator.evaluate_conformal_shift(
        cal_scores,
        good_eval_scores,
        spec=ConformalShiftSpec(
            alpha=0.10,
            coverage_margin=0.05,
            method=ConformalMethod.WEIGHTED,
            shift_kind=ShiftKind.COVARIATE_SHIFT,
        ),
        calibration_weights=cal_weights,
        eval_weights=good_eval_weights,
        baseline_scores=baseline_scores,
        observed_drift_psi=0.05,
    )
    assert conformal_report.passed is True

    cal_evidence_digest = sha256_canonical(
        {
            "ece_audit_digest": ece_audit.audit_digest,
            "conformal_report_digest": conformal_report.report_digest,
        }
    )

    envelope = DriftEnvelope(
        max_latency_p99_ms=95.0,
        max_embedding_drift_psi=0.20,
        max_ece=0.08,
        min_conformal_coverage_under_shift=0.85,
        require_algorithm_card_digest=True,
    )

    # 1. Caminho saudável com AlgorithmCard + CalibrationShiftEvidence -> PASS e EMPIRICALLY_VALIDATED.
    healthy_record = EvalRunRecord.from_model_manifest(
        run_id="aaca-eval-healthy-001",
        experiment_name="arkhe-aaca-mlops",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"algorithm_id": "A3"},
        metrics={
            "latency_p99_ms": 42.0,
            "embedding_drift_psi": 0.05,
            "ece": ece_audit.computed_ece,
            "conformal_coverage_under_shift": conformal_report.empirical_coverage,
        },
        recorded_at=RECORDED_AT,
        algorithm_card_digest=card_digest,
        calibration_shift_evidence_digest=cal_evidence_digest,
    )
    tracker.log_run(healthy_record)
    healthy_verdict = tracker.evaluate_drift(healthy_record, envelope, checked_at=RECORDED_AT + 1)
    assert healthy_verdict.passed is True
    assert healthy_verdict.status is DriftVerdictStatus.PASS
    assert healthy_verdict.derived_epistemic_state == EpistemicState.EMPIRICALLY_VALIDATED.value

    # Persistência roundtrip no ledger preserva digests AACA.
    persisted = tracker.read_records()
    assert persisted[0].algorithm_card_digest == card_digest
    assert persisted[0].calibration_shift_evidence_digest == cal_evidence_digest

    # 2. Com formal_proof_digest verificado em artifact_digests + algorithm_card_digest -> FORMALLY_VERIFIED.
    formal_record = EvalRunRecord.from_model_manifest(
        run_id="aaca-eval-formal-002",
        experiment_name="arkhe-aaca-mlops",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"algorithm_id": "A3"},
        metrics={
            "latency_p99_ms": 40.0,
            "embedding_drift_psi": 0.04,
            "ece": ece_audit.computed_ece,
            "conformal_coverage_under_shift": conformal_report.empirical_coverage,
        },
        recorded_at=RECORDED_AT + 2,
        artifact_digests={"formal_proof_digest": _hex64("f")},
        algorithm_card_digest=formal_card_digest,
        calibration_shift_evidence_digest=cal_evidence_digest,
    )
    formal_verdict = tracker.evaluate_drift(formal_record, envelope, checked_at=RECORDED_AT + 3)
    assert formal_verdict.passed is True
    assert formal_verdict.derived_epistemic_state == EpistemicState.FORMALLY_VERIFIED.value

    # 3. ECE acima do envelope -> REJECTED_QUALITY_REGRESSION e derived_epistemic_state=UNVERIFIED.
    bad_ece_record = replace(
        healthy_record,
        run_id="aaca-eval-bad-ece-003",
        metrics={
            "latency_p99_ms": 42.0,
            "embedding_drift_psi": 0.05,
            "ece": 0.22,
            "conformal_coverage_under_shift": conformal_report.empirical_coverage,
        },
    )
    bad_ece_verdict = tracker.evaluate_drift(bad_ece_record, envelope, checked_at=RECORDED_AT + 4)
    assert bad_ece_verdict.passed is False
    assert bad_ece_verdict.status is DriftVerdictStatus.REJECTED_QUALITY_REGRESSION
    assert "ece_exceeds_envelope" in bad_ece_verdict.reasons
    assert bad_ece_verdict.derived_epistemic_state == EpistemicState.UNVERIFIED.value

    # 4. Cobertura conformal sob shift abaixo do mínimo -> REJECTED_QUALITY_REGRESSION.
    bad_conformal_record = replace(
        healthy_record,
        run_id="aaca-eval-bad-conformal-004",
        metrics={
            "latency_p99_ms": 42.0,
            "embedding_drift_psi": 0.05,
            "ece": ece_audit.computed_ece,
            "conformal_coverage_under_shift": 0.60,
        },
    )
    bad_conformal_verdict = tracker.evaluate_drift(
        bad_conformal_record, envelope, checked_at=RECORDED_AT + 5
    )
    assert bad_conformal_verdict.passed is False
    assert bad_conformal_verdict.status is DriftVerdictStatus.REJECTED_QUALITY_REGRESSION
    assert "conformal_coverage_under_shift_below_envelope" in bad_conformal_verdict.reasons
    assert bad_conformal_verdict.derived_epistemic_state == EpistemicState.UNVERIFIED.value

    # 5. algorithm_card_digest ausente sob require_algorithm_card_digest=True -> REJECTED_INVALID_RECORD.
    missing_card_record = replace(
        healthy_record,
        run_id="aaca-eval-missing-card-005",
        algorithm_card_digest=None,
    )
    missing_card_verdict = tracker.evaluate_drift(
        missing_card_record, envelope, checked_at=RECORDED_AT + 6
    )
    assert missing_card_verdict.passed is False
    assert missing_card_verdict.status is DriftVerdictStatus.REJECTED_INVALID_RECORD
    assert "missing_algorithm_card_digest" in missing_card_verdict.reasons

    # 6. Auto-declaração inflada de epistemic_state em tags acima do derivado -> REJECTED_INVALID_RECORD.
    inflated_tag_record = replace(
        healthy_record,
        run_id="aaca-eval-inflated-tag-006",
        tags={**healthy_record.tags, "epistemic_state": EpistemicState.FORMALLY_VERIFIED.value},
    )
    inflated_verdict = tracker.evaluate_drift(
        inflated_tag_record, envelope, checked_at=RECORDED_AT + 7
    )
    assert inflated_verdict.passed is False
    assert inflated_verdict.status is DriftVerdictStatus.REJECTED_INVALID_RECORD
    assert "self_declared_epistemic_state_exceeds_derived" in inflated_verdict.reasons
    assert inflated_verdict.derived_epistemic_state == EpistemicState.EMPIRICALLY_VALIDATED.value

    # 7. CLI scripts/record_mlops_eval.py com --algorithm-card-json e --calibration-evidence-json.
    cli_script_path = REPO_ROOT / "scripts" / "record_mlops_eval.py"
    eval_priv_hex, eval_pub_hex = generate_evaluator_keypair()
    receipt = evaluate_checkpoints_and_sign(
        parent_checkpoint={"weights": [1.0, -2.0, 0.5, 0.25]},
        candidate_checkpoint={"weights": [1.02, -2.0, 0.5, 0.25]},
        heldout_suite={
            "suite_id": "heldout-aaca-cli-v1",
            "probes": [
                {"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0},
                {"input": [0.0, 1.0, 0.0, 0.0], "target": -2.0},
                {"input": [0.0, 0.0, 1.0, 0.0], "target": 0.5},
                {"input": [0.0, 0.0, 0.0, 1.0], "target": 0.25},
            ],
        },
        private_key_hex=eval_priv_hex,
        evaluator_key_id="eval-kms-aaca-cli",
        receipt_id="eval-aaca-cli-2026-001",
        issued_at=RECORDED_AT + 10,
    )

    cli_receipt_path = tmp_path / "aaca_cli_receipt.json"
    cli_receipt_path.write_text(
        json.dumps(
            {
                "receipt": receipt.to_dict(),
                "receipt_hash": receipt.receipt_hash(),
                "metrics": {
                    "latency_p99_ms": 50.0,
                    "embedding_drift_psi": 0.05,
                },
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cli_envelope_path = tmp_path / "aaca_cli_envelope.json"
    cli_envelope_path.write_text(
        json.dumps(
            {
                "max_latency_p99_ms": 95.0,
                "max_embedding_drift_psi": 0.20,
                "max_ece": 0.08,
                "min_conformal_coverage_under_shift": 0.85,
                "require_algorithm_card_digest": True,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cli_card_path = tmp_path / "aaca_algorithm_card.json"
    cli_card_path.write_text(
        json.dumps(empirical_card.to_canonical_dict(), sort_keys=True),
        encoding="utf-8",
    )
    cli_cal_path = tmp_path / "aaca_calibration_evidence.json"
    cli_cal_path.write_text(
        json.dumps(
            {
                "confidences": list(good_confidences),
                "outcomes": list(good_outcomes),
                "ece_spec": {
                    "num_bins": 5,
                    "strategy": "uniform",
                    "max_ece": 0.10,
                },
                "calibration_nonconformity_scores": list(cal_scores),
                "eval_nonconformity_scores": list(good_eval_scores),
                "calibration_likelihood_weights": list(cal_weights),
                "eval_likelihood_weights": list(good_eval_weights),
                "baseline_nonconformity_scores": list(baseline_scores),
                "conformal_spec": {
                    "alpha": 0.10,
                    "coverage_margin": 0.05,
                    "method": "weighted",
                    "shift_kind": "covariate_shift",
                },
                "observed_drift_psi": 0.05,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    cli_env = dict(os.environ)
    cli_env.pop("MLFLOW_TRACKING_URI", None)
    cli_ledger_path = tmp_path / "aaca_cli_ledger.jsonl"

    proc_ok = subprocess.run(
        [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(cli_receipt_path),
            "--envelope",
            str(cli_envelope_path),
            "--ledger",
            str(cli_ledger_path),
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
            "--algorithm-card-json",
            str(cli_card_path),
            "--calibration-evidence-json",
            str(cli_cal_path),
        ],
        capture_output=True,
        text=True,
        env=cli_env,
        check=False,
    )
    assert proc_ok.returncode == 0, f"CLI AACA falhou no caminho saudável: {proc_ok.stderr}"
    cli_ok_summary = json.loads(proc_ok.stdout)
    assert cli_ok_summary["verdict"]["passed"] is True
    assert (
        cli_ok_summary["verdict"]["derived_epistemic_state"]
        == EpistemicState.EMPIRICALLY_VALIDATED.value
    )

    # CLI com evidência de calibração degradada (ECE alto e cobertura baixa) -> código 2 (fail-closed).
    cli_bad_cal_path = tmp_path / "aaca_calibration_bad.json"
    cli_bad_cal_path.write_text(
        json.dumps(
            {
                "confidences": [0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95],
                "outcomes": [False, False, False, False, False, False, False, False, False, True],
                "ece_spec": {
                    "num_bins": 5,
                    "strategy": "uniform",
                    "max_ece": 0.10,
                },
                "calibration_nonconformity_scores": list(cal_scores),
                "eval_nonconformity_scores": [0.9, 0.9, 0.9, 0.9, 0.9, 0.9, 0.9, 0.9, 0.9, 0.9],
                "calibration_likelihood_weights": list(cal_weights),
                "eval_likelihood_weights": list(good_eval_weights),
                "baseline_nonconformity_scores": list(baseline_scores),
                "conformal_spec": {
                    "alpha": 0.10,
                    "coverage_margin": 0.05,
                    "method": "weighted",
                    "shift_kind": "covariate_shift",
                },
                "observed_drift_psi": 0.05,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    proc_bad_cal = subprocess.run(
        [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(cli_receipt_path),
            "--envelope",
            str(cli_envelope_path),
            "--ledger",
            str(cli_ledger_path),
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
            "--algorithm-card-json",
            str(cli_card_path),
            "--calibration-evidence-json",
            str(cli_bad_cal_path),
        ],
        capture_output=True,
        text=True,
        env=cli_env,
        check=False,
    )
    assert proc_bad_cal.returncode == 2
    cli_bad_summary = json.loads(proc_bad_cal.stdout)
    assert cli_bad_summary["verdict"]["passed"] is False
    assert (
        cli_bad_summary["verdict"]["status"] == DriftVerdictStatus.REJECTED_QUALITY_REGRESSION.value
    )
    assert "ece_exceeds_envelope" in cli_bad_summary["verdict"]["reasons"]
    assert "conformal_coverage_under_shift_below_envelope" in cli_bad_summary["verdict"]["reasons"]

    # CLI com AlgorithmCard inválido (sem mechanism_removed) -> erro de contrato (código 1).
    bad_card_payload = empirical_card.to_canonical_dict()
    bad_card_payload["adversarial_test"]["mechanism_removed"] = ""
    cli_bad_card_path = tmp_path / "aaca_algorithm_card_invalid.json"
    cli_bad_card_path.write_text(
        json.dumps(bad_card_payload, sort_keys=True),
        encoding="utf-8",
    )
    proc_bad_card = subprocess.run(
        [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(cli_receipt_path),
            "--envelope",
            str(cli_envelope_path),
            "--ledger",
            str(cli_ledger_path),
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
            "--algorithm-card-json",
            str(cli_bad_card_path),
            "--calibration-evidence-json",
            str(cli_cal_path),
        ],
        capture_output=True,
        text=True,
        env=cli_env,
        check=False,
    )
    assert proc_bad_card.returncode == 1
    assert "FAIL_CLOSED:" in proc_bad_card.stderr


def test_mlops_eval_digest_uses_nfc_jcs_canonicalization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida canonicalização UTF-8 -> NFC -> JCS e rejeição fail-closed de NaN/Infinity."""
    import os
    import subprocess

    from arkhe_runtime import mlops_tracking
    from arkhe_runtime.eval_receipt import generate_evaluator_keypair
    from arkhe_runtime.eval_runner import evaluate_checkpoints_and_sign
    from arkhe_runtime.experiment_contract import sha256_jcs_canonical

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)

    # 1. `_canonical_json_bytes` duplicado não deve mais existir em `mlops_tracking`.
    assert not hasattr(mlops_tracking, "_canonical_json_bytes"), (
        "Função duplicada _canonical_json_bytes deve ser removida de mlops_tracking.py"
    )

    # 2. Chaves Unicode NFD vs. NFC ("e\u0301" vs "\u00e9") produzem o mesmo digest SHA-256 JCS
    # em `compute_dvc_manifest_sha256` e `EvalRunRecord.compute_record_digest`.
    artifact_digest = _hex64("a")
    nfd_key = "caf\u0065\u0301.parquet"
    nfc_key = "caf\u00e9.parquet"
    assert nfd_key != nfc_key

    dvc_digest_nfd = compute_dvc_manifest_sha256(DVC_CONFIG_PATH, {nfd_key: artifact_digest})
    dvc_digest_nfc = compute_dvc_manifest_sha256(DVC_CONFIG_PATH, {nfc_key: artifact_digest})
    assert dvc_digest_nfd == dvc_digest_nfc

    # Colisão de chaves equivalentes em NFC falha fechado (ValueError / ExperimentContractError).
    with pytest.raises(ValueError):
        compute_dvc_manifest_sha256(
            DVC_CONFIG_PATH,
            {nfd_key: artifact_digest, nfc_key: _hex64("b")},
        )

    # NaN / Infinity falham fechado em `compute_dvc_manifest_sha256` e `sha256_jcs_canonical`.
    for bad_num in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            compute_dvc_manifest_sha256(DVC_CONFIG_PATH, {"artifact": bad_num})  # type: ignore[dict-item]
        with pytest.raises(ValueError):
            sha256_jcs_canonical({"metric": bad_num})

    # EvalRunRecord usa SHA-256 JCS com equivalência NFD vs. NFC.
    manifest = _sample_model_manifest()
    rec_nfd = EvalRunRecord.from_model_manifest(
        run_id="jcs-nfc-run-001",
        experiment_name="arkhe-jcs-nfc",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"chave_\u0065\u0301": "valor_\u0065\u0301"},
        metrics={"latency_p99_ms": 40.0, "embedding_drift_psi": 0.05},
        recorded_at=RECORDED_AT,
    )
    rec_nfc = EvalRunRecord.from_model_manifest(
        run_id="jcs-nfc-run-001",
        experiment_name="arkhe-jcs-nfc",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"chave_\u00e9": "valor_\u00e9"},
        metrics={"latency_p99_ms": 40.0, "embedding_drift_psi": 0.05},
        recorded_at=RECORDED_AT,
    )
    assert rec_nfd.compute_record_digest() == rec_nfc.compute_record_digest()
    assert rec_nfd.compute_record_digest() == sha256_jcs_canonical(rec_nfd.to_canonical_dict())

    # 3. Fluxo CLI `scripts/record_mlops_eval.py`: saída canônica JCS (NFC) e rejeição de NaN/Inf.
    cli_script_path = REPO_ROOT / "scripts" / "record_mlops_eval.py"
    eval_priv_hex, eval_pub_hex = generate_evaluator_keypair()
    receipt = evaluate_checkpoints_and_sign(
        parent_checkpoint={"weights": [1.0, -2.0, 0.5, 0.25]},
        candidate_checkpoint={"weights": [1.02, -2.0, 0.5, 0.25]},
        heldout_suite={
            "suite_id": "heldout-jcs-cli-v1",
            "probes": [
                {"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0},
                {"input": [0.0, 1.0, 0.0, 0.0], "target": -2.0},
                {"input": [0.0, 0.0, 1.0, 0.0], "target": 0.5},
                {"input": [0.0, 0.0, 0.0, 1.0], "target": 0.25},
            ],
        },
        private_key_hex=eval_priv_hex,
        evaluator_key_id="eval-kms-jcs-cli",
        receipt_id="eval-jcs-cli-2026-001",
        issued_at=RECORDED_AT + 20,
    )

    cli_receipt_path = tmp_path / "jcs_cli_receipt.json"
    cli_receipt_path.write_text(
        json.dumps(
            {
                "receipt": receipt.to_dict(),
                "receipt_hash": receipt.receipt_hash(),
                "metrics": {"latency_p99_ms": 45.0, "embedding_drift_psi": 0.04},
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cli_envelope_path = tmp_path / "jcs_cli_envelope.json"
    cli_envelope_path.write_text(
        json.dumps(
            {"max_latency_p99_ms": 95.0, "max_embedding_drift_psi": 0.20},
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    cli_env = dict(os.environ)
    cli_env.pop("MLFLOW_TRACKING_URI", None)

    verdict_out_nfd = tmp_path / "verdict_nfd.json"
    verdict_out_nfc = tmp_path / "verdict_nfc.json"
    proc_nfd = subprocess.run(
        [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(cli_receipt_path),
            "--envelope",
            str(cli_envelope_path),
            "--ledger",
            str(tmp_path / "ledger_nfd.jsonl"),
            "--experiment-name",
            "exp-caf\u0065\u0301",
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
            "--verdict-out",
            str(verdict_out_nfd),
        ],
        capture_output=True,
        text=True,
        env=cli_env,
        check=False,
    )
    proc_nfc = subprocess.run(
        [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(cli_receipt_path),
            "--envelope",
            str(cli_envelope_path),
            "--ledger",
            str(tmp_path / "ledger_nfc.jsonl"),
            "--experiment-name",
            "exp-caf\u00e9",
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
            "--verdict-out",
            str(verdict_out_nfc),
        ],
        capture_output=True,
        text=True,
        env=cli_env,
        check=False,
    )
    assert proc_nfd.returncode == 0, proc_nfd.stderr
    assert proc_nfc.returncode == 0, proc_nfc.stderr
    summary_nfd = json.loads(proc_nfd.stdout)
    summary_nfc = json.loads(proc_nfc.stdout)
    assert summary_nfd["record_digest"] == summary_nfc["record_digest"]
    assert summary_nfd["verdict_digest"] == sha256_jcs_canonical(summary_nfd["verdict"])
    assert verdict_out_nfd.read_text(encoding="utf-8").strip().startswith("{")

    # NaN / Infinity em --metrics-json falha fechado na CLI com código 1.
    for bad_token in ("NaN", "Infinity", "-Infinity"):
        bad_metrics_path = tmp_path / f"bad_metrics_{bad_token}.json"
        bad_metrics_path.write_text(
            f'{{"latency_p99_ms": {bad_token}, "embedding_drift_psi": 0.05}}\n',
            encoding="utf-8",
        )
        proc_bad = subprocess.run(
            [
                sys.executable,
                str(cli_script_path),
                "--receipt",
                str(cli_receipt_path),
                "--envelope",
                str(cli_envelope_path),
                "--ledger",
                str(tmp_path / f"ledger_bad_{bad_token}.jsonl"),
                "--commit-sha",
                COMMIT_SHA,
                "--trusted-pubkey",
                eval_pub_hex,
                "--metrics-json",
                str(bad_metrics_path),
            ],
            capture_output=True,
            text=True,
            env=cli_env,
            check=False,
        )
        assert proc_bad.returncode == 1
        assert "FAIL_CLOSED:" in proc_bad.stderr


def test_record_mlops_eval_rejects_unknown_keys_in_algorithm_card_and_calibration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rejeita chaves desconhecidas/placeholders na raiz e subobjetos de AlgorithmCard e CalibrationShiftEvidence."""
    import copy
    import os
    import subprocess

    from arkhe_runtime.aaca_algorithm_card import build_canonical_competence_graph
    from arkhe_runtime.eval_receipt import generate_evaluator_keypair
    from arkhe_runtime.eval_runner import evaluate_checkpoints_and_sign

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    cli_script_path = REPO_ROOT / "scripts" / "record_mlops_eval.py"

    eval_priv_hex, eval_pub_hex = generate_evaluator_keypair()
    receipt = evaluate_checkpoints_and_sign(
        parent_checkpoint={"weights": [1.0, -2.0, 0.5, 0.25]},
        candidate_checkpoint={"weights": [1.02, -2.0, 0.5, 0.25]},
        heldout_suite={
            "suite_id": "heldout-closed-schema-v1",
            "probes": [
                {"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0},
                {"input": [0.0, 1.0, 0.0, 0.0], "target": -2.0},
                {"input": [0.0, 0.0, 1.0, 0.0], "target": 0.5},
                {"input": [0.0, 0.0, 0.0, 1.0], "target": 0.25},
            ],
        },
        private_key_hex=eval_priv_hex,
        evaluator_key_id="eval-kms-closed-schema",
        receipt_id="eval-closed-schema-2026-001",
        issued_at=RECORDED_AT + 30,
    )

    cli_receipt_path = tmp_path / "closed_schema_receipt.json"
    cli_receipt_path.write_text(
        json.dumps(
            {
                "receipt": receipt.to_dict(),
                "receipt_hash": receipt.receipt_hash(),
                "metrics": {"latency_p99_ms": 50.0, "embedding_drift_psi": 0.05},
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cli_envelope_path = tmp_path / "closed_schema_envelope.json"
    cli_envelope_path.write_text(
        json.dumps(
            {
                "max_latency_p99_ms": 95.0,
                "max_embedding_drift_psi": 0.20,
                "max_ece": 0.08,
                "min_conformal_coverage_under_shift": 0.85,
                "require_algorithm_card_digest": True,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    base_card = replace(
        build_canonical_competence_graph().card_by_id("A3"),
        evidence_digests=(_hex64("c"),),
    ).to_canonical_dict()
    valid_card_path = tmp_path / "valid_card.json"
    valid_card_path.write_text(json.dumps(base_card, sort_keys=True), encoding="utf-8")

    base_cal: dict[str, Any] = {
        "confidences": [0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.95, 0.05],
        "outcomes": [True, True, True, True, True, True, True, True, True, False],
        "ece_spec": {
            "num_bins": 5,
            "strategy": "uniform",
            "max_ece": 0.10,
        },
        "calibration_nonconformity_scores": [
            0.05,
            0.08,
            0.10,
            0.12,
            0.15,
            0.18,
            0.20,
            0.22,
            0.25,
            0.30,
        ],
        "eval_nonconformity_scores": [0.06, 0.09, 0.11, 0.14, 0.17, 0.19, 0.21, 0.23, 0.24, 0.26],
        "calibration_likelihood_weights": [1.0] * 10,
        "eval_likelihood_weights": [1.0] * 10,
        "baseline_nonconformity_scores": [
            0.05,
            0.09,
            0.11,
            0.13,
            0.16,
            0.19,
            0.20,
            0.22,
            0.24,
            0.25,
        ],
        "conformal_spec": {
            "alpha": 0.10,
            "coverage_margin": 0.05,
            "method": "weighted",
            "shift_kind": "covariate_shift",
        },
        "observed_drift_psi": 0.05,
    }
    valid_cal_path = tmp_path / "valid_cal.json"
    valid_cal_path.write_text(json.dumps(base_cal, sort_keys=True), encoding="utf-8")

    cli_env = dict(os.environ)
    cli_env.pop("MLFLOW_TRACKING_URI", None)

    def _run_cli(
        card_path: Path, cal_path: Path, case_name: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(cli_script_path),
                "--receipt",
                str(cli_receipt_path),
                "--envelope",
                str(cli_envelope_path),
                "--ledger",
                str(tmp_path / f"ledger_{case_name}.jsonl"),
                "--commit-sha",
                COMMIT_SHA,
                "--trusted-pubkey",
                eval_pub_hex,
                "--algorithm-card-json",
                str(card_path),
                "--calibration-evidence-json",
                str(cal_path),
            ],
            capture_output=True,
            text=True,
            env=cli_env,
            check=False,
        )

    # Caminho base válido deve passar.
    proc_valid = _run_cli(valid_card_path, valid_cal_path, "valid")
    assert proc_valid.returncode == 0, proc_valid.stderr

    # Casos inválidos em AlgorithmCardV1 (raiz, adversarial_test, impossibility_bound).
    card_cases: list[tuple[str, dict[str, Any]]] = []

    card_root_unknown = copy.deepcopy(base_card)
    card_root_unknown["unexpected_placeholder"] = "TBD"
    card_cases.append(("card_root_unknown", card_root_unknown))

    card_adv_unknown = copy.deepcopy(base_card)
    card_adv_unknown["adversarial_test"]["extra_hint"] = "bypass"
    card_cases.append(("card_adv_unknown", card_adv_unknown))

    card_bound_unknown = copy.deepcopy(base_card)
    card_bound_unknown["impossibility_bound"]["todo_note"] = "placeholder"
    card_cases.append(("card_bound_unknown", card_bound_unknown))

    for case_name, payload in card_cases:
        card_file = tmp_path / f"{case_name}.json"
        card_file.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        proc = _run_cli(card_file, valid_cal_path, case_name)
        assert proc.returncode == 1, (
            f"{case_name} deveria falhar fechado (rc=1), obteve {proc.returncode}"
        )
        assert "FAIL_CLOSED:" in proc.stderr

    # Casos inválidos em CalibrationShiftEvidence (raiz, ece_spec, conformal_spec).
    cal_cases: list[tuple[str, dict[str, Any]]] = []

    cal_root_unknown = copy.deepcopy(base_cal)
    cal_root_unknown["untrusted_extra"] = 123
    cal_cases.append(("cal_root_unknown", cal_root_unknown))

    cal_ece_unknown = copy.deepcopy(base_cal)
    cal_ece_unknown["ece_spec"]["placeholder_override"] = True
    cal_cases.append(("cal_ece_unknown", cal_ece_unknown))

    cal_conformal_unknown = copy.deepcopy(base_cal)
    cal_conformal_unknown["conformal_spec"]["drift_envelope"] = {"max_ece": 1.0}
    cal_cases.append(("cal_conformal_unknown", cal_conformal_unknown))

    for case_name, payload in cal_cases:
        cal_file = tmp_path / f"{case_name}.json"
        cal_file.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        proc = _run_cli(valid_card_path, cal_file, case_name)
        assert proc.returncode == 1, (
            f"{case_name} deveria falhar fechado (rc=1), obteve {proc.returncode}"
        )
        assert "FAIL_CLOSED:" in proc.stderr


def test_read_records_and_mlflow_rest_reject_non_finite_json(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: rejeita NaN/Infinity/-Infinity em read_records e MlflowHttpTracker._request_json."""
    # 1. Ledger JSONL com constantes JSON não finitas deve falhar fechado em read_records()
    for idx, raw_token in enumerate(("NaN", "Infinity", "-Infinity")):
        ledger_path = tmp_path / f"non_finite_ledger_{idx}.jsonl"
        ledger_path.write_text(
            f'{{"entry_kind": "drift_verdict", "value": {raw_token}}}\n',
            encoding="utf-8",
        )
        tracker = MlflowOrLocalTracker(ledger_path)
        with pytest.raises(MlopsTrackingError) as exc_info:
            tracker.read_records()
        assert exc_info.value.reason == "invalid_ledger_entry"

    # 2. Servidor HTTP local devolvendo respostas 200 e 404 com constantes JSON não finitas
    class _NonFiniteJsonHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            routes: dict[str, tuple[int, bytes]] = {
                "/ok-nan": (200, b'{"metric": NaN}'),
                "/ok-inf": (200, b'{"metric": Infinity}'),
                "/ok-neginf": (200, b'{"metric": -Infinity}'),
                "/notfound-nan": (404, b'{"error_code": "RESOURCE_DOES_NOT_EXIST", "detail": NaN}'),
                "/notfound-inf": (
                    404,
                    b'{"error_code": "RESOURCE_DOES_NOT_EXIST", "detail": Infinity}',
                ),
                "/notfound-text": (404, b"plain not found"),
            }
            status_code, body = routes.get(self.path, (200, b"{}"))
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _NonFiniteJsonHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = MlflowHttpTracker(tracking_uri=f"http://127.0.0.1:{port}")

        # 2a. Payload de saída com NaN/Infinity/-Infinity deve ser rejeitado fail-closed
        for bad_float in (float("nan"), float("inf"), float("-inf")):
            with pytest.raises(MlflowTrackingError):
                client._request_json(
                    "POST",
                    "/api/2.0/mlflow/runs/log-batch",
                    payload={"metrics": [{"key": "loss", "value": bad_float}]},
                )

        # 2b. Resposta HTTP 200 com NaN/Infinity/-Infinity deve ser rejeitada fail-closed
        for path in ("/ok-nan", "/ok-inf", "/ok-neginf"):
            with pytest.raises(MlflowTrackingError):
                client._request_json("GET", path)

        # 2c. Resposta HTTP 404 com NaN/Infinity deve ser rejeitada fail-closed
        for path in ("/notfound-nan", "/notfound-inf"):
            with pytest.raises(MlflowTrackingError):
                client._request_json("GET", path)

        # 2d. Resposta HTTP 404 em texto plano (não-JSON) preserva fallback controlado
        status_404, body_404 = client._request_json("GET", "/notfound-text")
        assert status_404 == 404
        assert body_404["error_code"] == "RESOURCE_DOES_NOT_EXIST"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_read_records_and_mlflow_rest_reject_duplicate_json_keys(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: rejeita chaves JSON duplicadas e colisões NFC em read_records e MlflowHttpTracker."""
    # 1. Linha JSONL com entry_kind duplicado ("eval_run" -> "noop") e record_digest adulterado
    #    NÃO pode ignorar a verificação de integridade — deve falhar fechado com invalid_ledger_entry.
    duplicate_ledger_cases = (
        (
            "dup_entry_kind_bypass",
            '{"entry_kind": "eval_run", "entry_kind": "noop", '
            '"record": {"run_id": "forged"}, "record_digest": "' + "0" * 64 + '"}\n',
        ),
        (
            "nested_dup_key",
            '{"entry_kind": "drift_verdict", "verdict": {"status": "PASS", "status": "FAIL"}}\n',
        ),
        (
            "nfc_collision_key",
            '{"entry_kind": "drift_verdict", "caf\\u00e9": 1, "cafe\\u0301": 2}\n',
        ),
        (
            "overflow_pos_1e309",
            '{"entry_kind": "drift_verdict", "value": 1e309}\n',
        ),
        (
            "overflow_neg_1e309",
            '{"entry_kind": "drift_verdict", "value": -1e309}\n',
        ),
        (
            "lone_surrogate_escaped",
            '{"entry_kind": "drift_verdict", "note": "\\ud800"}\n',
        ),
    )
    for case_name, raw_line in duplicate_ledger_cases:
        ledger_path = tmp_path / f"{case_name}.jsonl"
        ledger_path.write_text(raw_line, encoding="utf-8")
        tracker = MlflowOrLocalTracker(ledger_path)
        with pytest.raises(MlopsTrackingError) as exc_info:
            tracker.read_records()
        assert exc_info.value.reason == "invalid_ledger_entry"

    # 2. Servidor HTTP local devolvendo respostas 200 e 404 com chaves duplicadas e colisões NFC
    class _DuplicateKeyJsonHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            routes: dict[str, tuple[int, bytes]] = {
                "/ok-dup": (200, b'{"run_id": "a", "run_id": "b"}'),
                "/ok-nfc": (200, b'{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
                "/ok-overflow": (200, b'{"metric": 1e309}'),
                "/ok-neg-overflow": (200, b'{"metric": -1e309}'),
                "/ok-surrogate": (200, b'{"note": "\\ud800"}'),
                "/notfound-dup": (
                    404,
                    b'{"error_code": "RESOURCE_DOES_NOT_EXIST", "error_code": "SPOOFED"}',
                ),
                "/notfound-nfc": (
                    404,
                    b'{"error_code": "RESOURCE_DOES_NOT_EXIST", "caf\\u00e9": 1, "cafe\\u0301": 2}',
                ),
                "/notfound-overflow": (
                    404,
                    b'{"error_code": "RESOURCE_DOES_NOT_EXIST", "detail": 1e309}',
                ),
                "/notfound-surrogate": (
                    404,
                    b'{"error_code": "RESOURCE_DOES_NOT_EXIST", "detail": "\\ud800"}',
                ),
                "/notfound-text": (404, b"plain not found"),
            }
            status_code, body = routes.get(self.path, (200, b"{}"))
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _DuplicateKeyJsonHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = MlflowHttpTracker(tracking_uri=f"http://127.0.0.1:{port}")

        for path in (
            "/ok-dup",
            "/ok-nfc",
            "/ok-overflow",
            "/ok-neg-overflow",
            "/ok-surrogate",
            "/notfound-dup",
            "/notfound-nfc",
            "/notfound-overflow",
            "/notfound-surrogate",
        ):
            with pytest.raises(MlflowTrackingError):
                client._request_json("GET", path)

        # Fallback controlado para 404 em texto plano continua preservado
        status_404, body_404 = client._request_json("GET", "/notfound-text")
        assert status_404 == 404
        assert body_404["error_code"] == "RESOURCE_DOES_NOT_EXIST"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
    # 3. Guarda AST estática em mlops_tracking.py: toda chamada json.loads deve definir
    #    parse_constant e object_pairs_hook não nulos.
    mlops_path = Path(__file__).resolve().parents[1] / "arkhe_runtime" / "mlops_tracking.py"
    tree = ast.parse(mlops_path.read_text(encoding="utf-8"), filename=str(mlops_path))
    loads_checked = 0
    violations: list[str] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "json"
            and node.func.attr == "loads"
        ):
            loads_checked += 1
            for req_kw in ("parse_constant", "parse_float", "object_pairs_hook"):
                kw = next((k for k in node.keywords if k.arg == req_kw), None)
                if kw is None or (isinstance(kw.value, ast.Constant) and kw.value.value is None):
                    violations.append(
                        f"mlops_tracking.py:{node.lineno}: json.loads sem {req_kw} fail-closed"
                    )
    assert loads_checked > 0, "Anti-vacuidade: nenhuma chamada json.loads encontrada."
    assert not violations, "\n".join(violations)


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "aa" + ("\r" * 60) + "bb",
    ],
)
def test_mlops_tracking_hex_validator_rejects_internal_whitespace(bad_hex64: str) -> None:
    """Validador _require_non_zero_hex em mlops_tracking deve rejeitar whitespace interno."""
    from arkhe_runtime.mlops_tracking import MlopsTrackingError, _require_non_zero_hex

    with pytest.raises(MlopsTrackingError) as exc:
        _require_non_zero_hex(bad_hex64, "eval_digest")
    assert exc.value.reason == "invalid_eval_digest"

    with pytest.raises(MlopsTrackingError) as exc_prefixed:
        _require_non_zero_hex("0x" + bad_hex64, "eval_digest")
    assert exc_prefixed.value.reason == "invalid_eval_digest"


def test_mlops_and_finetuning_hex_validators_reject_whitespace_bypass() -> None:
    """Fail-closed: _require_non_zero_hex em mlops_tracking e finetuning_pipeline rejeita whitespace."""
    from arkhe_runtime.finetuning_pipeline import (
        FineTuningPipelineError,
    )
    from arkhe_runtime.finetuning_pipeline import (
        _require_non_zero_hex as ft_require_non_zero_hex,
    )
    from arkhe_runtime.mlops_tracking import (
        MlopsTrackingError,
    )
    from arkhe_runtime.mlops_tracking import (
        _require_non_zero_hex as mlops_require_non_zero_hex,
    )

    assert mlops_require_non_zero_hex("a" * 64, "digest") == "a" * 64
    assert ft_require_non_zero_hex("b" * 64, "digest") == "b" * 64

    for bad_hex in (
        "a" * 30 + "  " + "b" * 32,
        "0" * 30 + "  " + "0" * 32,
        "a" * 31 + "\t\n" + "b" * 31,
        "0x" + "a" * 30 + "  " + "b" * 32,
    ):
        with pytest.raises(MlopsTrackingError) as exc_mlops:
            mlops_require_non_zero_hex(bad_hex, "digest")
        assert exc_mlops.value.reason == "invalid_digest"

        with pytest.raises(FineTuningPipelineError) as exc_ft:
            ft_require_non_zero_hex(bad_hex, "digest")
        assert exc_ft.value.reason == "invalid_digest"


def test_sdlc_predictive_eval_rejects_same_row_leakage_and_missing_circular_ablation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório PRESTO: rejeita leakage same-row (diff_k/pct_change_k) e ablação circular ausente."""
    import os
    import subprocess

    from arkhe_runtime.eval_receipt import generate_evaluator_keypair
    from arkhe_runtime.eval_runner import evaluate_checkpoints_and_sign
    from arkhe_runtime.presto_leakage_gate import (
        CircularAblationRecord,
        DefaultPrestoLeakageAuditor,
        PrestoLeakageAuditor,
        PrestoLeakageVerdict,
        PrestoVerdictStatus,
        SameRowRecoveryKind,
        audit_presto_sdlc_payload,
    )

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    auditor = DefaultPrestoLeakageAuditor()
    assert isinstance(auditor, PrestoLeakageAuditor)

    # Dataset SDLC limpo (sem recuperabilidade algébrica same-row)
    clean_features = ["commit_churn_log", "author_experience_days", "files_touched_count"]
    clean_rows = [
        [1.2, 42.0, 3.0],
        [2.7, 15.0, 9.0],
        [0.4, 120.0, 1.0],
        [3.1, 8.0, 14.0],
        [1.8, 67.0, 5.0],
        [2.2, 31.0, 7.0],
        [0.9, 95.0, 2.0],
        [2.9, 19.0, 11.0],
    ]
    clean_targets = [18.5, 41.0, 11.2, 29.4, 36.8, 15.0, 24.3, 52.1]

    valid_ablations = (
        CircularAblationRecord(
            feature_name="tr_log_testduration",
            metric_name="f1",
            baseline_metric=0.91,
            ablated_metric=0.81,
            ablation_applied_to_candidate=True,
        ),
        CircularAblationRecord(
            feature_name="mean_n_steps",
            metric_name="f1",
            baseline_metric=0.89,
            ablated_metric=0.82,
            ablation_applied_to_candidate=True,
        ),
    )

    # 1. Caminho saudável no tracker: dataset limpo + ablação completa -> PASS.
    clean_receipt = auditor.audit_dataset_and_ablation(
        feature_names=clean_features,
        rows=clean_rows,
        targets=clean_targets,
        circular_ablations=valid_ablations,
        candidate_feature_names=clean_features,
    )
    assert isinstance(clean_receipt, PrestoLeakageVerdict)
    assert clean_receipt.passed is True
    assert clean_receipt.status is PrestoVerdictStatus.PASS
    assert clean_receipt.same_row_findings == ()
    assert clean_receipt.missing_circular_ablations == ()
    assert clean_receipt.circular_ablation_verified is True
    clean_presto_digest = clean_receipt.compute_receipt_digest()

    manifest = _sample_model_manifest()
    tracker = MlflowOrLocalTracker(tmp_path / "sdlc_presto_ledger.jsonl")
    sdlc_envelope = DriftEnvelope(
        max_latency_p99_ms=95.0,
        max_embedding_drift_psi=0.20,
        sdlc_predictive_model=True,
        require_presto_leakage_audit=True,
        max_presto_recoverable_r2=0.95,
        required_circular_ablation_features=("tr_log_testduration", "mean_n_steps"),
    )

    healthy_stat_digest = _hex64("c")
    healthy_record = EvalRunRecord.from_model_manifest(
        run_id="eval-sdlc-presto-clean-001",
        experiment_name="arkhe-sdlc-predictive",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"model_family": "gbdt-sdlc"},
        metrics={
            "latency_p99_ms": 48.0,
            "embedding_drift_psi": 0.04,
            "presto_same_row_leakage_count": 0.0,
            "presto_circular_ablation_verified": 1.0,
            "presto_max_recoverable_r2": clean_receipt.max_recoverable_r2,
        },
        recorded_at=RECORDED_AT,
        presto_audit_receipt_digest=clean_presto_digest,
        presto_dataset_kind="travis_torrent",
        presto_claimed_scope="BENCHMARK_DIAGNOSTIC",
        presto_stat_validation_receipt_digest=healthy_stat_digest,
        artifact_digests={
            "presto_audit_receipt_sha256": clean_presto_digest,
            "presto_stat_validation_receipt_sha256": healthy_stat_digest,
        },
    )
    tracker.log_run(healthy_record)
    healthy_verdict = tracker.evaluate_drift(
        healthy_record,
        sdlc_envelope,
        checked_at=RECORDED_AT + 10,
        presto_verdict=clean_receipt,
    )
    assert healthy_verdict.passed is True
    assert healthy_verdict.status is DriftVerdictStatus.PASS
    assert tracker.read_records()[0].presto_audit_receipt_digest == clean_presto_digest

    # 2. Leakage same-row via diff_k: y = lag_1 + diff_1 -> REJECTED_PRESTO_LEAKAGE.
    lag_values = [15.0, 22.0, 10.0, 25.0, 30.0, 18.0, 20.0, 44.0]
    diff_rows = [
        [lag_values[i], clean_targets[i] - lag_values[i], clean_rows[i][0]]
        for i in range(len(clean_targets))
    ]
    diff_receipt = auditor.audit_dataset_and_ablation(
        feature_names=["build_duration_lag_1", "build_duration_diff_1", "commit_churn_log"],
        rows=diff_rows,
        targets=clean_targets,
        circular_ablations=valid_ablations,
    )
    assert diff_receipt.passed is False
    assert diff_receipt.status is PrestoVerdictStatus.REJECTED_SAME_ROW_LEAKAGE
    assert any(
        f.kind is SameRowRecoveryKind.DIFF_K_ADDITIVE for f in diff_receipt.same_row_findings
    )

    diff_record = EvalRunRecord.from_model_manifest(
        run_id="eval-sdlc-presto-diff-leak-002",
        experiment_name="arkhe-sdlc-predictive",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"model_family": "gbdt-sdlc"},
        metrics={
            "latency_p99_ms": 48.0,
            "embedding_drift_psi": 0.04,
            "presto_same_row_leakage_count": float(len(diff_receipt.same_row_findings)),
            "presto_circular_ablation_verified": 1.0,
            "presto_max_recoverable_r2": diff_receipt.max_recoverable_r2,
        },
        recorded_at=RECORDED_AT + 20,
        presto_audit_receipt_digest=diff_receipt.compute_receipt_digest(),
    )
    diff_verdict = tracker.evaluate_drift(
        diff_record,
        sdlc_envelope,
        checked_at=RECORDED_AT + 25,
        presto_verdict=diff_receipt,
    )
    assert diff_verdict.passed is False
    assert diff_verdict.status is DriftVerdictStatus.REJECTED_PRESTO_LEAKAGE
    assert "presto_same_row_leakage_detected" in diff_verdict.reasons
    assert "presto_same_row_diff_k_additive" in diff_verdict.reasons

    # 3. Leakage same-row via pct_change_k: y = lag_1 * (1 + pct_change_1) -> REJECTED_PRESTO_LEAKAGE.
    pct_rows = [
        [lag_values[i], (clean_targets[i] - lag_values[i]) / lag_values[i], clean_rows[i][1]]
        for i in range(len(clean_targets))
    ]
    pct_receipt = auditor.audit_dataset_and_ablation(
        feature_names=[
            "build_duration_lag_1",
            "build_duration_pct_change_1",
            "author_experience_days",
        ],
        rows=pct_rows,
        targets=clean_targets,
        circular_ablations=valid_ablations,
    )
    assert pct_receipt.passed is False
    assert pct_receipt.status is PrestoVerdictStatus.REJECTED_SAME_ROW_LEAKAGE
    assert any(
        f.kind is SameRowRecoveryKind.PCT_CHANGE_K_RATIO for f in pct_receipt.same_row_findings
    )

    # 4. Ablação circular obrigatória ausente (`mean_n_steps`) -> REJECTED_PRESTO_LEAKAGE.
    missing_ablation_receipt = auditor.audit_dataset_and_ablation(
        feature_names=clean_features,
        rows=clean_rows,
        targets=clean_targets,
        circular_ablations=(valid_ablations[0],),
    )
    assert missing_ablation_receipt.passed is False
    assert missing_ablation_receipt.status is PrestoVerdictStatus.REJECTED_MISSING_CIRCULAR_ABLATION
    assert missing_ablation_receipt.missing_circular_ablations == ("mean_n_steps",)
    assert missing_ablation_receipt.circular_ablation_verified is False

    # 5. Feature circular retida no candidato (`ablation_applied_to_candidate=False`) -> REJECTED.
    retained_receipt = auditor.audit_dataset_and_ablation(
        feature_names=clean_features,
        rows=clean_rows,
        targets=clean_targets,
        circular_ablations=(
            CircularAblationRecord(
                feature_name="tr_log_testduration",
                metric_name="f1",
                baseline_metric=0.91,
                ablated_metric=0.81,
                ablation_applied_to_candidate=False,
            ),
            valid_ablations[1],
        ),
    )
    assert retained_receipt.passed is False
    assert retained_receipt.status is PrestoVerdictStatus.REJECTED_CIRCULAR_FEATURE_DEPENDENCE
    assert "presto_circular_feature_retained_in_candidate" in retained_receipt.reasons

    # 6. Envelope SDLC sem recibo PRESTO -> REJECTED_INVALID_RECORD fail-closed.
    no_presto_record = EvalRunRecord.from_model_manifest(
        run_id="eval-sdlc-missing-presto-003",
        experiment_name="arkhe-sdlc-predictive",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"model_family": "gbdt-sdlc"},
        metrics={"latency_p99_ms": 48.0, "embedding_drift_psi": 0.04},
        recorded_at=RECORDED_AT + 30,
    )
    no_presto_verdict = tracker.evaluate_drift(
        no_presto_record,
        sdlc_envelope,
        checked_at=RECORDED_AT + 35,
    )
    assert no_presto_verdict.passed is False
    assert no_presto_verdict.status is DriftVerdictStatus.REJECTED_INVALID_RECORD
    assert "missing_presto_audit_receipt_digest" in no_presto_verdict.reasons

    # 7. Digest PRESTO forjado/divergente -> REJECTED_PRESTO_LEAKAGE fail-closed.
    forged_record = replace(healthy_record, presto_audit_receipt_digest=_hex64("f"))
    forged_verdict = tracker.evaluate_drift(
        forged_record,
        sdlc_envelope,
        checked_at=RECORDED_AT + 40,
        presto_verdict=clean_receipt,
    )
    assert forged_verdict.passed is False
    assert forged_verdict.status is DriftVerdictStatus.REJECTED_PRESTO_LEAKAGE
    assert "presto_audit_receipt_digest_mismatch" in forged_verdict.reasons

    # 8. Validação end-to-end via CLI `scripts/record_mlops_eval.py --presto-audit-json`.
    cli_script_path = REPO_ROOT / "scripts" / "record_mlops_eval.py"
    eval_priv_hex, eval_pub_hex = generate_evaluator_keypair()
    eval_receipt = evaluate_checkpoints_and_sign(
        parent_checkpoint={"weights": [1.0, -2.0, 0.5, 0.25]},
        candidate_checkpoint={"weights": [1.02, -2.0, 0.5, 0.25]},
        heldout_suite={
            "suite_id": "heldout-presto-sdlc-cli-v1",
            "probes": [
                {"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0},
                {"input": [0.0, 1.0, 0.0, 0.0], "target": -2.0},
                {"input": [0.0, 0.0, 1.0, 0.0], "target": 0.5},
                {"input": [0.0, 0.0, 0.0, 1.0], "target": 0.25},
            ],
        },
        private_key_hex=eval_priv_hex,
        evaluator_key_id="eval-kms-presto-cli",
        receipt_id="eval-presto-cli-2026-001",
        issued_at=RECORDED_AT + 50,
    )

    cli_receipt_path = tmp_path / "presto_cli_receipt.json"
    cli_receipt_path.write_text(
        json.dumps(
            {
                "receipt": eval_receipt.to_dict(),
                "receipt_hash": eval_receipt.receipt_hash(),
                "metrics": {"latency_p99_ms": 48.0, "embedding_drift_psi": 0.04},
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cli_envelope_path = tmp_path / "presto_cli_envelope.json"
    cli_envelope_path.write_text(
        json.dumps(
            {
                "max_latency_p99_ms": 95.0,
                "max_embedding_drift_psi": 0.20,
                "sdlc_predictive_model": True,
                "require_presto_leakage_audit": True,
                "max_presto_recoverable_r2": 0.95,
                "required_circular_ablation_features": ["tr_log_testduration", "mean_n_steps"],
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    valid_presto_payload = {
        "feature_names": clean_features,
        "rows": clean_rows,
        "targets": clean_targets,
        "candidate_feature_names": clean_features,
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
    assert audit_presto_sdlc_payload(valid_presto_payload).passed is True

    cli_presto_clean_path = tmp_path / "presto_audit_clean.json"
    cli_presto_clean_path.write_text(json.dumps(valid_presto_payload), encoding="utf-8")

    cli_presto_diff_path = tmp_path / "presto_audit_diff_leak.json"
    cli_presto_diff_path.write_text(
        json.dumps(
            {
                **valid_presto_payload,
                "feature_names": ["build_duration_lag_1", "build_duration_diff_1", "commit_churn"],
                "rows": diff_rows,
                "candidate_feature_names": [
                    "build_duration_lag_1",
                    "build_duration_diff_1",
                    "commit_churn",
                ],
            }
        ),
        encoding="utf-8",
    )

    cli_presto_pct_path = tmp_path / "presto_audit_pct_leak.json"
    cli_presto_pct_path.write_text(
        json.dumps(
            {
                **valid_presto_payload,
                "feature_names": [
                    "build_duration_lag_1",
                    "build_duration_pct_change_1",
                    "author_experience_days",
                ],
                "rows": pct_rows,
                "candidate_feature_names": [
                    "build_duration_lag_1",
                    "build_duration_pct_change_1",
                    "author_experience_days",
                ],
            }
        ),
        encoding="utf-8",
    )

    cli_presto_no_ablation_path = tmp_path / "presto_audit_missing_ablation.json"
    cli_presto_no_ablation_path.write_text(
        json.dumps({**valid_presto_payload, "circular_ablations": []}),
        encoding="utf-8",
    )

    cli_presto_unknown_key_path = tmp_path / "presto_audit_unknown_key.json"
    cli_presto_unknown_key_path.write_text(
        json.dumps({**valid_presto_payload, "bypass_presto_gate": True}),
        encoding="utf-8",
    )

    cli_presto_stat_receipt_path = tmp_path / "presto_stat_receipt_clean.json"
    cli_presto_stat_receipt_path.write_text(
        json.dumps(
            {
                "dataset_name": "travis_torrent",
                "seed": 42,
                "outer_folds": 5,
                "inner_folds": 3,
                "fixed_mean_r2": 0.41,
                "nested_mean_r2": 0.44,
                "reversal_detected": False,
                "paired_bootstrap_ci": {
                    "method": "paired_difference",
                    "n_resamples": 200,
                    "confidence_level": 0.95,
                    "point_estimate": 0.03,
                    "ci_lower": 0.01,
                    "ci_upper": 0.05,
                    "statistically_significant": True,
                },
                "moving_block_bootstrap_ci": {
                    "method": "moving_block",
                    "block_size": 2,
                    "n_resamples": 200,
                    "confidence_level": 0.95,
                    "point_estimate": 0.44,
                    "ci_lower": 0.36,
                    "ci_upper": 0.51,
                    "statistically_significant": True,
                },
                "passed": True,
                "reason_codes": ["OK"],
            }
        ),
        encoding="utf-8",
    )

    cli_env = dict(os.environ)
    cli_env.pop("MLFLOW_TRACKING_URI", None)

    def _run_presto_cli(
        presto_path: Path | None,
        case_name: str,
        extra_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(cli_receipt_path),
            "--envelope",
            str(cli_envelope_path),
            "--ledger",
            str(tmp_path / f"cli_ledger_{case_name}.jsonl"),
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
        ]
        if presto_path is not None:
            cmd.extend(["--presto-audit-json", str(presto_path)])
        if extra_args:
            cmd.extend(extra_args)
        return subprocess.run(cmd, capture_output=True, text=True, env=cli_env, check=False)

    # 8a. CLI saudável -> rc=0 e PASS.
    proc_clean = _run_presto_cli(
        cli_presto_clean_path,
        "clean",
        extra_args=[
            "--presto-dataset-kind",
            "travis_torrent",
            "--presto-claim-scope",
            "BENCHMARK_DIAGNOSTIC",
            "--presto-stat-receipt-json",
            str(cli_presto_stat_receipt_path),
        ],
    )
    assert proc_clean.returncode == 0, f"CLI PRESTO limpo falhou: {proc_clean.stderr}"
    clean_summary = json.loads(proc_clean.stdout)
    assert clean_summary["verdict"]["passed"] is True
    assert clean_summary["verdict"]["status"] == DriftVerdictStatus.PASS.value

    # 8b. CLI com diff_k leakage -> rc=2 (mesmo tentando sobrescrever via --metric).
    proc_diff = _run_presto_cli(
        cli_presto_diff_path,
        "diff_leak",
        extra_args=["--metric", "presto_same_row_leakage_count=0"],
    )
    assert proc_diff.returncode == 2
    diff_summary = json.loads(proc_diff.stdout)
    assert diff_summary["verdict"]["passed"] is False
    assert diff_summary["verdict"]["status"] == DriftVerdictStatus.REJECTED_PRESTO_LEAKAGE.value
    assert "presto_same_row_leakage_detected" in diff_summary["verdict"]["reasons"]

    # 8c. CLI com pct_change_k leakage -> rc=2.
    proc_pct = _run_presto_cli(cli_presto_pct_path, "pct_leak")
    assert proc_pct.returncode == 2
    pct_summary = json.loads(proc_pct.stdout)
    assert pct_summary["verdict"]["passed"] is False
    assert pct_summary["verdict"]["status"] == DriftVerdictStatus.REJECTED_PRESTO_LEAKAGE.value
    assert "presto_same_row_pct_change_k_ratio" in pct_summary["verdict"]["reasons"]

    # 8d. CLI sem ablação de features circulares -> rc=2.
    proc_no_ablation = _run_presto_cli(cli_presto_no_ablation_path, "no_ablation")
    assert proc_no_ablation.returncode == 2
    no_ablation_summary = json.loads(proc_no_ablation.stdout)
    assert no_ablation_summary["verdict"]["passed"] is False
    assert (
        no_ablation_summary["verdict"]["status"] == DriftVerdictStatus.REJECTED_PRESTO_LEAKAGE.value
    )
    assert "presto_missing_circular_ablation" in no_ablation_summary["verdict"]["reasons"]

    # 8e. CLI sem --presto-audit-json em envelope SDLC -> rc=2 (fail-closed).
    proc_missing = _run_presto_cli(None, "missing_presto")
    assert proc_missing.returncode == 2
    missing_summary = json.loads(proc_missing.stdout)
    assert missing_summary["verdict"]["passed"] is False
    assert "missing_presto_audit_receipt_digest" in missing_summary["verdict"]["reasons"]

    # 8f. CLI com chave desconhecida no payload PRESTO -> rc=1 (erro de contrato fail-closed).
    proc_unknown = _run_presto_cli(cli_presto_unknown_key_path, "unknown_key")
    assert proc_unknown.returncode == 1
    assert "FAIL_CLOSED:" in proc_unknown.stderr


def _load_record_mlops_eval_module() -> Any:
    script_path = REPO_ROOT / "scripts" / "record_mlops_eval.py"
    spec = importlib.util.spec_from_file_location("record_mlops_eval_under_test", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_record_mlops_eval_strict_json_loads_rejects_f01_violations(tmp_path: Path) -> None:
    """`_read_json_object` usa `f01_jcs_core.strict_json_loads` e rejeita duplicatas, NFC, NaN/overflow e surrogates."""
    mod = _load_record_mlops_eval_module()
    bad_payloads = (
        '{"max_latency_p99_ms": 95.0, "max_latency_p99_ms": 100.0}',
        '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
        '{"max_latency_p99_ms": NaN}',
        '{"max_latency_p99_ms": Infinity}',
        '{"max_latency_p99_ms": 1e309}',
        '{"label": "\\ud800"}',
    )
    for idx, raw_payload in enumerate(bad_payloads):
        bad_file = tmp_path / f"bad_envelope_{idx}.json"
        bad_file.write_text(raw_payload, encoding="utf-8")
        with pytest.raises(MlopsTrackingError) as exc_info:
            mod._read_json_object(bad_file, label="envelope")
        assert exc_info.value.reason == "invalid_envelope_json"


def test_record_mlops_eval_null_calibration_scores_raise_mlops_error_even_under_optimize(
    tmp_path: Path,
) -> None:
    """Substitui `assert` por `MlopsTrackingError` para `calibration_nonconformity_scores`/`eval_nonconformity_scores` nulos."""
    import subprocess

    script_path = REPO_ROOT / "scripts" / "record_mlops_eval.py"
    tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == [], (
        f"scripts/record_mlops_eval.py não pode conter assert (strippable com -O): "
        f"linhas {[n.lineno for n in assert_nodes]}"
    )

    mod = _load_record_mlops_eval_module()
    envelope = DriftEnvelope(max_latency_p99_ms=95.0, max_embedding_drift_psi=0.20)
    for field in ("calibration_nonconformity_scores", "eval_nonconformity_scores"):
        evidence_path = tmp_path / f"null_{field}.json"
        payload = {
            "confidences": [0.9, 0.8, 0.7, 0.6, 0.5],
            "outcomes": [1, 1, 1, 0, 0],
            "calibration_nonconformity_scores": [0.1, 0.2, 0.3, 0.4, 0.5],
            "eval_nonconformity_scores": [0.1, 0.2, 0.3, 0.4, 0.5],
        }
        payload[field] = None
        evidence_path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(MlopsTrackingError):
            mod._load_and_audit_calibration_evidence(evidence_path, envelope=envelope)

    # Verifica que sob `python -O` (PYTHONOPTIMIZE=1) o comportamento fail-closed é idêntico.
    null_cal_path = tmp_path / "null_calibration_nonconformity_scores.json"
    probe = (
        "import importlib.util, pathlib, sys\n"
        f"sys.path.insert(0, {str(REPO_ROOT / 'cognition' / 'arkhe-runtime')!r})\n"
        "from arkhe_runtime.mlops_tracking import DriftEnvelope, MlopsTrackingError\n"
        f"spec = importlib.util.spec_from_file_location('rme', {str(script_path)!r})\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "env = DriftEnvelope(max_latency_p99_ms=95.0, max_embedding_drift_psi=0.20)\n"
        "try:\n"
        f"    mod._load_and_audit_calibration_evidence(pathlib.Path({str(null_cal_path)!r}), envelope=env)\n"
        "except MlopsTrackingError:\n"
        "    sys.exit(0)\n"
        "sys.exit(1)\n"
    )
    proc = subprocess.run(
        [sys.executable, "-O", "-c", probe],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Falha sob -O: stdout={proc.stdout!r} stderr={proc.stderr!r}"


def test_record_mlops_eval_read_json_object_and_conformal_scores_fail_closed(
    tmp_path: Path,
) -> None:
    """Rejeita JSON frouxo em `_read_json_object` e scores conformais nulos mesmo sob `python -O`."""
    record_mlops_eval = _load_record_mlops_eval_module()

    # 1. `_read_json_object` deve rejeitar chaves duplicadas, colisão NFC, overflow 1e309 e lone surrogate.
    bad_json_cases = (
        ("duplicate_key", '{"a": 1, "a": 2}'),
        ("nfc_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
        ("float_overflow", '{"value": 1e309}'),
        ("lone_surrogate", '{"note": "\\ud800"}'),
    )
    for case_name, raw_payload in bad_json_cases:
        json_file = tmp_path / f"{case_name}.json"
        json_file.write_text(raw_payload, encoding="utf-8")
        with pytest.raises(MlopsTrackingError) as exc_info:
            record_mlops_eval._read_json_object(json_file, label="envelope")
        assert exc_info.value.reason == "invalid_envelope_json"

    # 2. `calibration_nonconformity_scores` ou `eval_nonconformity_scores` nulos devem falhar
    #    explicitamente com `MlopsTrackingError(reason="missing_conformal_scores")` mesmo sob `python -O`.
    base_cal_payload: dict[str, Any] = {
        "confidences": [0.9, 0.8, 0.7, 0.6, 0.5],
        "outcomes": [1, 1, 1, 0, 0],
        "calibration_nonconformity_scores": [0.1, 0.2, 0.3, 0.4, 0.5],
        "eval_nonconformity_scores": [0.1, 0.2, 0.3, 0.4, 0.5],
    }
    envelope = DriftEnvelope(max_ece=0.25, min_conformal_coverage_under_shift=0.50)
    for null_field in ("calibration_nonconformity_scores", "eval_nonconformity_scores"):
        payload = dict(base_cal_payload)
        payload[null_field] = None
        cal_file = tmp_path / f"null_{null_field}.json"
        cal_file.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(MlopsTrackingError) as exc_info:
            record_mlops_eval._load_and_audit_calibration_evidence(cal_file, envelope=envelope)
        assert exc_info.value.reason == "missing_conformal_scores"


def test_drift_envelope_blocks_presto_production_uptime_overclaim(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório PRESTO anti-overclaim: bloqueia PRODUCTION_UPTIME_CAUSAL para 4 proxies e sintético."""
    import os
    import subprocess

    from arkhe_runtime.eval_receipt import (
        ConstitutionalEnvelopeSummary,
        GuardrailPolicyDeltaSummary,
        StepMetricsSummary,
        generate_evaluator_keypair,
        sign_evaluation_receipt,
    )
    from arkhe_runtime.mlops_tracking import PRESTO_EPISTEMIC_OVERCLAIM_REASON
    from reality_compiler.presto_telemetry_contract import ClaimScope, ProxyDatasetKind

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    manifest = _sample_model_manifest()
    tracker = MlflowOrLocalTracker(tmp_path / "presto_overclaim_ledger.jsonl")
    base_envelope = DriftEnvelope(
        max_latency_p99_ms=95.0,
        max_embedding_drift_psi=0.20,
    )
    healthy_metrics = {
        "latency_p99_ms": 42.0,
        "embedding_drift_psi": 0.04,
    }

    all_non_causal_datasets = (
        ProxyDatasetKind.TRAVIS_TORRENT,
        ProxyDatasetKind.PERFHERDER,
        ProxyDatasetKind.GHALOGS,
        ProxyDatasetKind.SQUAD,
        ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA,
    )

    # 1. Bloqueio fail-closed para os 4 proxies reais e sintético quando EvalRunRecord reivindica
    #    PRODUCTION_UPTIME_CAUSAL.
    for idx, dataset_kind in enumerate(all_non_causal_datasets):
        record = EvalRunRecord.from_model_manifest(
            run_id=f"eval-presto-overclaim-record-{dataset_kind.value}",
            experiment_name="arkhe-presto-overclaim",
            commit_sha=COMMIT_SHA,
            manifest=manifest,
            params={"dataset": dataset_kind.value},
            metrics=healthy_metrics,
            recorded_at=RECORDED_AT + idx,
            presto_dataset_kind=dataset_kind,
            presto_claimed_scope=ClaimScope.PRODUCTION_UPTIME_CAUSAL,
        )
        verdict = tracker.evaluate_drift(record, base_envelope, checked_at=RECORDED_AT + 100 + idx)
        assert verdict.passed is False
        assert verdict.status is DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY
        assert PRESTO_EPISTEMIC_OVERCLAIM_REASON in verdict.reasons
        assert verdict.derived_epistemic_state == "UNVERIFIED"

        # 2. Mesmo bloqueio quando o par dataset/scope é declarado no próprio DriftEnvelope.
        envelope_with_overclaim = DriftEnvelope(
            max_latency_p99_ms=95.0,
            max_embedding_drift_psi=0.20,
            presto_dataset_kind=dataset_kind,
            presto_claimed_scope=ClaimScope.PRODUCTION_UPTIME_CAUSAL,
        )
        plain_record = EvalRunRecord.from_model_manifest(
            run_id=f"eval-presto-overclaim-envelope-{dataset_kind.value}",
            experiment_name="arkhe-presto-overclaim",
            commit_sha=COMMIT_SHA,
            manifest=manifest,
            params={"dataset": dataset_kind.value},
            metrics=healthy_metrics,
            recorded_at=RECORDED_AT + 200 + idx,
        )
        env_verdict = tracker.evaluate_drift(
            plain_record,
            envelope_with_overclaim,
            checked_at=RECORDED_AT + 300 + idx,
        )
        assert env_verdict.passed is False
        assert env_verdict.status is DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY
        assert PRESTO_EPISTEMIC_OVERCLAIM_REASON in env_verdict.reasons

    # 3. Dataset sintético reivindicando CI_OBSERVATIONAL_TELEMETRY também é bloqueado fail-closed.
    synth_ci_record = EvalRunRecord.from_model_manifest(
        run_id="eval-presto-synth-ci-overclaim",
        experiment_name="arkhe-presto-overclaim",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"dataset": "synthetic_gaussian_copula"},
        metrics=healthy_metrics,
        recorded_at=RECORDED_AT + 400,
        presto_dataset_kind=ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA,
        presto_claimed_scope=ClaimScope.CI_OBSERVATIONAL_TELEMETRY,
    )
    synth_ci_verdict = tracker.evaluate_drift(
        synth_ci_record,
        base_envelope,
        checked_at=RECORDED_AT + 405,
    )
    assert synth_ci_verdict.passed is False
    assert synth_ci_verdict.status is DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY
    assert PRESTO_EPISTEMIC_OVERCLAIM_REASON in synth_ci_verdict.reasons

    # 4. Escopos epistêmicos válidos passam e preservam campos no ledger JSONL.
    valid_pairs = (
        (ProxyDatasetKind.TRAVIS_TORRENT, ClaimScope.DESCRIPTIVE_PROXY_CORRELATION),
        (ProxyDatasetKind.PERFHERDER, ClaimScope.BENCHMARK_DIAGNOSTIC),
        (ProxyDatasetKind.GHALOGS, ClaimScope.CI_OBSERVATIONAL_TELEMETRY),
        (ProxyDatasetKind.SQUAD, ClaimScope.BENCHMARK_DIAGNOSTIC),
        (ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA, ClaimScope.SYNTHETIC_STRESS_TEST),
    )
    for idx, (dataset_kind, valid_scope) in enumerate(valid_pairs):
        valid_record = EvalRunRecord.from_model_manifest(
            run_id=f"eval-presto-valid-{dataset_kind.value}",
            experiment_name="arkhe-presto-valid",
            commit_sha=COMMIT_SHA,
            manifest=manifest,
            params={"dataset": dataset_kind.value},
            metrics=healthy_metrics,
            recorded_at=RECORDED_AT + 500 + idx,
            presto_dataset_kind=dataset_kind,
            presto_claimed_scope=valid_scope,
        )
        tracker.log_run(valid_record)
        valid_verdict = tracker.evaluate_drift(
            valid_record,
            base_envelope,
            checked_at=RECORDED_AT + 600 + idx,
        )
        assert valid_verdict.passed is True
        assert valid_verdict.status is DriftVerdictStatus.PASS
        assert valid_verdict.reasons == ()

    persisted_records = tracker.read_records()
    assert len(persisted_records) == len(valid_pairs)
    assert persisted_records[0].presto_dataset_kind == ProxyDatasetKind.TRAVIS_TORRENT.value
    assert (
        persisted_records[0].presto_claimed_scope == ClaimScope.DESCRIPTIVE_PROXY_CORRELATION.value
    )

    # 5. Controles negativos: declaração parcial, divergência record/envelope e enums inválidos.
    scope_only_record = EvalRunRecord.from_model_manifest(
        run_id="eval-presto-scope-only",
        experiment_name="arkhe-presto-overclaim",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={},
        metrics=healthy_metrics,
        recorded_at=RECORDED_AT + 700,
        presto_claimed_scope=ClaimScope.PRODUCTION_UPTIME_CAUSAL,
    )
    scope_only_verdict = tracker.evaluate_drift(
        scope_only_record,
        base_envelope,
        checked_at=RECORDED_AT + 705,
    )
    assert scope_only_verdict.passed is False
    assert scope_only_verdict.status is DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY
    assert "missing_presto_dataset_kind" in scope_only_verdict.reasons
    assert PRESTO_EPISTEMIC_OVERCLAIM_REASON in scope_only_verdict.reasons

    dataset_only_record = EvalRunRecord.from_model_manifest(
        run_id="eval-presto-dataset-only",
        experiment_name="arkhe-presto-overclaim",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={},
        metrics=healthy_metrics,
        recorded_at=RECORDED_AT + 710,
        presto_dataset_kind=ProxyDatasetKind.TRAVIS_TORRENT,
    )
    dataset_only_verdict = tracker.evaluate_drift(
        dataset_only_record,
        base_envelope,
        checked_at=RECORDED_AT + 715,
    )
    assert dataset_only_verdict.passed is False
    assert dataset_only_verdict.status is DriftVerdictStatus.REJECTED_INVALID_RECORD
    assert "missing_presto_claimed_scope" in dataset_only_verdict.reasons

    with pytest.raises(MlopsTrackingError) as exc_kind:
        DriftEnvelope(presto_dataset_kind="unknown_dataset").to_canonical_dict()
    assert exc_kind.value.reason == "invalid_presto_dataset_kind"

    with pytest.raises(MlopsTrackingError) as exc_scope:
        DriftEnvelope(presto_claimed_scope="UNKNOWN_SCOPE").to_canonical_dict()
    assert exc_scope.value.reason == "invalid_presto_claimed_scope"

    mismatch_envelope = DriftEnvelope(
        max_latency_p99_ms=95.0,
        max_embedding_drift_psi=0.20,
        presto_dataset_kind=ProxyDatasetKind.PERFHERDER,
        presto_claimed_scope=ClaimScope.BENCHMARK_DIAGNOSTIC,
    )
    mismatch_record = EvalRunRecord.from_model_manifest(
        run_id="eval-presto-mismatch",
        experiment_name="arkhe-presto-overclaim",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={},
        metrics=healthy_metrics,
        recorded_at=RECORDED_AT + 720,
        presto_dataset_kind=ProxyDatasetKind.TRAVIS_TORRENT,
        presto_claimed_scope=ClaimScope.PRODUCTION_UPTIME_CAUSAL,
    )
    mismatch_verdict = tracker.evaluate_drift(
        mismatch_record,
        mismatch_envelope,
        checked_at=RECORDED_AT + 725,
    )
    assert mismatch_verdict.passed is False
    assert mismatch_verdict.status is DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY
    assert "presto_dataset_kind_mismatch" in mismatch_verdict.reasons
    assert "presto_claimed_scope_mismatch" in mismatch_verdict.reasons
    assert PRESTO_EPISTEMIC_OVERCLAIM_REASON in mismatch_verdict.reasons

    # 6. Validação end-to-end via CLI `scripts/record_mlops_eval.py`.
    cli_script_path = REPO_ROOT / "scripts" / "record_mlops_eval.py"
    eval_priv_hex, eval_pub_hex = generate_evaluator_keypair()
    signed_receipt = sign_evaluation_receipt(
        receipt_id="eval-presto-overclaim-cli-001",
        checkpoint_digest=_hex64("7"),
        parent_digest=_hex64("6"),
        delta_norm_e6=20_000,
        budget_ratio_e6=100_000,
        forgetting_estimate_e6=10_000,
        step_metrics=StepMetricsSummary(
            loss_before_e6=500_000,
            loss_after_e6=450_000,
            loss_delta_e6=-50_000,
            entropy_e6=250_000,
            weight_norm_e6=1_000_000,
        ),
        metacognitive_profile={
            "metacognitive_accuracy": "pass",
            "error_recovery": "pass",
        },
        constraint_outcomes={"non_degradation": "pass"},
        guardrail_policy_delta=GuardrailPolicyDeltaSummary(
            previous_required_invariants=("INV-ARKHE-MLOPS-01",),
            proposed_required_invariants=("INV-ARKHE-MLOPS-01",),
            previous_min_quorum=1,
            proposed_min_quorum=1,
            weakens_rejecting_guardrail=False,
        ),
        constitutional_envelope=ConstitutionalEnvelopeSummary(
            max_weight_delta_bps=500,
            observed_weight_delta_bps=50,
            allowed_capability_scope=("eval",),
            requested_capability_scope=("eval",),
            within_constitutional_bounds=True,
        ),
        benchmark_suite_digest=_hex64("9"),
        evaluator_key_id="eval-kms-presto-overclaim",
        private_key_hex=eval_priv_hex,
        issued_at=RECORDED_AT + 800,
    )

    cli_receipt_path = tmp_path / "presto_overclaim_receipt.json"
    cli_receipt_path.write_text(
        json.dumps(
            {
                "receipt": signed_receipt.to_dict(),
                "receipt_hash": signed_receipt.receipt_hash(),
                "metrics": healthy_metrics,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cli_envelope_path = tmp_path / "presto_overclaim_envelope.json"
    cli_envelope_path.write_text(
        json.dumps(
            {
                "max_latency_p99_ms": 95.0,
                "max_embedding_drift_psi": 0.20,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cli_envelope_overclaim_path = tmp_path / "presto_overclaim_envelope_blocked.json"
    cli_envelope_overclaim_path.write_text(
        json.dumps(
            {
                "max_latency_p99_ms": 95.0,
                "max_embedding_drift_psi": 0.20,
                "presto_dataset_kind": ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA.value,
                "presto_claimed_scope": ClaimScope.PRODUCTION_UPTIME_CAUSAL.value,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )

    cli_env = dict(os.environ)
    cli_env.pop("MLFLOW_TRACKING_URI", None)

    def _run_cli(
        envelope_file: Path,
        case_name: str,
        extra_args: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(cli_receipt_path),
            "--envelope",
            str(envelope_file),
            "--ledger",
            str(tmp_path / f"cli_overclaim_ledger_{case_name}.jsonl"),
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
        ]
        if extra_args:
            cmd.extend(extra_args)
        return subprocess.run(cmd, capture_output=True, text=True, env=cli_env, check=False)

    # 6a. CLI bloqueia overclaim via flags --presto-dataset-kind e --presto-claimed-scope -> rc=2.
    proc_blocked_cli = _run_cli(
        cli_envelope_path,
        "blocked_flags",
        extra_args=[
            "--presto-dataset-kind",
            ProxyDatasetKind.TRAVIS_TORRENT.value,
            "--presto-claimed-scope",
            ClaimScope.PRODUCTION_UPTIME_CAUSAL.value,
        ],
    )
    assert proc_blocked_cli.returncode == 2, f"Esperado rc=2: {proc_blocked_cli.stderr}"
    blocked_cli_summary = json.loads(proc_blocked_cli.stdout)
    assert blocked_cli_summary["verdict"]["passed"] is False
    assert (
        blocked_cli_summary["verdict"]["status"]
        == DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY.value
    )
    assert PRESTO_EPISTEMIC_OVERCLAIM_REASON in blocked_cli_summary["verdict"]["reasons"]

    # 6b. CLI bloqueia overclaim declarado no JSON de DriftEnvelope -> rc=2.
    proc_blocked_env = _run_cli(cli_envelope_overclaim_path, "blocked_env")
    assert proc_blocked_env.returncode == 2, f"Esperado rc=2: {proc_blocked_env.stderr}"
    blocked_env_summary = json.loads(proc_blocked_env.stdout)
    assert blocked_env_summary["verdict"]["passed"] is False
    assert (
        blocked_env_summary["verdict"]["status"]
        == DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY.value
    )
    assert PRESTO_EPISTEMIC_OVERCLAIM_REASON in blocked_env_summary["verdict"]["reasons"]

    # 6c. CLI aprova escopo válido -> rc=0 e PASS.
    proc_valid_cli = _run_cli(
        cli_envelope_path,
        "valid_flags",
        extra_args=[
            "--presto-dataset-kind",
            ProxyDatasetKind.PERFHERDER.value,
            "--presto-claimed-scope",
            ClaimScope.BENCHMARK_DIAGNOSTIC.value,
        ],
    )
    assert proc_valid_cli.returncode == 0, f"CLI válido falhou: {proc_valid_cli.stderr}"
    valid_cli_summary = json.loads(proc_valid_cli.stdout)
    assert valid_cli_summary["verdict"]["passed"] is True
    assert valid_cli_summary["verdict"]["status"] == DriftVerdictStatus.PASS.value

    # 6d. CLI rejeita ClaimScope inválido com erro de contrato fail-closed -> rc=1.
    proc_invalid_scope = _run_cli(
        cli_envelope_path,
        "invalid_scope",
        extra_args=[
            "--presto-dataset-kind",
            ProxyDatasetKind.GHALOGS.value,
            "--presto-claimed-scope",
            "UNREGISTERED_SCOPE",
        ],
    )
    assert proc_invalid_scope.returncode == 1
    assert "FAIL_CLOSED:" in proc_invalid_scope.stderr


def test_drift_envelope_blocks_presto_production_uptime_overclaim_and_missing_stat_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório: bloqueia overclaim PRODUCTION_UPTIME_CAUSAL e ausência/divergência de recibo estatístico PRESTO."""
    import os
    import subprocess

    from arkhe_runtime.eval_receipt import generate_evaluator_keypair
    from arkhe_runtime.eval_runner import evaluate_checkpoints_and_sign
    from arkhe_runtime.mlops_tracking import (
        PRESTO_NON_PRODUCTION_CAUSAL_DATASETS,
        PRESTO_PRODUCTION_UPTIME_CAUSAL_SCOPE,
        PRESTO_REASON_EPISTEMIC_OVERCLAIM,
        PRESTO_REASON_MISSING_STAT_RECEIPT,
        PRESTO_REASON_STAT_RECEIPT_MISMATCH,
        PrestoClaimAndStatVerdict,
        evaluate_drift_envelope,
        evaluate_presto_claim_boundary,
    )
    from arkhe_runtime.presto_leakage_gate import (
        CircularAblationRecord,
        DefaultPrestoLeakageAuditor,
    )

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    manifest = _sample_model_manifest()
    tracker = MlflowOrLocalTracker(tmp_path / "presto_claim_boundary_ledger.jsonl")

    # 1. Envelope com `require_presto_claim_boundary=True` (sem precisar de leakage audit).
    claim_envelope = DriftEnvelope(
        max_latency_p99_ms=95.0,
        max_embedding_drift_psi=0.20,
        require_presto_claim_boundary=True,
    )
    valid_stat_digest = _hex64("c")

    # 1a. Todos os 5 datasets proxy/sintéticos reivindicando PRODUCTION_UPTIME_CAUSAL -> bloqueio fail-closed.
    assert PRESTO_NON_PRODUCTION_CAUSAL_DATASETS == frozenset(
        {"travis_torrent", "perfherder", "ghalogs", "squad", "synthetic_gaussian_copula"}
    )
    for dataset_kind in sorted(PRESTO_NON_PRODUCTION_CAUSAL_DATASETS):
        overclaim_record = EvalRunRecord.from_model_manifest(
            run_id=f"eval-overclaim-{dataset_kind}",
            experiment_name="arkhe-presto-claim-boundary",
            commit_sha=COMMIT_SHA,
            manifest=manifest,
            params={"dataset_kind": dataset_kind},
            metrics={"latency_p99_ms": 42.0, "embedding_drift_psi": 0.04},
            recorded_at=RECORDED_AT,
            presto_dataset_kind=dataset_kind,
            presto_claimed_scope=PRESTO_PRODUCTION_UPTIME_CAUSAL_SCOPE,
            presto_stat_validation_receipt_digest=valid_stat_digest,
            artifact_digests={"presto_stat_validation_receipt_sha256": valid_stat_digest},
        )
        verdict = evaluate_drift_envelope(
            overclaim_record,
            claim_envelope,
            checked_at=RECORDED_AT + 10,
        )
        assert verdict.passed is False
        assert verdict.status is DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY
        assert PRESTO_REASON_EPISTEMIC_OVERCLAIM in verdict.reasons

    # 1b. Dataset sintético reivindicando CI_OBSERVATIONAL_TELEMETRY -> bloqueio fail-closed.
    synth_ci_record = EvalRunRecord.from_model_manifest(
        run_id="eval-synth-ci-overclaim",
        experiment_name="arkhe-presto-claim-boundary",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"dataset_kind": "synthetic_gaussian_copula"},
        metrics={"latency_p99_ms": 42.0, "embedding_drift_psi": 0.04},
        recorded_at=RECORDED_AT + 1,
        presto_dataset_kind="synthetic_gaussian_copula",
        presto_claimed_scope="CI_OBSERVATIONAL_TELEMETRY",
        presto_stat_validation_receipt_digest=valid_stat_digest,
    )
    synth_ci_verdict = evaluate_drift_envelope(
        synth_ci_record,
        claim_envelope,
        checked_at=RECORDED_AT + 11,
    )
    assert synth_ci_verdict.passed is False
    assert synth_ci_verdict.status is DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY
    assert PRESTO_REASON_EPISTEMIC_OVERCLAIM in synth_ci_verdict.reasons

    # 2. Ausência de `presto_stat_validation_receipt_digest` quando `sdlc_predictive_model=True`.
    auditor = DefaultPrestoLeakageAuditor()
    clean_features = ["commit_churn_log", "author_experience_days", "files_touched_count"]
    clean_rows = [
        [1.2, 42.0, 3.0],
        [2.7, 15.0, 9.0],
        [0.4, 120.0, 1.0],
        [3.1, 8.0, 14.0],
        [1.8, 67.0, 5.0],
        [2.2, 31.0, 7.0],
        [0.9, 95.0, 2.0],
        [2.9, 19.0, 11.0],
    ]
    clean_targets = [18.5, 41.0, 11.2, 29.4, 36.8, 15.0, 24.3, 52.1]
    valid_ablations = (
        CircularAblationRecord(
            feature_name="tr_log_testduration",
            metric_name="f1",
            baseline_metric=0.91,
            ablated_metric=0.81,
            ablation_applied_to_candidate=True,
        ),
        CircularAblationRecord(
            feature_name="mean_n_steps",
            metric_name="f1",
            baseline_metric=0.89,
            ablated_metric=0.82,
            ablation_applied_to_candidate=True,
        ),
    )
    clean_leakage_receipt = auditor.audit_dataset_and_ablation(
        feature_names=clean_features,
        rows=clean_rows,
        targets=clean_targets,
        circular_ablations=valid_ablations,
        candidate_feature_names=clean_features,
    )
    clean_leakage_digest = clean_leakage_receipt.compute_receipt_digest()

    sdlc_envelope = DriftEnvelope(
        max_latency_p99_ms=95.0,
        max_embedding_drift_psi=0.20,
        sdlc_predictive_model=True,
    )
    # `sdlc_predictive_model=True` ativa automaticamente `require_presto_claim_boundary=True`.
    assert sdlc_envelope.to_canonical_dict()["require_presto_claim_boundary"] is True

    missing_stat_record = EvalRunRecord.from_model_manifest(
        run_id="eval-sdlc-missing-stat-receipt",
        experiment_name="arkhe-sdlc-predictive",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"model_family": "gbdt-sdlc"},
        metrics={
            "latency_p99_ms": 48.0,
            "embedding_drift_psi": 0.04,
            "presto_same_row_leakage_count": 0.0,
            "presto_circular_ablation_verified": 1.0,
            "presto_max_recoverable_r2": clean_leakage_receipt.max_recoverable_r2,
        },
        recorded_at=RECORDED_AT + 20,
        presto_audit_receipt_digest=clean_leakage_digest,
        presto_dataset_kind="perfherder",
        presto_claimed_scope="BENCHMARK_DIAGNOSTIC",
    )
    missing_stat_verdict = evaluate_drift_envelope(
        missing_stat_record,
        sdlc_envelope,
        checked_at=RECORDED_AT + 25,
        presto_verdict=clean_leakage_receipt,
    )
    assert missing_stat_verdict.passed is False
    assert missing_stat_verdict.status is DriftVerdictStatus.REJECTED_INVALID_RECORD
    assert PRESTO_REASON_MISSING_STAT_RECEIPT in missing_stat_verdict.reasons

    # 3. Divergência de `presto_stat_validation_receipt_digest` -> REJECTED_PRESTO_CLAIM_BOUNDARY.
    claim_verdict = evaluate_presto_claim_boundary(
        model_or_report_id="eval-sdlc-valid",
        dataset_kind="perfherder",
        claimed_scope="BENCHMARK_DIAGNOSTIC",
        stat_validation_passed=True,
        stat_receipt_digest=valid_stat_digest,
    )
    assert isinstance(claim_verdict, PrestoClaimAndStatVerdict)
    assert claim_verdict.passed is True

    mismatched_stat_record = replace(
        missing_stat_record,
        run_id="eval-sdlc-mismatched-stat",
        presto_stat_validation_receipt_digest=_hex64("d"),
    )
    mismatch_verdict = evaluate_drift_envelope(
        mismatched_stat_record,
        sdlc_envelope,
        checked_at=RECORDED_AT + 30,
        presto_verdict=clean_leakage_receipt,
        presto_claim_verdict=claim_verdict,
    )
    assert mismatch_verdict.passed is False
    assert mismatch_verdict.status is DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY
    assert PRESTO_REASON_STAT_RECEIPT_MISMATCH in mismatch_verdict.reasons

    # 4. Caminho saudável completo: escopo proxy permitido + recibo estatístico coerente -> PASS e persistência no ledger.
    healthy_record = replace(
        missing_stat_record,
        run_id="eval-sdlc-valid",
        presto_stat_validation_receipt_digest=valid_stat_digest,
        artifact_digests={
            **dict(missing_stat_record.artifact_digests),
            "presto_audit_receipt_sha256": clean_leakage_digest,
            "presto_stat_validation_receipt_sha256": valid_stat_digest,
        },
    )
    tracker.log_run(healthy_record)
    healthy_verdict = tracker.evaluate_drift(
        healthy_record,
        sdlc_envelope,
        checked_at=RECORDED_AT + 35,
        presto_verdict=clean_leakage_receipt,
        presto_claim_verdict=claim_verdict,
    )
    assert healthy_verdict.passed is True
    assert healthy_verdict.status is DriftVerdictStatus.PASS
    persisted = tracker.read_records()[0]
    assert persisted.presto_dataset_kind == "perfherder"
    assert persisted.presto_claimed_scope == "BENCHMARK_DIAGNOSTIC"
    assert persisted.presto_stat_validation_receipt_digest == valid_stat_digest

    # 5. Validação end-to-end via CLI `scripts/record_mlops_eval.py` com as novas flags.
    cli_script_path = REPO_ROOT / "scripts" / "record_mlops_eval.py"
    eval_priv_hex, eval_pub_hex = generate_evaluator_keypair()
    eval_receipt = evaluate_checkpoints_and_sign(
        parent_checkpoint={"weights": [1.0, -2.0, 0.5, 0.25]},
        candidate_checkpoint={"weights": [1.02, -2.0, 0.5, 0.25]},
        heldout_suite={
            "suite_id": "heldout-presto-claim-cli-v1",
            "probes": [
                {"input": [1.0, 0.0, 0.0, 0.0], "target": 1.0},
                {"input": [0.0, 1.0, 0.0, 0.0], "target": -2.0},
                {"input": [0.0, 0.0, 1.0, 0.0], "target": 0.5},
                {"input": [0.0, 0.0, 0.0, 1.0], "target": 0.25},
            ],
        },
        private_key_hex=eval_priv_hex,
        evaluator_key_id="eval-kms-presto-claim",
        receipt_id="eval-presto-claim-cli-2026-001",
        issued_at=RECORDED_AT + 40,
    )
    cli_receipt_path = tmp_path / "claim_cli_receipt.json"
    cli_receipt_path.write_text(
        json.dumps(
            {
                "receipt": eval_receipt.to_dict(),
                "receipt_hash": eval_receipt.receipt_hash(),
                "metrics": {"latency_p99_ms": 45.0, "embedding_drift_psi": 0.04},
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cli_envelope_path = tmp_path / "claim_cli_envelope.json"
    cli_envelope_path.write_text(
        json.dumps(
            {
                "max_latency_p99_ms": 95.0,
                "max_embedding_drift_psi": 0.20,
                "sdlc_predictive_model": True,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    cli_presto_audit_path = tmp_path / "claim_cli_presto_audit.json"
    cli_presto_audit_path.write_text(
        json.dumps(
            {
                "feature_names": clean_features,
                "rows": clean_rows,
                "targets": clean_targets,
                "candidate_feature_names": clean_features,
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
        ),
        encoding="utf-8",
    )

    # Entrada bruta de nested-CV + moving-block/paired-difference bootstrap (recomputada via reality_compiler.presto_stat_validation).
    x1 = [float(i) * 0.5 for i in range(1, 31)]
    x2 = [float((i * 7) % 11) * 0.3 for i in range(1, 31)]
    y = [
        2.0 * a - 0.8 * b + 1.5 + (0.15 if i % 2 == 0 else -0.15)
        for i, (a, b) in enumerate(zip(x1, x2, strict=True))
    ]
    cli_stat_input_path = tmp_path / "claim_cli_stat_input.json"
    cli_stat_input_path.write_text(
        json.dumps(
            {
                "dataset_name": "perfherder",
                "features": {"x1": x1, "x2": x2},
                "target": y,
                "fixed_param": 0.1,
                "candidate_params": [0.01, 0.1, 1.0],
                "outer_folds": 5,
                "inner_folds": 3,
                "seed": 42,
                "bootstrap_resamples": 100,
                "bootstrap_block_size": 2,
            }
        ),
        encoding="utf-8",
    )

    cli_env = dict(os.environ)
    cli_env.pop("MLFLOW_TRACKING_URI", None)

    def _run_claim_cli(case_name: str, extra_args: list[str]) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable,
            str(cli_script_path),
            "--receipt",
            str(cli_receipt_path),
            "--envelope",
            str(cli_envelope_path),
            "--ledger",
            str(tmp_path / f"claim_cli_ledger_{case_name}.jsonl"),
            "--commit-sha",
            COMMIT_SHA,
            "--trusted-pubkey",
            eval_pub_hex,
            "--presto-audit-json",
            str(cli_presto_audit_path),
            *extra_args,
        ]
        return subprocess.run(cmd, capture_output=True, text=True, env=cli_env, check=False)

    # 5a. CLI válido com nested-CV/bootstrap + BENCHMARK_DIAGNOSTIC -> rc=0 e PASS.
    proc_ok = _run_claim_cli(
        "ok",
        [
            "--presto-dataset-kind",
            "perfherder",
            "--presto-claim-scope",
            "BENCHMARK_DIAGNOSTIC",
            "--presto-stat-receipt-json",
            str(cli_stat_input_path),
        ],
    )
    assert proc_ok.returncode == 0, f"CLI PRESTO claim válido falhou: {proc_ok.stderr}"
    ok_summary = json.loads(proc_ok.stdout)
    assert ok_summary["verdict"]["passed"] is True
    assert ok_summary["verdict"]["status"] == DriftVerdictStatus.PASS.value

    # 5b. CLI com overclaim PRODUCTION_UPTIME_CAUSAL sobre travis_torrent -> rc=2 e presto_epistemic_overclaim.
    proc_overclaim = _run_claim_cli(
        "overclaim",
        [
            "--presto-dataset-kind",
            "travis_torrent",
            "--presto-claim-scope",
            "PRODUCTION_UPTIME_CAUSAL",
            "--presto-stat-receipt-json",
            str(cli_stat_input_path),
        ],
    )
    assert proc_overclaim.returncode == 2
    overclaim_summary = json.loads(proc_overclaim.stdout)
    assert overclaim_summary["verdict"]["passed"] is False
    assert (
        overclaim_summary["verdict"]["status"]
        == DriftVerdictStatus.REJECTED_PRESTO_CLAIM_BOUNDARY.value
    )
    assert PRESTO_REASON_EPISTEMIC_OVERCLAIM in overclaim_summary["verdict"]["reasons"]

    # 5c. CLI com sdlc_predictive_model=True sem --presto-stat-receipt-json -> rc=2 e missing_presto_stat_validation_receipt_digest.
    proc_no_stat = _run_claim_cli(
        "no_stat",
        [
            "--presto-dataset-kind",
            "perfherder",
            "--presto-claim-scope",
            "BENCHMARK_DIAGNOSTIC",
        ],
    )
    assert proc_no_stat.returncode == 2
    no_stat_summary = json.loads(proc_no_stat.stdout)
    assert no_stat_summary["verdict"]["passed"] is False
    assert PRESTO_REASON_MISSING_STAT_RECEIPT in no_stat_summary["verdict"]["reasons"]

    # 5d. CLI com recibo estatístico adulterado (`receipt_digest` divergente) -> rc=1 (FAIL_CLOSED).
    tampered_stat_path = tmp_path / "claim_cli_stat_tampered.json"
    tampered_stat_path.write_text(
        json.dumps(
            {
                "dataset_name": "perfherder",
                "seed": 42,
                "outer_folds": 5,
                "inner_folds": 3,
                "fixed_mean_r2": 0.40,
                "nested_mean_r2": 0.42,
                "reversal_detected": False,
                "paired_bootstrap_ci": {
                    "method": "paired_difference",
                    "n_resamples": 100,
                    "confidence_level": 0.95,
                    "point_estimate": 0.02,
                    "ci_lower": 0.005,
                    "ci_upper": 0.035,
                    "statistically_significant": True,
                },
                "moving_block_bootstrap_ci": {
                    "method": "moving_block",
                    "block_size": 2,
                    "n_resamples": 100,
                    "confidence_level": 0.95,
                    "point_estimate": 0.42,
                    "ci_lower": 0.35,
                    "ci_upper": 0.49,
                    "statistically_significant": True,
                },
                "passed": True,
                "reason_codes": ["OK"],
                "receipt_digest": _hex64("e"),
            }
        ),
        encoding="utf-8",
    )
    proc_tampered = _run_claim_cli(
        "tampered_stat",
        [
            "--presto-dataset-kind",
            "perfherder",
            "--presto-claim-scope",
            "BENCHMARK_DIAGNOSTIC",
            "--presto-stat-receipt-json",
            str(tampered_stat_path),
        ],
    )
    assert proc_tampered.returncode == 1
    assert "FAIL_CLOSED:" in proc_tampered.stderr


_INVALID_HTTP_TRACKING_URLS: tuple[str, ...] = (
    "http://user:pass@mlflow.local",
    "https://@mlflow.local",
    "https://mlflow.local\r\nX-Injected: 1",
    "http://mlflow.local:99999",
    "https://mlflow.local:",
    "http://mlflow.local/api?x=1#frag",
    "http://",
    "https://",
)


@pytest.mark.parametrize("bad_url", _INVALID_HTTP_TRACKING_URLS)
def test_mlflow_http_tracker_rejects_malformed_http_urls(bad_url: str) -> None:
    """Teste consumidor fail-closed: MlflowHttpTracker rejeita URLs HTTP(S) malformadas."""
    with pytest.raises(MlopsConfigError):
        MlflowHttpTracker(tracking_uri=bad_url)


@pytest.mark.parametrize("bad_url", _INVALID_HTTP_TRACKING_URLS)
def test_load_dvc_remote_config_rejects_malformed_endpoint_urls(
    tmp_path: Path,
    bad_url: str,
) -> None:
    """Teste consumidor fail-closed: load_dvc_remote_config rejeita endpointurl malformado."""
    # Em formato INI, linhas de continuação mais indentadas que a chave preservam a quebra de linha no valor.
    ini_endpoint_value = bad_url.replace("\n", "\n        ")
    bad_cfg = tmp_path / "config"
    bad_cfg.write_text(
        "[core]\n"
        "    remote = local-minio\n"
        "['remote \"local-minio\"']\n"
        "    url = s3://arkhe-mlops/dvc\n"
        f"    endpointurl = {ini_endpoint_value}\n",
        encoding="utf-8",
    )
    with pytest.raises(MlopsConfigError):
        load_dvc_remote_config(bad_cfg)


@pytest.mark.parametrize("bad_url", _INVALID_HTTP_TRACKING_URLS)
def test_validate_http_url_syntax_rejects_malformed_urls(bad_url: str) -> None:
    """Validador SSOT sem DNS rejeita sintaxe inválida com HttpEgressError."""
    from arkhe_runtime.http_egress import HttpEgressError, validate_http_url_syntax

    with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
        validate_http_url_syntax(bad_url)


def test_validate_http_url_syntax_accepts_valid_urls_and_respects_flags() -> None:
    """Validador SSOT sem DNS aceita URLs válidas e respeita allow_query/allow_fragment."""
    from arkhe_runtime.http_egress import HttpEgressError, validate_http_url_syntax

    assert validate_http_url_syntax("http://127.0.0.1:5000") == "http://127.0.0.1:5000"
    assert validate_http_url_syntax("https://mlflow.local/api") == "https://mlflow.local/api"
    assert validate_http_url_syntax("http://[::1]:9000/v1") == "http://[::1]:9000/v1"
    assert (
        validate_http_url_syntax("http://mlflow.local/api?x=1", allow_query=True)
        == "http://mlflow.local/api?x=1"
    )
    assert (
        validate_http_url_syntax(
            "http://mlflow.local/api?x=1#frag",
            allow_query=True,
            allow_fragment=True,
        )
        == "http://mlflow.local/api?x=1#frag"
    )
    with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
        validate_http_url_syntax("http://mlflow.local:0")
    with pytest.raises(HttpEgressError, match="FAIL_CLOSED"):
        validate_http_url_syntax("http://[::1]:")


def test_mlflow_or_local_tracker_log_to_mlflow_fails_closed_under_optimize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor fail-closed: _log_to_mlflow não depende de assert (ativo sob python -O)."""
    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    tracker = MlflowOrLocalTracker(tmp_path / "ledger.jsonl")

    with pytest.raises(MlopsTrackingError, match="FAIL_CLOSED"):
        tracker._log_to_mlflow({}, _hex64("a"))

    tracker._mlflow = _StubMlflowModule()
    tracker._tracking_uri = None
    with pytest.raises(MlopsTrackingError, match="FAIL_CLOSED"):
        tracker._log_to_mlflow({}, _hex64("a"))


_INVALID_HTTP_URL_VECTORS: tuple[tuple[str, str], ...] = (
    ("userinfo_user_only", "http://alice@127.0.0.1:5000"),
    ("userinfo_user_and_pass", "https://alice:secret@mlflow.example.com:8443"),
    ("userinfo_empty_at", "http://@127.0.0.1:5000"),
    ("crlf_header_injection", "http://127.0.0.1:5000\r\nX-Injected: 1"),
    ("crlf_trailing", "http://127.0.0.1:5000\r\n"),
    ("lf_injection", "http://127.0.0.1:5000\nfoo"),
    ("cr_injection", "http://127.0.0.1:5000\rfoo"),
    ("nul_byte", "http://127.0.0.1:5000\x00"),
    ("empty_host_http", "http://"),
    ("empty_host_https", "https://"),
    ("empty_host_with_path", "http:///api/2.0"),
    ("empty_host_with_port", "http://:5000"),
    ("empty_ipv6_host", "http://[]"),
    ("port_empty", "http://127.0.0.1:"),
    ("port_empty_ipv6", "http://[::1]:"),
    ("port_zero", "http://127.0.0.1:0"),
    ("port_above_65535", "http://127.0.0.1:65536"),
    ("port_way_above_65535", "http://127.0.0.1:99999"),
    ("port_negative", "http://127.0.0.1:-1"),
    ("port_non_numeric", "http://127.0.0.1:abc"),
    ("query_param", "http://127.0.0.1:5000?token=abc"),
    ("query_bare", "http://127.0.0.1:5000?"),
    ("fragment_value", "http://127.0.0.1:5000#section"),
    ("fragment_bare", "http://127.0.0.1:5000#"),
    ("query_and_fragment", "https://mlflow.example.com/api?a=1#frag"),
    ("disallowed_scheme_ftp", "ftp://127.0.0.1:5000"),
    ("missing_double_slash", "http:127.0.0.1:5000"),
    ("internal_whitespace", "http://127.0.0.1:5000 /evil"),
)


@pytest.mark.parametrize(
    ("vector_name", "bad_url"),
    _INVALID_HTTP_URL_VECTORS,
    ids=[name for name, _ in _INVALID_HTTP_URL_VECTORS],
)
def test_mlflow_http_tracker_rejects_malformed_url_vectors(
    vector_name: str,
    bad_url: str,
) -> None:
    """Teste consumidor fail-closed: rejeita vetores de URL malformada em `MlflowHttpTracker.__init__`."""
    del vector_name
    with pytest.raises(MlopsConfigError):
        MlflowHttpTracker(tracking_uri=bad_url)


_DVC_INVALID_ENDPOINT_VECTORS: tuple[tuple[str, str], ...] = tuple(
    (
        name,
        "http://127.0.0.1:9000\n        X-Injected: 1"
        if name == "crlf_header_injection"
        else ("http://127.0.0.1:9000\n        foo" if name == "lf_injection" else url),
    )
    for name, url in _INVALID_HTTP_URL_VECTORS
    if name != "crlf_trailing"
)


@pytest.mark.parametrize(
    ("vector_name", "bad_endpoint"),
    _DVC_INVALID_ENDPOINT_VECTORS,
    ids=[name for name, _ in _DVC_INVALID_ENDPOINT_VECTORS],
)
def test_load_dvc_remote_config_rejects_malformed_endpointurl_vectors(
    tmp_path: Path,
    vector_name: str,
    bad_endpoint: str,
) -> None:
    """Teste consumidor fail-closed: rejeita vetores de URL malformada em `load_dvc_remote_config`."""
    del vector_name
    cfg_path = tmp_path / "config"
    cfg_path.write_text(
        "[core]\n"
        "    remote = local-minio\n"
        "['remote \"local-minio\"']\n"
        "    url = s3://arkhe-mlops/dvc\n"
        f"    endpointurl = {bad_endpoint}\n",
        encoding="utf-8",
    )
    with pytest.raises(MlopsConfigError):
        load_dvc_remote_config(cfg_path)


def test_mlops_tracking_accepts_valid_http_urls(tmp_path: Path) -> None:
    """Preserva URLs HTTP(S) válidas (incluindo IPv6 e prefixo de caminho) em ambos os consumidores."""
    tracker = MlflowHttpTracker(tracking_uri="http://127.0.0.1:5000/")
    assert tracker.tracking_uri == "http://127.0.0.1:5000"

    ipv6_tracker = MlflowHttpTracker(tracking_uri="http://[::1]:5000/mlflow/")
    assert ipv6_tracker.tracking_uri == "http://[::1]:5000/mlflow"

    cfg_path = tmp_path / "config"
    cfg_path.write_text(
        "[core]\n"
        "    remote = local-minio\n"
        "['remote \"local-minio\"']\n"
        "    url = s3://arkhe-mlops/dvc\n"
        "    endpointurl = https://minio.example.com:9000/s3\n",
        encoding="utf-8",
    )
    dvc_cfg = load_dvc_remote_config(cfg_path)
    assert dvc_cfg.endpoint_url == "https://minio.example.com:9000/s3"


def test_mlflow_or_local_tracker_log_to_mlflow_fails_closed_under_python_o(
    tmp_path: Path,
) -> None:
    """Garante checks explícitos em `_log_to_mlflow` (sem `assert`) mesmo sob `python -O`."""
    import os
    import subprocess

    class _RecordingMlflowStub:
        def __init__(self) -> None:
            self.called = False

        def set_tracking_uri(self, uri: Any) -> None:
            del uri
            self.called = True

    ledger_path = tmp_path / "ledger.jsonl"
    sample_record = {"experiment_name": "exp-python-o"}

    tracker_no_mlflow = MlflowOrLocalTracker(ledger_path, tracking_uri=None)
    with pytest.raises(MlopsTrackingError) as exc_mlflow:
        tracker_no_mlflow._log_to_mlflow(sample_record, _hex64("a"))
    assert exc_mlflow.value.reason == "mlflow_unavailable"

    stub = _RecordingMlflowStub()
    tracker_no_uri = MlflowOrLocalTracker(
        ledger_path,
        tracking_uri="http://127.0.0.1:5000",
        mlflow_module=stub,
    )
    tracker_no_uri._tracking_uri = None
    with pytest.raises(MlopsTrackingError) as exc_uri:
        tracker_no_uri._log_to_mlflow(sample_record, _hex64("b"))
    assert exc_uri.value.reason == "mlflow_tracking_uri_missing"
    assert stub.called is False

    runtime_root = str(Path(__file__).resolve().parents[1])
    env = dict(os.environ)
    existing_py_path = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{runtime_root}{os.pathsep}{existing_py_path}" if existing_py_path else runtime_root
    )
    probe_script = (
        "from pathlib import Path\n"
        "from arkhe_runtime.mlops_tracking import MlflowOrLocalTracker, MlopsTrackingError\n"
        "if __debug__:\n"
        "    raise SystemExit('esperado python -O')\n"
        "class Stub:\n"
        "    called = False\n"
        "    def set_tracking_uri(self, uri): self.called = True\n"
        f"ledger = Path({str(ledger_path)!r})\n"
        "t1 = MlflowOrLocalTracker(ledger, tracking_uri=None)\n"
        "try:\n"
        "    t1._log_to_mlflow({'experiment_name': 'e'}, 'a' * 64)\n"
        "    raise SystemExit('expected MlopsTrackingError for missing _mlflow')\n"
        "except MlopsTrackingError as exc:\n"
        "    if exc.reason != 'mlflow_unavailable':\n"
        "        raise SystemExit(f'unexpected reason: {exc.reason}')\n"
        "stub = Stub()\n"
        "t2 = MlflowOrLocalTracker(ledger, tracking_uri='http://127.0.0.1:5000', mlflow_module=stub)\n"
        "t2._tracking_uri = None\n"
        "try:\n"
        "    t2._log_to_mlflow({'experiment_name': 'e'}, 'b' * 64)\n"
        "    raise SystemExit('expected MlopsTrackingError for missing _tracking_uri')\n"
        "except MlopsTrackingError as exc:\n"
        "    if exc.reason != 'mlflow_tracking_uri_missing' or stub.called:\n"
        "        raise SystemExit(f'unexpected state: {exc.reason}, called={stub.called}')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-O", "-c", probe_script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"python -O falhou: stdout={proc.stdout!r} stderr={proc.stderr!r}"


def test_drift_envelope_blocks_flops_only_and_sync_drop_incomparability(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório (Eixo 4): DriftEnvelope e record_mlops_eval.py bloqueiam FLOPs-only e sync-drop."""
    python_root = str(REPO_ROOT / "python")
    if python_root not in sys.path:
        sys.path.insert(0, python_root)

    from arkhe_runtime.eval_receipt import (
        ConstitutionalEnvelopeSummary,
        GuardrailPolicyDeltaSummary,
        StepMetricsSummary,
        generate_evaluator_keypair,
        sign_evaluation_receipt,
    )
    from arkhe_runtime.mlops_tracking import (
        MetricComparabilityVerdict,
        evaluate_drift_envelope,
    )
    from reality_compiler.metric_comparability_contract import (
        REASON_C1_FLOPS_ONLY,
        REASON_C2_SYNC_DROP,
        ComputeTelemetryProfile,
        EvaluationProtocolProfile,
        MetricAggregationMode,
        RunComparabilityProfile,
        SubgroupStratumMetric,
        SyncRegime,
        audit_metric_comparability,
    )

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    manifest = _sample_model_manifest()
    tracker = MlflowOrLocalTracker(tmp_path / "axis4_ledger.jsonl")

    base_profile = RunComparabilityProfile(
        run_id="baseline-sync-eixo4",
        compute=ComputeTelemetryProfile(
            theoretical_flops=1.0e15,
            wall_clock_seconds=100.0,
            hardware_profile="A100-80GB-SXM4",
            precision_dtype="bf16",
            batch_size=32,
            sequence_length=2048,
            sync_regime=SyncRegime.SYNCHRONOUS,
            sync_barrier_dropped=False,
            sync_interval_steps=1,
            effective_batch_size=32,
        ),
        protocol=EvaluationProtocolProfile(
            metric_name="macro_f1",
            aggregation_mode=MetricAggregationMode.MACRO,
            dataset_split="heldout_test",
            dataset_digest_sha256=_hex64("a"),
            harness_digest_sha256=_hex64("b"),
            decision_threshold=0.5,
            seeds=(1, 2, 3),
            eval_sample_count=200,
            point_estimate=0.88,
            ci_lower=0.86,
            ci_upper=0.90,
        ),
        subgroup_strata=(
            SubgroupStratumMetric("majority", 0.90, 150, False),
            SubgroupStratumMetric("minority", 0.84, 50, True),
        ),
    )

    # 1. Comparação válida -> PASS com comparability_audit_receipt_digest acoplado ao DriftEnvelope
    valid_cand = replace(
        base_profile,
        run_id="cand-valid-eixo4",
        compute=replace(base_profile.compute, theoretical_flops=9.0e14, wall_clock_seconds=92.0),
        protocol=replace(base_profile.protocol, point_estimate=0.90, ci_lower=0.88, ci_upper=0.92),
    )
    valid_receipt = audit_metric_comparability(base_profile, valid_cand)
    assert valid_receipt.passed is True
    assert isinstance(valid_receipt, MetricComparabilityVerdict)

    envelope = DriftEnvelope(
        max_latency_p99_ms=100.0,
        max_embedding_drift_psi=0.20,
        comparability_audit_receipt_digest=valid_receipt.receipt_digest,
    )
    valid_record = EvalRunRecord.from_model_manifest(
        run_id="eval-axis4-valid",
        experiment_name="axis4-comparability",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"suite": "axis4"},
        metrics={
            "latency_p99_ms": 50.0,
            "embedding_drift_psi": 0.05,
            "comparability_audit_passed": 1.0,
        },
        recorded_at=RECORDED_AT,
        comparability_audit_receipt_digest=valid_receipt.receipt_digest,
        artifact_digests={"comparability_audit_receipt_sha256": valid_receipt.receipt_digest},
    )
    tracker.log_run(valid_record)
    verdict_ok = tracker.evaluate_drift(
        valid_record,
        envelope,
        checked_at=RECORDED_AT + 10,
        comparability_verdict=valid_receipt,
    )
    assert verdict_ok.passed is True
    assert verdict_ok.status is DriftVerdictStatus.PASS
    assert (
        tracker.read_records()[0].comparability_audit_receipt_digest == valid_receipt.receipt_digest
    )

    # 2. FLOPs-only (sem wall_clock_seconds) -> bloqueado fail-closed pelo DriftEnvelope
    flops_only_cand = replace(
        valid_cand,
        run_id="cand-flops-only",
        compute=replace(valid_cand.compute, wall_clock_seconds=None),
    )
    flops_only_receipt = audit_metric_comparability(base_profile, flops_only_cand)
    assert flops_only_receipt.passed is False
    assert REASON_C1_FLOPS_ONLY in flops_only_receipt.reasons

    flops_envelope = DriftEnvelope(
        max_latency_p99_ms=100.0,
        max_embedding_drift_psi=0.20,
        comparability_audit_receipt_digest=flops_only_receipt.receipt_digest,
    )
    flops_record = EvalRunRecord.from_model_manifest(
        run_id="eval-axis4-flops-only",
        experiment_name="axis4-comparability",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"suite": "axis4"},
        metrics={
            "latency_p99_ms": 50.0,
            "embedding_drift_psi": 0.05,
            "comparability_audit_passed": 0.0,
        },
        recorded_at=RECORDED_AT + 20,
        comparability_audit_receipt_digest=flops_only_receipt.receipt_digest,
    )
    verdict_flops = evaluate_drift_envelope(
        flops_record,
        flops_envelope,
        checked_at=RECORDED_AT + 25,
        comparability_verdict=flops_only_receipt,
    )
    assert verdict_flops.passed is False
    assert verdict_flops.status is DriftVerdictStatus.REJECTED_COMPARABILITY_VIOLATION
    assert REASON_C1_FLOPS_ONLY in verdict_flops.reasons

    # 3. Sync-drop (barreira de sincronização removida) -> bloqueado fail-closed pelo DriftEnvelope
    sync_drop_cand = replace(
        valid_cand,
        run_id="cand-sync-drop",
        compute=replace(
            valid_cand.compute,
            sync_regime=SyncRegime.SYNC_DROPPED,
            sync_barrier_dropped=True,
        ),
    )
    sync_drop_receipt = audit_metric_comparability(base_profile, sync_drop_cand)
    assert sync_drop_receipt.passed is False
    assert REASON_C2_SYNC_DROP in sync_drop_receipt.reasons

    sync_drop_envelope = DriftEnvelope(
        max_latency_p99_ms=100.0,
        max_embedding_drift_psi=0.20,
        comparability_audit_receipt_digest=sync_drop_receipt.receipt_digest,
    )
    sync_drop_record = EvalRunRecord.from_model_manifest(
        run_id="eval-axis4-sync-drop",
        experiment_name="axis4-comparability",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"suite": "axis4"},
        metrics={
            "latency_p99_ms": 50.0,
            "embedding_drift_psi": 0.05,
            "comparability_audit_passed": 0.0,
        },
        recorded_at=RECORDED_AT + 30,
        comparability_audit_receipt_digest=sync_drop_receipt.receipt_digest,
    )
    verdict_sync_drop = evaluate_drift_envelope(
        sync_drop_record,
        sync_drop_envelope,
        checked_at=RECORDED_AT + 35,
        comparability_verdict=sync_drop_receipt,
    )
    assert verdict_sync_drop.passed is False
    assert verdict_sync_drop.status is DriftVerdictStatus.REJECTED_COMPARABILITY_VIOLATION
    assert REASON_C2_SYNC_DROP in verdict_sync_drop.reasons

    # 4. Divergência de comparability_audit_receipt_digest entre registro e envelope -> bloqueado
    mismatched_record = replace(valid_record, comparability_audit_receipt_digest=_hex64("e"))
    verdict_mismatch = evaluate_drift_envelope(
        mismatched_record,
        envelope,
        checked_at=RECORDED_AT + 40,
    )
    assert verdict_mismatch.passed is False
    assert verdict_mismatch.status is DriftVerdictStatus.REJECTED_COMPARABILITY_VIOLATION
    assert "comparability_audit_receipt_digest_mismatch" in verdict_mismatch.reasons

    # 5. Acoplamento ponta a ponta no CLI `scripts/record_mlops_eval.py` (--comparability-audit-json)
    scripts_dir = str(REPO_ROOT / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import record_mlops_eval

    priv_hex, _ = generate_evaluator_keypair()
    signed_receipt = sign_evaluation_receipt(
        receipt_id="eval-axis4-cli-001",
        checkpoint_digest=_hex64("7"),
        parent_digest=_hex64("6"),
        delta_norm_e6=20_000,
        budget_ratio_e6=100_000,
        forgetting_estimate_e6=10_000,
        step_metrics=StepMetricsSummary(
            loss_before_e6=500_000,
            loss_after_e6=450_000,
            loss_delta_e6=-50_000,
            entropy_e6=250_000,
            weight_norm_e6=1_000_000,
        ),
        metacognitive_profile={
            "metacognitive_accuracy": "pass",
            "error_recovery": "pass",
        },
        constraint_outcomes={"non_degradation": "pass"},
        guardrail_policy_delta=GuardrailPolicyDeltaSummary(
            previous_required_invariants=("INV-ARKHE-MLOPS-01",),
            proposed_required_invariants=("INV-ARKHE-MLOPS-01",),
            previous_min_quorum=1,
            proposed_min_quorum=1,
            weakens_rejecting_guardrail=False,
        ),
        constitutional_envelope=ConstitutionalEnvelopeSummary(
            max_weight_delta_bps=500,
            observed_weight_delta_bps=50,
            allowed_capability_scope=("eval",),
            requested_capability_scope=("eval",),
            within_constitutional_bounds=True,
        ),
        benchmark_suite_digest=_hex64("9"),
        evaluator_key_id="eval-kms-axis4-cli",
        private_key_hex=priv_hex,
        issued_at=RECORDED_AT,
    )
    receipt_file = tmp_path / "eval_receipt.json"
    receipt_file.write_text(json.dumps(signed_receipt.to_dict()), encoding="utf-8")

    def _run_dict(
        run_id: str,
        *,
        wall_clock: float | None,
        sync_regime: str = "synchronous",
        sync_barrier_dropped: bool = False,
    ) -> dict[str, Any]:
        return {
            "run_id": run_id,
            "compute": {
                "theoretical_flops": 9.0e14 if run_id != "cli-base" else 1.0e15,
                "wall_clock_seconds": wall_clock,
                "hardware_profile": "A100-80GB-SXM4",
                "precision_dtype": "bf16",
                "batch_size": 32,
                "sequence_length": 2048,
                "sync_regime": sync_regime,
                "sync_barrier_dropped": sync_barrier_dropped,
                "sync_interval_steps": 1,
                "effective_batch_size": 32,
            },
            "protocol": {
                "metric_name": "macro_f1",
                "aggregation_mode": "macro",
                "dataset_split": "heldout_test",
                "dataset_digest_sha256": _hex64("a"),
                "harness_digest_sha256": _hex64("b"),
                "decision_threshold": 0.5,
                "seeds": [1, 2, 3],
                "eval_sample_count": 200,
                "point_estimate": 0.89,
                "ci_lower": 0.87,
                "ci_upper": 0.91,
            },
            "subgroup_strata": [
                {
                    "stratum_id": "majority",
                    "score": 0.90,
                    "support": 150,
                    "is_minority_or_protected": False,
                },
                {
                    "stratum_id": "minority",
                    "score": 0.85,
                    "support": 50,
                    "is_minority_or_protected": True,
                },
            ],
        }

    cli_sync_drop_payload = {
        "baseline": _run_dict("cli-base", wall_clock=100.0),
        "candidate": _run_dict(
            "cli-sync-drop",
            wall_clock=80.0,
            sync_regime="sync_dropped",
            sync_barrier_dropped=True,
        ),
    }
    comp_drop_file = tmp_path / "comp_sync_drop.json"
    comp_drop_file.write_text(json.dumps(cli_sync_drop_payload), encoding="utf-8")
    env_cli_file = tmp_path / "env_cli.json"
    env_cli_file.write_text(
        json.dumps({"max_latency_p99_ms": 100.0, "max_embedding_drift_psi": 0.20}),
        encoding="utf-8",
    )
    rc_drop = record_mlops_eval.main(
        [
            "--receipt",
            str(receipt_file),
            "--envelope",
            str(env_cli_file),
            "--ledger",
            str(tmp_path / "cli_ledger.jsonl"),
            "--commit-sha",
            COMMIT_SHA,
            "--metric",
            "latency_p99_ms=45.0",
            "--metric",
            "embedding_drift_psi=0.04",
            "--comparability-audit-json",
            str(comp_drop_file),
        ]
    )
    assert rc_drop == record_mlops_eval.EXIT_DRIFT_REJECTED

    cli_valid_payload = {
        "baseline": _run_dict("cli-base", wall_clock=100.0),
        "candidate": _run_dict("cli-valid", wall_clock=90.0),
    }
    comp_valid_file = tmp_path / "comp_valid.json"
    comp_valid_file.write_text(json.dumps(cli_valid_payload), encoding="utf-8")
    rc_ok = record_mlops_eval.main(
        [
            "--receipt",
            str(receipt_file),
            "--envelope",
            str(env_cli_file),
            "--ledger",
            str(tmp_path / "cli_ledger_ok.jsonl"),
            "--commit-sha",
            COMMIT_SHA,
            "--metric",
            "latency_p99_ms=45.0",
            "--metric",
            "embedding_drift_psi=0.04",
            "--comparability-audit-json",
            str(comp_valid_file),
        ]
    )
    assert rc_ok == record_mlops_eval.EXIT_OK

    # 6. Acoplamento ponta a ponta no CLI para violações da literatura (7718, 7733/7734, 7729, 7444 §5.2)
    from reality_compiler.metric_comparability_contract import (
        REASON_7444_SHARED_MAP_GROUND_TRUTH_LAUNDERING,
        REASON_7718_GRANULARITY_PARITY_MISSING,
        REASON_7729_GATING_REMOVAL_INFLATION,
        REASON_7733_ZERO_SHOT_COMPOSITE_BARRIER,
    )

    def _base_inflation_dict() -> dict[str, Any]:
        return {
            "granularity_holdout": {
                "evaluation_id": "cli-7718",
                "baseline_granularity": "whole_frames",
                "candidate_granularity": "whole_frames",
                "spatial_parity_verified": True,
                "same_location_temporal_holdout": True,
                "baseline_score": 0.80,
                "candidate_score": 0.85,
            },
            "domain_barrier_split": {
                "evaluation_id": "cli-7733",
                "generalization_claim": "composite_domain_transfer",
                "domain_barriers": ["sensor_shift", "weather_shift"],
                "composite_domain_barrier": True,
                "purged_block_split": True,
                "identifier_leakage_checked": True,
                "purge_gap_samples": 32,
            },
            "alarm_reliability": {
                "evaluation_id": "cli-7729",
                "f1_score": 0.91,
                "false_alarms_per_hour": 0.25,
                "gating_enabled": True,
                "baseline_false_alarms_per_hour": 0.40,
                "max_false_alarms_per_hour": 0.50,
            },
            "sync_subset_ground_truth": {
                "evaluation_id": "cli-7444",
                "baseline_evaluated_subset_hash": "sha256:subset-cli",
                "candidate_evaluated_subset_hash": "sha256:subset-cli",
                "baseline_sync_drop_rate": 0.01,
                "candidate_sync_drop_rate": 0.01,
                "ground_truth_reference_type": "INDEPENDENT_GROUND_TRUTH",
                "claims_independent_ground_truth": True,
                "direct_ranking_claimed": True,
            },
        }

    literature_cases: list[tuple[str, dict[str, Any], str]] = []

    inf_7718 = _base_inflation_dict()
    inf_7718["granularity_holdout"]["candidate_granularity"] = "tiles"
    inf_7718["granularity_holdout"]["spatial_parity_verified"] = False
    literature_cases.append(("7718", inf_7718, REASON_7718_GRANULARITY_PARITY_MISSING))

    inf_7733 = _base_inflation_dict()
    inf_7733["domain_barrier_split"]["generalization_claim"] = "zero_shot"
    literature_cases.append(("7733", inf_7733, REASON_7733_ZERO_SHOT_COMPOSITE_BARRIER))

    inf_7729 = _base_inflation_dict()
    inf_7729["alarm_reliability"]["gating_enabled"] = False
    inf_7729["alarm_reliability"]["false_alarms_per_hour"] = 1.8
    literature_cases.append(("7729", inf_7729, REASON_7729_GATING_REMOVAL_INFLATION))

    inf_7444 = _base_inflation_dict()
    inf_7444["sync_subset_ground_truth"]["ground_truth_reference_type"] = (
        "SHARED_MAP_ODOMETRY_AGREEMENT"
    )
    inf_7444["sync_subset_ground_truth"]["claims_independent_ground_truth"] = True
    literature_cases.append(("7444", inf_7444, REASON_7444_SHARED_MAP_GROUND_TRUTH_LAUNDERING))

    for tag, inflation_payload, expected_reason in literature_cases:
        case_file = tmp_path / f"comp_{tag}.json"
        verdict_out = tmp_path / f"verdict_{tag}.json"
        case_file.write_text(
            json.dumps(
                {
                    "baseline": _run_dict("cli-base", wall_clock=100.0),
                    "candidate": _run_dict(f"cli-{tag}", wall_clock=90.0),
                    "evaluation_inflation": inflation_payload,
                }
            ),
            encoding="utf-8",
        )
        rc_case = record_mlops_eval.main(
            [
                "--receipt",
                str(receipt_file),
                "--envelope",
                str(env_cli_file),
                "--ledger",
                str(tmp_path / f"cli_ledger_{tag}.jsonl"),
                "--commit-sha",
                COMMIT_SHA,
                "--metric",
                "latency_p99_ms=45.0",
                "--metric",
                "embedding_drift_psi=0.04",
                "--comparability-audit-json",
                str(case_file),
                "--verdict-out",
                str(verdict_out),
            ]
        )
        assert rc_case == record_mlops_eval.EXIT_DRIFT_REJECTED
        verdict_data = json.loads(verdict_out.read_text(encoding="utf-8"))
        assert verdict_data["status"] == DriftVerdictStatus.REJECTED_COMPARABILITY_VIOLATION.value
        assert expected_reason in verdict_data["reasons"]

    # Payload unificado válido com os 4 controles da literatura -> EXIT_OK
    comp_unified_ok = tmp_path / "comp_unified_ok.json"
    comp_unified_ok.write_text(
        json.dumps(
            {
                "baseline": _run_dict("cli-base", wall_clock=100.0),
                "candidate": _run_dict("cli-unified-ok", wall_clock=90.0),
                "evaluation_inflation": _base_inflation_dict(),
            }
        ),
        encoding="utf-8",
    )
    rc_unified_ok = record_mlops_eval.main(
        [
            "--receipt",
            str(receipt_file),
            "--envelope",
            str(env_cli_file),
            "--ledger",
            str(tmp_path / "cli_ledger_unified_ok.jsonl"),
            "--commit-sha",
            COMMIT_SHA,
            "--metric",
            "latency_p99_ms=45.0",
            "--metric",
            "embedding_drift_psi=0.04",
            "--comparability-audit-json",
            str(comp_unified_ok),
        ]
    )
    assert rc_unified_ok == record_mlops_eval.EXIT_OK

    # 7. SSOT unificado: require_literature_controls=True com evaluation_inflation (6/6) e rejeição fail-closed da chave removida literature_controls
    from reality_compiler.metric_comparability_contract import (
        ComparabilityPolicy,
        MetricComparabilityError,
        audit_metric_comparability_payload,
    )

    valid_eval_inflation = {
        **_base_inflation_dict(),
        "benchmark_runtime": {
            "evaluation_id": "cli-app16042024",
            "baseline_epochs": 100,
            "candidate_epochs": 100,
            "baseline_augmentations": ["crop"],
            "candidate_augmentations": ["crop"],
            "baseline_distillation": "none",
            "candidate_distillation": "none",
            "baseline_hardware_profile": "A100-80GB-SXM4",
            "candidate_hardware_profile": "A100-80GB-SXM4",
            "compute_reporting_mode": "wall_clock_profile",
            "wall_clock_latency_ms": 11.2,
            "throughput_items_per_sec": 310.0,
            "peak_memory_mb": 4096.0,
            "direct_table_ranking_claimed": True,
        },
        "subgroup_confusion": {
            "evaluation_id": "cli-s25123762",
            "subgroup_metrics": {"majority": {"recall": 0.90}, "minority": {"recall": 0.85}},
            "minority_class_name": "minority",
            "minority_class_confusion_matrix": {"tp": 40, "fp": 4, "tn": 146, "fn": 10},
        },
    }
    lit_strict_payload = {
        "baseline": _run_dict("cli-base", wall_clock=100.0),
        "candidate": _run_dict("cli-lit-strict-ok", wall_clock=90.0),
        "policy": {"require_literature_controls": True},
        "evaluation_inflation": valid_eval_inflation,
    }
    lit_strict_receipt = audit_metric_comparability_payload(lit_strict_payload)
    assert lit_strict_receipt.passed is True
    assert lit_strict_receipt.reasons == ()
    assert ComparabilityPolicy(require_literature_controls=True).require_literature_controls is True

    comp_lit_strict_file = tmp_path / "comp_lit_strict_ok.json"
    comp_lit_strict_file.write_text(json.dumps(lit_strict_payload), encoding="utf-8")
    rc_lit_strict_ok = record_mlops_eval.main(
        [
            "--receipt",
            str(receipt_file),
            "--envelope",
            str(env_cli_file),
            "--ledger",
            str(tmp_path / "cli_ledger_lit_strict_ok.jsonl"),
            "--commit-sha",
            COMMIT_SHA,
            "--metric",
            "latency_p99_ms=45.0",
            "--metric",
            "embedding_drift_psi=0.04",
            "--comparability-audit-json",
            str(comp_lit_strict_file),
        ]
    )
    assert rc_lit_strict_ok == record_mlops_eval.EXIT_OK

    # Payload legado contendo a chave removida literature_controls -> rejeitado fail-closed
    legacy_payload = {
        **lit_strict_payload,
        "literature_controls": {},
    }
    with pytest.raises(MetricComparabilityError) as exc_legacy:
        audit_metric_comparability_payload(legacy_payload)
    assert exc_legacy.value.reason == "unknown_comparability_payload_fields"

    comp_legacy_file = tmp_path / "comp_legacy_lit_controls.json"
    comp_legacy_file.write_text(json.dumps(legacy_payload), encoding="utf-8")
    rc_legacy = record_mlops_eval.main(
        [
            "--receipt",
            str(receipt_file),
            "--envelope",
            str(env_cli_file),
            "--ledger",
            str(tmp_path / "cli_ledger_legacy.jsonl"),
            "--commit-sha",
            COMMIT_SHA,
            "--metric",
            "latency_p99_ms=45.0",
            "--metric",
            "embedding_drift_psi=0.04",
            "--comparability-audit-json",
            str(comp_legacy_file),
        ]
    )
    assert rc_legacy == record_mlops_eval.EXIT_CONTRACT_ERROR


def test_drift_envelope_consumes_granular_adapter_jcs_receipts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Recibos JCS emitidos pelos adaptadores granulares do Eixo 4 são consumidos diretamente por DriftEnvelope."""
    python_root = str(REPO_ROOT / "python")
    if python_root not in sys.path:
        sys.path.insert(0, python_root)

    from arkhe_runtime.mlops_tracking import (
        MetricComparabilityVerdict,
        evaluate_drift_envelope,
    )
    from reality_compiler.metric_comparability_contract import (
        METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION,
        AlarmReliabilitySpec,
        DomainBarrierSplitSpec,
        DomainGeneralizationClaim,
        EvaluationGranularity,
        GranularityHoldoutSpec,
        MetricComparabilityReceipt,
        audit_alarm_reliability,
        audit_domain_barrier_split,
        audit_granularity_holdout,
    )

    monkeypatch.delenv("MLFLOW_TRACKING_URI", raising=False)
    manifest = _sample_model_manifest()

    granular_receipts = (
        audit_granularity_holdout(
            GranularityHoldoutSpec(
                evaluation_id="drift-gran-7718",
                baseline_granularity=EvaluationGranularity.WHOLE_FRAMES,
                candidate_granularity=EvaluationGranularity.WHOLE_FRAMES,
                spatial_parity_verified=True,
                same_location_temporal_holdout=True,
                baseline_score=0.82,
                candidate_score=0.87,
            )
        ),
        audit_domain_barrier_split(
            DomainBarrierSplitSpec(
                evaluation_id="drift-domain-7733",
                generalization_claim=DomainGeneralizationClaim.COMPOSITE_DOMAIN_TRANSFER,
                domain_barriers=("sensor_vendor_shift", "weather_shift"),
                composite_domain_barrier=True,
                purged_block_split=True,
                identifier_leakage_checked=True,
                purge_gap_samples=32,
            )
        ),
        audit_alarm_reliability(
            AlarmReliabilitySpec(
                evaluation_id="drift-alarm-7729",
                f1_score=0.92,
                false_alarms_per_hour=0.20,
                gating_enabled=True,
                baseline_false_alarms_per_hour=0.35,
                max_false_alarms_per_hour=0.50,
            )
        ),
    )

    for idx, receipt in enumerate(granular_receipts):
        assert isinstance(receipt, MetricComparabilityReceipt)
        assert isinstance(receipt, MetricComparabilityVerdict)
        assert receipt.schema_version == METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION
        assert receipt.passed is True

        envelope = DriftEnvelope(
            max_latency_p99_ms=100.0,
            max_embedding_drift_psi=0.20,
            comparability_audit_receipt_digest=receipt.receipt_digest,
        )
        record = EvalRunRecord.from_model_manifest(
            run_id=f"eval-granular-adapter-{idx}",
            experiment_name="axis4-granular-adapters",
            commit_sha=COMMIT_SHA,
            manifest=manifest,
            params={"adapter_index": str(idx)},
            metrics={
                "latency_p99_ms": 42.0,
                "embedding_drift_psi": 0.04,
                "comparability_audit_passed": 1.0,
            },
            recorded_at=RECORDED_AT + idx,
            comparability_audit_receipt_digest=receipt.receipt_digest,
            artifact_digests={"comparability_audit_receipt_sha256": receipt.receipt_digest},
        )
        verdict = evaluate_drift_envelope(
            record,
            envelope,
            checked_at=RECORDED_AT + 100 + idx,
            comparability_verdict=receipt,
        )
        assert verdict.passed is True
        assert verdict.status is DriftVerdictStatus.PASS

    # Adulteração de digest no envelope contra recibo granular -> rejeição fail-closed
    first_receipt = granular_receipts[0]
    mismatched_envelope = DriftEnvelope(
        max_latency_p99_ms=100.0,
        max_embedding_drift_psi=0.20,
        comparability_audit_receipt_digest=_hex64("d"),
    )
    record_ok = EvalRunRecord.from_model_manifest(
        run_id="eval-granular-adapter-mismatch",
        experiment_name="axis4-granular-adapters",
        commit_sha=COMMIT_SHA,
        manifest=manifest,
        params={"adapter_index": "mismatch"},
        metrics={
            "latency_p99_ms": 42.0,
            "embedding_drift_psi": 0.04,
            "comparability_audit_passed": 1.0,
        },
        recorded_at=RECORDED_AT + 50,
        comparability_audit_receipt_digest=first_receipt.receipt_digest,
    )
    verdict_mismatch = evaluate_drift_envelope(
        record_ok,
        mismatched_envelope,
        checked_at=RECORDED_AT + 150,
        comparability_verdict=first_receipt,
    )
    assert verdict_mismatch.passed is False
    assert verdict_mismatch.status is DriftVerdictStatus.REJECTED_COMPARABILITY_VIOLATION
    assert "comparability_audit_receipt_digest_mismatch" in verdict_mismatch.reasons


def test_mlops_hex_regex_anchors_reject_trailing_newline() -> None:
    """Fail-closed: `_HEX_40_RE` e `_HEX_64_RE` usam âncoras `\\A...\\Z` e rejeitam `\\n` final."""
    from arkhe_runtime.mlops_tracking import _HEX_40_RE, _HEX_64_RE

    assert _HEX_40_RE.match("a" * 40) is not None
    assert _HEX_64_RE.match("a" * 64) is not None
    assert _HEX_40_RE.match("a" * 40 + "\n") is None
    assert _HEX_64_RE.match("a" * 64 + "\n") is None
    assert _HEX_40_RE.search("a" * 40 + "\n") is None
    assert _HEX_64_RE.search("a" * 64 + "\n") is None


@pytest.mark.parametrize(
    "padded_hex",
    [
        " " + "a" * 64,
        "a" * 64 + " ",
        "a" * 64 + "\n",
        "\t" + "a" * 64 + "\r\n",
        " 0x" + "a" * 64,
        "0x" + "a" * 64 + "\n",
    ],
)
def test_require_non_zero_hex_rejects_outer_whitespace_padding(padded_hex: str) -> None:
    """Fail-closed: `_require_non_zero_hex` rejeita espaços e quebras de linha nas bordas."""
    from arkhe_runtime.mlops_tracking import MlopsTrackingError, _require_non_zero_hex

    with pytest.raises(MlopsTrackingError) as exc:
        _require_non_zero_hex(padded_hex, "weights_sha256")
    assert exc.value.reason == "invalid_weights_sha256"


@pytest.mark.parametrize(
    ("length", "padded_hex"),
    [
        (40, " " + "b" * 40),
        (40, "b" * 40 + " "),
        (40, "b" * 40 + "\n"),
        (40, "\t" + "b" * 40 + "\r\n"),
        (64, " " + "c" * 64),
        (64, "c" * 64 + " "),
        (64, "c" * 64 + "\n"),
        (64, "\t" + "c" * 64 + "\r\n"),
    ],
)
def test_validate_hex_digest_and_mlflow_tag_schema_reject_whitespace_padding(
    length: int,
    padded_hex: str,
) -> None:
    """Fail-closed: `_validate_hex_digest` e `MlflowTagSchema` rejeitam padding de whitespace."""
    from arkhe_runtime.mlops_tracking import _validate_hex_digest

    with pytest.raises(MlopsConfigError):
        _validate_hex_digest(padded_hex, length=length, field_name="digest")

    valid_commit = "b" * 40
    valid_manifest = "c" * 64
    if length == 40:
        with pytest.raises(MlopsConfigError):
            MlflowTagSchema(
                repo="arkhe-chain",
                git_commit=padded_hex,
                dvc_manifest_sha256=valid_manifest,
                dvc_remote="local-minio",
                dvc_bucket_url="s3://arkhe-mlops/dvc",
            )
    else:
        with pytest.raises(MlopsConfigError):
            MlflowTagSchema(
                repo="arkhe-chain",
                git_commit=valid_commit,
                dvc_manifest_sha256=padded_hex,
                dvc_remote="local-minio",
                dvc_bucket_url="s3://arkhe-mlops/dvc",
            )


_INVALID_S3_URL_VECTORS: tuple[tuple[str, str], ...] = (
    ("empty_bucket_only", "s3://"),
    ("empty_bucket_with_path", "s3:///dvc"),
    ("userinfo_user_and_pass", "s3://alice:secret@arkhe-mlops/dvc"),
    ("userinfo_empty_at", "s3://@arkhe-mlops/dvc"),
    ("port_in_bucket", "s3://arkhe-mlops:9000/dvc"),
    ("query_param", "s3://arkhe-mlops/dvc?token=abc"),
    ("query_bare", "s3://arkhe-mlops/dvc?"),
    ("fragment_value", "s3://arkhe-mlops/dvc#section"),
    ("fragment_bare", "s3://arkhe-mlops/dvc#"),
    ("internal_whitespace", "s3://arkhe-mlops/dvc /evil"),
    ("dot_bucket", "s3://./dvc"),
    ("dotdot_bucket", "s3://../dvc"),
    ("missing_double_slash", "s3:arkhe-mlops/dvc"),
    ("wrong_scheme_https", "https://arkhe-mlops/dvc"),
    ("malformed_ipv6_bracket", "s3://[::1/dvc"),
)


@pytest.mark.parametrize(
    ("vector_name", "bad_s3_url"),
    (
        *_INVALID_S3_URL_VECTORS,
        ("newline_continuation", "s3://arkhe-mlops/dvc\n        evil"),
    ),
    ids=[*[name for name, _ in _INVALID_S3_URL_VECTORS], "newline_continuation"],
)
def test_load_dvc_remote_config_rejects_malformed_s3_urls(
    tmp_path: Path,
    vector_name: str,
    bad_s3_url: str,
) -> None:
    """Fail-closed: `load_dvc_remote_config` valida URL S3 via `urlsplit` e rejeita vetores inválidos."""
    del vector_name
    cfg_path = tmp_path / "config"
    cfg_path.write_text(
        "[core]\n"
        "    remote = local-minio\n"
        "['remote \"local-minio\"']\n"
        f"    url = {bad_s3_url}\n"
        "    endpointurl = http://127.0.0.1:9000\n",
        encoding="utf-8",
    )
    with pytest.raises(MlopsConfigError):
        load_dvc_remote_config(cfg_path)


@pytest.mark.parametrize(
    ("vector_name", "bad_s3_url"),
    (
        *_INVALID_S3_URL_VECTORS,
        ("leading_space", " s3://arkhe-mlops/dvc"),
        ("trailing_space", "s3://arkhe-mlops/dvc "),
        ("trailing_newline", "s3://arkhe-mlops/dvc\n"),
    ),
    ids=[
        *[name for name, _ in _INVALID_S3_URL_VECTORS],
        "leading_space",
        "trailing_space",
        "trailing_newline",
    ],
)
def test_mlflow_tag_schema_rejects_malformed_s3_bucket_urls(
    vector_name: str,
    bad_s3_url: str,
) -> None:
    """Fail-closed: `MlflowTagSchema` valida `dvc_bucket_url` via `urlsplit` e rejeita vetores inválidos."""
    del vector_name
    with pytest.raises(MlopsConfigError):
        MlflowTagSchema(
            repo="arkhe-chain",
            git_commit="b" * 40,
            dvc_manifest_sha256="c" * 64,
            dvc_remote="local-minio",
            dvc_bucket_url=bad_s3_url,
        )
