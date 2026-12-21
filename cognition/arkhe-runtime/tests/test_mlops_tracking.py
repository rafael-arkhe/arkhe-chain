"""Testes de integração do stack MLOps (MLflow HTTP Server + MinIO + DVC S3 remote).

Valida:
1. Leitura e validação fail-closed do `.dvc/config` do repositório.
2. Hash determinístico SHA-256 do manifesto DVC (com detecção de adulteração).
3. Contrato dos serviços `minio` e `mlflow` sob `profiles: ["mlops"]` em `docker-compose.yml`.
4. Roundtrip HTTP real na API REST MLflow 2.0 para `arkhe-chain` e `quadratic-agi`.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.mlops_tracking import (
    MLFLOW_TAG_SCHEMA_VERSION,
    REQUIRED_MLFLOW_TAG_KEYS,
    ExperimentTracker,
    MlflowHttpTracker,
    MlflowTagSchema,
    MlflowTrackingError,
    MlopsConfigError,
    build_tracking_client_for_repo,
    compute_dvc_manifest_sha256,
    load_dvc_remote_config,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DVC_CONFIG_PATH = REPO_ROOT / ".dvc" / "config"
DOCKER_COMPOSE_PATH = REPO_ROOT / "docker-compose.yml"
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
    assert match is not None, f"Serviço '{service_name}' ausente em docker-compose.yml"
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

    # 3. Validar serviços `minio` e `mlflow` sob `profiles: ["mlops"]` em docker-compose.yml
    compose_text = DOCKER_COMPOSE_PATH.read_text(encoding="utf-8")
    minio_block = _extract_compose_service_block(compose_text, "minio")
    mlflow_block = _extract_compose_service_block(compose_text, "mlflow")

    for svc_name, block in (("minio", minio_block), ("mlflow", mlflow_block)):
        assert 'profiles: ["mlops"]' in block, f"Serviço '{svc_name}' deve declarar profile mlops"
        assert "healthcheck:" in block, f"Serviço '{svc_name}' deve declarar healthcheck"
        assert ":latest" not in block, f"Serviço '{svc_name}' não pode usar tag mutável :latest"

    assert "MLFLOW_S3_ENDPOINT_URL: http://minio:9000" in mlflow_block
    assert "minio-data:" in compose_text
    assert "mlflow-data:" in compose_text

    # 4. Roundtrip HTTP real na API REST MLflow 2.0 para `arkhe-chain` e `quadratic-agi`
    server = _InMemoryMlflowServer()
    server.start()
    try:
        commit_sha = "a" * 40
        tracker = build_tracking_client_for_repo("arkhe-chain", tracking_uri=server.base_url)
        assert isinstance(tracker, ExperimentTracker)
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
