"""Interface `ExperimentTracker`, schema de tags MLflow e manifesto DVC para o stack MLOps.

Fornece:
- Leitura e validação fail-closed de `.dvc/config` (bloqueando credenciais em texto claro).
- Cálculo determinístico de `dvc_manifest_sha256` sobre a configuração do remote DVC e
  artefatos rastreados.
- Schema canônico `MlflowTagSchema` (`arkhe.mlops.tags.v1`) com portão explícito de
  promoção que exige avaliação independente (`independent_pass`).
- Protocolo `ExperimentTracker` e cliente HTTP `MlflowHttpTracker` sobre a API REST
  MLflow 2.0 usando apenas a biblioteca padrão Python (`urllib.request`), acoplando
  `arkhe-chain` e `quadratic-agi` ao servidor MLflow HTTP sem dependências externas extras.
"""

from __future__ import annotations

import configparser
import hashlib
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

MLFLOW_TAG_SCHEMA_VERSION = "arkhe.mlops.tags.v1"
DEFAULT_MLFLOW_TRACKING_URI = "http://127.0.0.1:5000"
DEFAULT_MLFLOW_TIMEOUT_SECONDS = 10.0

ALLOWED_EVAL_GATE_STATUSES: frozenset[str] = frozenset(
    {
        "pending",
        "independent_pass",
        "independent_fail",
    }
)

FORBIDDEN_DVC_SECRET_KEYS: frozenset[str] = frozenset(
    {
        "access_key_id",
        "secret_access_key",
        "session_token",
        "password",
    }
)

REQUIRED_MLFLOW_TAG_KEYS: tuple[str, ...] = (
    "arkhe.schema_version",
    "arkhe.repo",
    "arkhe.git_commit",
    "arkhe.dvc_manifest_sha256",
    "arkhe.dvc_remote",
    "arkhe.dvc_bucket_url",
    "arkhe.eval_gate_status",
)

_HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")


class MlopsConfigError(ValueError):
    """Erro fail-closed de configuração DVC ou schema de tags MLflow."""


class MlflowTrackingError(RuntimeError):
    """Erro fail-closed de comunicação com o servidor MLflow HTTP."""


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _validate_hex_digest(value: str, *, length: int, field_name: str) -> str:
    if not isinstance(value, str):
        raise MlopsConfigError(f"Campo '{field_name}' deve ser string hexadecimal.")
    cleaned = value.strip().lower()
    pattern = _HEX_64_RE if length == 64 else _HEX_40_RE
    if not pattern.fullmatch(cleaned):
        raise MlopsConfigError(
            f"Campo '{field_name}' deve ter exatamente {length} dígitos hexadecimais minúsculos."
        )
    if cleaned == "0" * length:
        raise MlopsConfigError(f"Campo '{field_name}' não pode ser o digest nulo (all-zeros).")
    return cleaned


@dataclass(frozen=True)
class DvcRemoteConfig:
    """Configuração validada de remote S3/MinIO lida de `.dvc/config`."""

    remote_name: str
    url: str
    endpoint_url: str
    region: str
    config_sha256: str


def _find_dvc_remote_section(parser: configparser.ConfigParser, remote_name: str) -> str | None:
    candidates = (
        f"'remote \"{remote_name}\"'",
        f'remote "{remote_name}"',
        f"remote '{remote_name}'",
    )
    for section in candidates:
        if parser.has_section(section):
            return section
    return None


def load_dvc_remote_config(dvc_config_path: str | Path) -> DvcRemoteConfig:
    """Carrega e valida `.dvc/config` em modo fail-closed, rejeitando segredos em texto claro."""
    path = Path(dvc_config_path)
    if not path.is_file():
        raise MlopsConfigError(f"Arquivo de configuração DVC ausente: {path}")

    raw_bytes = path.read_bytes()
    if not raw_bytes.strip():
        raise MlopsConfigError(f"Arquivo de configuração DVC vazio: {path}")

    parser = configparser.ConfigParser()
    try:
        parser.read_string(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, configparser.Error) as exc:
        raise MlopsConfigError(f"Falha ao interpretar '{path}': {exc}") from exc

    for section_name in parser.sections():
        for key in parser[section_name]:
            if key.strip().lower() in FORBIDDEN_DVC_SECRET_KEYS:
                raise MlopsConfigError(
                    f"Credencial proibida '{key}' encontrada em texto claro na seção "
                    f"[{section_name}] de '{path}'. Use variáveis de ambiente ou .dvc/config.local."
                )

    if not parser.has_section("core") or not parser["core"].get("remote", "").strip():
        raise MlopsConfigError(f"Seção [core] sem chave 'remote' configurada em '{path}'.")

    remote_name = parser["core"]["remote"].strip()
    remote_section = _find_dvc_remote_section(parser, remote_name)
    if remote_section is None:
        raise MlopsConfigError(
            f"Remote DVC '{remote_name}' declarado em [core] não possui seção correspondente em '{path}'."
        )

    section = parser[remote_section]
    url = section.get("url", "").strip()
    endpoint_url = section.get("endpointurl", "").strip()
    region = section.get("region", "us-east-1").strip() or "us-east-1"

    if not url.startswith("s3://") or len(url) <= len("s3://"):
        raise MlopsConfigError(
            f"Remote DVC '{remote_name}' deve apontar para uma URL S3 válida (s3://...); recebido {url!r}."
        )
    if not (endpoint_url.startswith("http://") or endpoint_url.startswith("https://")):
        raise MlopsConfigError(
            f"Remote DVC '{remote_name}' deve definir 'endpointurl' HTTP(S); recebido {endpoint_url!r}."
        )

    return DvcRemoteConfig(
        remote_name=remote_name,
        url=url,
        endpoint_url=endpoint_url,
        region=region,
        config_sha256=hashlib.sha256(raw_bytes).hexdigest(),
    )


def compute_dvc_manifest_sha256(
    dvc_config_path: str | Path,
    tracked_artifacts: Mapping[str, str] | None = None,
) -> str:
    """Calcula o digest SHA-256 canônico do manifesto DVC (remote + artefatos rastreados)."""
    remote_cfg = load_dvc_remote_config(dvc_config_path)
    normalized_artifacts: dict[str, str] = {}
    if tracked_artifacts:
        for rel_path, digest in sorted(tracked_artifacts.items()):
            if not isinstance(rel_path, str) or not rel_path.strip():
                raise MlopsConfigError("Caminho de artefato DVC deve ser string não vazia.")
            normalized_artifacts[rel_path.strip()] = _validate_hex_digest(
                digest,
                length=64,
                field_name=f"tracked_artifacts[{rel_path!r}]",
            )

    manifest_payload = {
        "schema_version": MLFLOW_TAG_SCHEMA_VERSION,
        "remote_name": remote_cfg.remote_name,
        "url": remote_cfg.url,
        "endpoint_url": remote_cfg.endpoint_url,
        "region": remote_cfg.region,
        "config_sha256": remote_cfg.config_sha256,
        "tracked_artifacts": normalized_artifacts,
    }
    return hashlib.sha256(_canonical_json_bytes(manifest_payload)).hexdigest()


@dataclass(frozen=True)
class MlflowTagSchema:
    """Schema canônico de tags MLflow para rastreabilidade e reprodutibilidade no Arkhe."""

    repo: str
    git_commit: str
    dvc_manifest_sha256: str
    dvc_remote: str
    dvc_bucket_url: str
    eval_gate_status: str = "pending"
    model_id: str | None = None
    model_version: str | None = None
    run_profile: str = "mlops"
    tau_label: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.repo, str) or not self.repo.strip():
            raise MlopsConfigError("Campo 'repo' é obrigatório no schema de tags MLflow.")
        _validate_hex_digest(self.git_commit, length=40, field_name="git_commit")
        _validate_hex_digest(
            self.dvc_manifest_sha256,
            length=64,
            field_name="dvc_manifest_sha256",
        )
        if not isinstance(self.dvc_remote, str) or not self.dvc_remote.strip():
            raise MlopsConfigError("Campo 'dvc_remote' é obrigatório no schema de tags MLflow.")
        if not isinstance(self.dvc_bucket_url, str) or not self.dvc_bucket_url.startswith("s3://"):
            raise MlopsConfigError(
                "Campo 'dvc_bucket_url' deve iniciar com 's3://' no schema de tags MLflow."
            )
        if self.eval_gate_status not in ALLOWED_EVAL_GATE_STATUSES:
            raise MlopsConfigError(
                f"Status de portão de avaliação inválido: {self.eval_gate_status!r}. "
                f"Permitidos: {sorted(ALLOWED_EVAL_GATE_STATUSES)}."
            )

    def can_promote_to_registry(self) -> bool:
        """Retorna True somente após aprovação em avaliação independente (`independent_pass`)."""
        return self.eval_gate_status == "independent_pass"

    def to_mlflow_tags(self) -> dict[str, str]:
        """Serializa o schema para o mapa de tags esperado pela API REST do MLflow."""
        tags: dict[str, str] = {
            "arkhe.schema_version": MLFLOW_TAG_SCHEMA_VERSION,
            "arkhe.repo": self.repo.strip(),
            "arkhe.git_commit": self.git_commit.strip().lower(),
            "arkhe.dvc_manifest_sha256": self.dvc_manifest_sha256.strip().lower(),
            "arkhe.dvc_remote": self.dvc_remote.strip(),
            "arkhe.dvc_bucket_url": self.dvc_bucket_url.strip(),
            "arkhe.eval_gate_status": self.eval_gate_status,
            "arkhe.run_profile": self.run_profile.strip() or "mlops",
        }
        if self.model_id:
            tags["arkhe.model_id"] = self.model_id.strip()
        if self.model_version:
            tags["arkhe.model_version"] = self.model_version.strip()
        if self.tau_label:
            tags["arkhe.tau_label"] = self.tau_label.strip()
        return tags


@runtime_checkable
class ExperimentTracker(Protocol):
    """Interface estável de rastreamento de experimentos (contrato Rank 1 / Rank 2)."""

    def check_health(self) -> bool: ...

    def ensure_experiment(self, name: str) -> str: ...

    def start_run(
        self,
        experiment_id: str,
        *,
        run_name: str,
        tags: MlflowTagSchema,
    ) -> str: ...

    def log_batch(
        self,
        run_id: str,
        *,
        params: Mapping[str, Any] | None = None,
        metrics: Mapping[str, float] | None = None,
        tags: Mapping[str, str] | None = None,
        step: int = 0,
    ) -> None: ...

    def end_run(self, run_id: str, *, status: str = "FINISHED") -> None: ...

    def get_run(self, run_id: str) -> dict[str, Any]: ...


class MlflowHttpTracker:
    """Cliente HTTP direto para o MLflow Tracking Server (API REST 2.0)."""

    def __init__(
        self,
        tracking_uri: str | None = None,
        *,
        timeout_seconds: float = DEFAULT_MLFLOW_TIMEOUT_SECONDS,
    ) -> None:
        raw_uri = (
            tracking_uri
            if tracking_uri is not None
            else os.environ.get("MLFLOW_TRACKING_URI", DEFAULT_MLFLOW_TRACKING_URI)
        )
        cleaned = raw_uri.strip().rstrip("/")
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise MlopsConfigError(
                f"MLFLOW_TRACKING_URI deve ser uma URL HTTP(S) válida; recebido {raw_uri!r}."
            )
        self.tracking_uri = cleaned
        self.timeout_seconds = float(timeout_seconds)

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, Any] | None = None,
        query: Mapping[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        url = f"{self.tracking_uri}{path}"
        if query:
            url = f"{url}?{urllib.parse.urlencode(query)}"

        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                raw = resp.read().decode("utf-8")
                data = json.loads(raw) if raw.strip() else {}
                return int(resp.status), data
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            if exc.code == 404:
                try:
                    return 404, json.loads(err_body)
                except json.JSONDecodeError:
                    return 404, {"error_code": "RESOURCE_DOES_NOT_EXIST", "message": err_body}
            raise MlflowTrackingError(
                f"Servidor MLflow retornou HTTP {exc.code} em {method} {path}: {err_body}"
            ) from exc
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise MlflowTrackingError(
                f"Falha de comunicação HTTP com MLflow em {method} {url}: {exc}"
            ) from exc

    def check_health(self) -> bool:
        """Verifica o endpoint `/health` do MLflow Server."""
        url = f"{self.tracking_uri}/health"
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                return int(resp.status) == 200
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise MlflowTrackingError(f"Healthcheck do MLflow falhou em {url}: {exc}") from exc

    def ensure_experiment(self, name: str) -> str:
        """Obtém ou cria o experimento por nome na API MLflow 2.0."""
        cleaned_name = name.strip()
        if not cleaned_name:
            raise MlopsConfigError("Nome do experimento MLflow não pode ser vazio.")

        status, body = self._request_json(
            "GET",
            "/api/2.0/mlflow/experiments/get-by-name",
            query={"experiment_name": cleaned_name},
        )
        if status == 200 and isinstance(body.get("experiment"), dict):
            experiment_id = str(body["experiment"]["experiment_id"])
            if experiment_id:
                return experiment_id

        _, created = self._request_json(
            "POST",
            "/api/2.0/mlflow/experiments/create",
            payload={"name": cleaned_name},
        )
        experiment_id = str(created.get("experiment_id", "")).strip()
        if not experiment_id:
            raise MlflowTrackingError(
                f"Resposta MLflow sem 'experiment_id' ao criar experimento '{cleaned_name}'."
            )
        return experiment_id

    def start_run(
        self,
        experiment_id: str,
        *,
        run_name: str,
        tags: MlflowTagSchema,
    ) -> str:
        """Cria um novo run no MLflow com todas as tags obrigatórias do schema Arkhe."""
        tag_items = [{"key": k, "value": v} for k, v in tags.to_mlflow_tags().items()]
        tag_items.append({"key": "mlflow.runName", "value": run_name.strip() or "arkhe-run"})
        _, body = self._request_json(
            "POST",
            "/api/2.0/mlflow/runs/create",
            payload={
                "experiment_id": str(experiment_id),
                "run_name": run_name.strip() or "arkhe-run",
                "start_time": int(time.time() * 1000),
                "tags": tag_items,
            },
        )
        run_info = body.get("run", {}).get("info", {})
        run_id = str(run_info.get("run_id", "")).strip()
        if not run_id:
            raise MlflowTrackingError("Resposta MLflow sem 'run.info.run_id' ao iniciar run.")
        return run_id

    def log_batch(
        self,
        run_id: str,
        *,
        params: Mapping[str, Any] | None = None,
        metrics: Mapping[str, float] | None = None,
        tags: Mapping[str, str] | None = None,
        step: int = 0,
    ) -> None:
        """Envia hiperparâmetros, métricas e tags em lote via `/runs/log-batch`."""
        now_ms = int(time.time() * 1000)
        payload: dict[str, Any] = {"run_id": str(run_id)}

        if params:
            payload["params"] = [{"key": str(k), "value": str(v)} for k, v in params.items()]
        if metrics:
            metric_items: list[dict[str, Any]] = []
            for key, value in metrics.items():
                fval = float(value)
                if not math.isfinite(fval):
                    raise MlopsConfigError(
                        f"Métrica '{key}' contém valor não finito ({value!r}); envio rejeitado."
                    )
                metric_items.append(
                    {"key": str(key), "value": fval, "timestamp": now_ms, "step": int(step)}
                )
            payload["metrics"] = metric_items
        if tags:
            payload["tags"] = [{"key": str(k), "value": str(v)} for k, v in tags.items()]

        self._request_json("POST", "/api/2.0/mlflow/runs/log-batch", payload=payload)

    def end_run(self, run_id: str, *, status: str = "FINISHED") -> None:
        """Finaliza o run no MLflow com status explícito (`FINISHED`, `FAILED`, `KILLED`)."""
        allowed_statuses = {"FINISHED", "FAILED", "KILLED"}
        if status not in allowed_statuses:
            raise MlopsConfigError(
                f"Status de encerramento inválido: {status!r}. Permitidos: {sorted(allowed_statuses)}."
            )
        self._request_json(
            "POST",
            "/api/2.0/mlflow/runs/update",
            payload={
                "run_id": str(run_id),
                "status": status,
                "end_time": int(time.time() * 1000),
            },
        )

    def get_run(self, run_id: str) -> dict[str, Any]:
        """Consulta um run registrado no MLflow via `/runs/get`."""
        status, body = self._request_json(
            "GET",
            "/api/2.0/mlflow/runs/get",
            query={"run_id": str(run_id)},
        )
        if status != 200 or not isinstance(body.get("run"), dict):
            raise MlflowTrackingError(f"Run '{run_id}' não encontrado no servidor MLflow.")
        return body["run"]


def build_tracking_client_for_repo(
    repo_name: str,
    *,
    tracking_uri: str | None = None,
    timeout_seconds: float = DEFAULT_MLFLOW_TIMEOUT_SECONDS,
) -> MlflowHttpTracker:
    """Constrói cliente MLflow HTTP validando o identificador do repositório acoplado."""
    if not isinstance(repo_name, str) or not repo_name.strip():
        raise MlopsConfigError("Identificador do repositório não pode ser vazio.")
    return MlflowHttpTracker(tracking_uri=tracking_uri, timeout_seconds=timeout_seconds)
