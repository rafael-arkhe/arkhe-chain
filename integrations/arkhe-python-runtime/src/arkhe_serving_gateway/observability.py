"""Observabilidade operacional para `arkhe_serving_gateway` (W3C Trace Context, JSON logs e Prometheus)."""

from __future__ import annotations

import json
import logging
import re
import secrets
import threading
from collections.abc import Mapping
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SERVICE_NAME = "arkhe-serving-gateway"
PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

_W3C_TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_ZERO_TRACE_ID = "0" * 32
_ZERO_PARENT_ID = "0" * 16

DEFAULT_DURATION_BUCKETS: tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)

TRACEPARENT_CTX: ContextVar[str | None] = ContextVar("arkhe_serving_traceparent", default=None)
TRACESTATE_CTX: ContextVar[str | None] = ContextVar("arkhe_serving_tracestate", default=None)

_LOGGER = logging.getLogger("arkhe_serving_gateway")

_LEVEL_MAP: dict[str, int] = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "WARN": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}


def _generate_traceparent() -> str:
    """Gera um cabeçalho W3C `traceparent` válido usando `secrets.token_hex`."""
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    return f"00-{trace_id}-{span_id}-01"


def extract_trace_id(traceparent: str | None) -> str | None:
    """Extrai o `trace_id` (32 caracteres hexadecimais) de um `traceparent` W3C válido."""
    if not traceparent:
        return None
    match = _W3C_TRACEPARENT_RE.match(traceparent.strip().lower())
    if match is None:
        return None
    trace_id, parent_id, _ = match.groups()
    if trace_id == _ZERO_TRACE_ID or parent_id == _ZERO_PARENT_ID:
        return None
    return trace_id


def extract_or_create_traceparent(headers: Mapping[str, str]) -> tuple[str, str | None]:
    """Valida `traceparent` W3C (`00-<32hex>-<16hex>-<2hex>`) nos cabeçalhos ou gera um novo."""
    raw_traceparent: str | None = None
    raw_tracestate: str | None = None
    for key, value in headers.items():
        lower_key = key.lower()
        if lower_key == "traceparent" and raw_traceparent is None:
            raw_traceparent = value
        elif lower_key == "tracestate" and raw_tracestate is None:
            raw_tracestate = value

    if raw_traceparent is not None:
        normalized = raw_traceparent.strip().lower()
        match = _W3C_TRACEPARENT_RE.match(normalized)
        if match is not None:
            trace_id, parent_id, _ = match.groups()
            if trace_id != _ZERO_TRACE_ID and parent_id != _ZERO_PARENT_ID:
                cleaned_state = (
                    raw_tracestate.strip() if raw_tracestate and raw_tracestate.strip() else None
                )
                return normalized, cleaned_state

    return _generate_traceparent(), None


def inject_traceparent_headers(
    headers: dict[str, str],
    traceparent: str,
    tracestate: str | None = None,
) -> dict[str, str]:
    """Injeta `traceparent` e `tracestate` (opcional) em um dicionário de cabeçalhos HTTP."""
    for existing_key in list(headers.keys()):
        lower_key = existing_key.lower()
        if lower_key == "traceparent" or (lower_key == "tracestate" and tracestate):
            del headers[existing_key]
    headers["traceparent"] = traceparent
    if tracestate and tracestate.strip():
        headers["tracestate"] = tracestate.strip()
    return headers


def set_trace_context(
    traceparent: str,
    tracestate: str | None = None,
) -> tuple[Token[str | None], Token[str | None]]:
    """Armazena `traceparent` e `tracestate` ativos nas `ContextVar` da requisição atual."""
    tp_token = TRACEPARENT_CTX.set(traceparent)
    ts_token = TRACESTATE_CTX.set(tracestate)
    return tp_token, ts_token


def reset_trace_context(tokens: tuple[Token[str | None], Token[str | None]]) -> None:
    """Restaura as `ContextVar` de rastreamento ao estado anterior."""
    tp_token, ts_token = tokens
    TRACEPARENT_CTX.reset(tp_token)
    TRACESTATE_CTX.reset(ts_token)


def get_current_traceparent() -> str | None:
    """Retorna o `traceparent` ativo no contexto assíncrono atual, se houver."""
    return TRACEPARENT_CTX.get()


def get_current_tracestate() -> str | None:
    """Retorna o `tracestate` ativo no contexto assíncrono atual, se houver."""
    return TRACESTATE_CTX.get()


def inject_current_traceparent_headers(headers: dict[str, str] | None = None) -> dict[str, str]:
    """Injeta o `traceparent`/`tracestate` do contexto atual em `headers`."""
    target = {} if headers is None else headers
    traceparent = TRACEPARENT_CTX.get()
    if traceparent:
        inject_traceparent_headers(target, traceparent, TRACESTATE_CTX.get())
    return target


def log_event(event: str, *, level: str = "INFO", **fields: Any) -> str:
    """Emite um evento de log estruturado em JSON com correlação W3C Trace Context."""
    normalized_level = level.upper()
    numeric_level = _LEVEL_MAP.get(normalized_level, logging.INFO)

    explicit_traceparent = fields.pop("traceparent", None)
    traceparent = (
        str(explicit_traceparent) if explicit_traceparent is not None else TRACEPARENT_CTX.get()
    )
    explicit_trace_id = fields.pop("trace_id", None)
    trace_id = (
        str(explicit_trace_id) if explicit_trace_id is not None else extract_trace_id(traceparent)
    )

    record: dict[str, Any] = {
        "timestamp": datetime.now(UTC).isoformat(),
        "level": normalized_level,
        "service": SERVICE_NAME,
        "event": event,
        "trace_id": trace_id,
        "traceparent": traceparent,
    }
    for key, value in fields.items():
        if value is not None:
            record[key] = value

    serialized = json.dumps(
        record,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
        default=str,
    )
    _LOGGER.log(numeric_level, serialized)
    return serialized


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_prom_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    rendered = ",".join(f'{k}="{_escape_prom_label(v)}"' for k, v in labels)
    return f"{{{rendered}}}"


@dataclass
class _HistogramSeries:
    buckets: tuple[float, ...]
    bucket_counts: list[int] = field(init=False)
    total_count: int = 0
    total_sum: float = 0.0

    def __post_init__(self) -> None:
        self.bucket_counts = [0] * len(self.buckets)

    def observe(self, value: float) -> None:
        clamped = max(0.0, float(value))
        self.total_count += 1
        self.total_sum += clamped
        for idx, bound in enumerate(self.buckets):
            if clamped <= bound:
                self.bucket_counts[idx] += 1


class ServingMetricsRegistry:
    """Registro de métricas Prometheus (formato text exposition 0.0.4) para o serving gateway."""

    def __init__(self, *, duration_buckets: tuple[float, ...] = DEFAULT_DURATION_BUCKETS) -> None:
        self._lock = threading.Lock()
        self._duration_buckets = tuple(sorted(duration_buckets))
        self._requests_total: dict[tuple[str, str, str], int] = {}
        self._request_durations: dict[tuple[str, str], _HistogramSeries] = {}
        self._upstream_errors_total: dict[tuple[str, str], int] = {}
        self._queue_enqueued_total: dict[tuple[str, str], int] = {}
        self._ttft_seconds: dict[tuple[str, str], _HistogramSeries] = {}
        self._tpot_seconds: dict[tuple[str, str], _HistogramSeries] = {}
        self._context_limit_rejections_total: dict[tuple[str, str], int] = {}
        self._ws_rejections_total: dict[tuple[str, str], int] = {}

    def observe_request(
        self,
        *,
        method: str,
        route: str,
        status_code: int,
        duration_seconds: float,
    ) -> None:
        """Registra uma requisição HTTP finalizada no contador e histograma Prometheus."""
        norm_method = method.upper()
        req_key = (norm_method, route, str(status_code))
        dur_key = (norm_method, route)
        with self._lock:
            self._requests_total[req_key] = self._requests_total.get(req_key, 0) + 1
            series = self._request_durations.get(dur_key)
            if series is None:
                series = _HistogramSeries(buckets=self._duration_buckets)
                self._request_durations[dur_key] = series
            series.observe(duration_seconds)

    def observe_ttft(self, *, backend: str, route: str, ttft_seconds: float) -> None:
        """Registra uma observação de Time to First Token (TTFT) em segundos."""
        key = (backend, route)
        with self._lock:
            series = self._ttft_seconds.get(key)
            if series is None:
                series = _HistogramSeries(buckets=self._duration_buckets)
                self._ttft_seconds[key] = series
            series.observe(ttft_seconds)

    def observe_tpot(self, *, backend: str, route: str, tpot_seconds: float) -> None:
        """Registra uma observação de Time Per Output Token (TPOT) em segundos."""
        key = (backend, route)
        with self._lock:
            series = self._tpot_seconds.get(key)
            if series is None:
                series = _HistogramSeries(buckets=self._duration_buckets)
                self._tpot_seconds[key] = series
            series.observe(tpot_seconds)

    def inc_context_limit_rejection(self, *, route: str, reason: str) -> None:
        """Incrementa o contador de rejeições fail-closed por orçamento de contexto/KV cache."""
        key = (route, reason)
        with self._lock:
            self._context_limit_rejections_total[key] = (
                self._context_limit_rejections_total.get(key, 0) + 1
            )

    def inc_ws_rejection(self, *, route: str, reason: str) -> None:
        """Incrementa o contador de rejeições fail-closed da guarda de borda WebSocket."""
        key = (route, reason)
        with self._lock:
            self._ws_rejections_total[key] = self._ws_rejections_total.get(key, 0) + 1

    def inc_upstream_error(self, *, backend: str, error_code: str) -> None:
        """Incrementa o contador de erros upstream (vLLM, Ollama, arkhe-ask, Redis, etc.)."""
        key = (backend, error_code)
        with self._lock:
            self._upstream_errors_total[key] = self._upstream_errors_total.get(key, 0) + 1

    def inc_queue_enqueued(self, *, queue_name: str, backend: str) -> None:
        """Incrementa o contador de jobs assíncronos enfileirados."""
        key = (queue_name, backend)
        with self._lock:
            self._queue_enqueued_total[key] = self._queue_enqueued_total.get(key, 0) + 1

    @staticmethod
    def _append_histogram(
        lines: list[str],
        *,
        metric_name: str,
        help_text: str,
        label_names: tuple[str, str],
        series_map: Mapping[tuple[str, str], _HistogramSeries],
    ) -> None:
        lines.append(f"# HELP {metric_name} {help_text}")
        lines.append(f"# TYPE {metric_name} histogram")
        k1, k2 = label_names
        for (v1, v2), series in sorted(series_map.items()):
            for bound, bucket_count in zip(series.buckets, series.bucket_counts, strict=True):
                labels = _format_prom_labels(((k1, v1), (k2, v2), ("le", f"{bound:g}")))
                lines.append(f"{metric_name}_bucket{labels} {bucket_count}")
            inf_labels = _format_prom_labels(((k1, v1), (k2, v2), ("le", "+Inf")))
            lines.append(f"{metric_name}_bucket{inf_labels} {series.total_count}")
            base_labels = _format_prom_labels(((k1, v1), (k2, v2)))
            lines.append(f"{metric_name}_sum{base_labels} {series.total_sum:.6f}")
            lines.append(f"{metric_name}_count{base_labels} {series.total_count}")

    def render_prometheus(self) -> str:
        """Serializa todas as métricas registradas no formato Prometheus text exposition 0.0.4."""
        lines: list[str] = []
        with self._lock:
            lines.append(
                "# HELP arkhe_serving_requests_total Total de requisições HTTP processadas pelo serving gateway."
            )
            lines.append("# TYPE arkhe_serving_requests_total counter")
            for (method, route, status_code), count in sorted(self._requests_total.items()):
                labels = _format_prom_labels(
                    (("method", method), ("route", route), ("status_code", status_code))
                )
                lines.append(f"arkhe_serving_requests_total{labels} {count}")

            self._append_histogram(
                lines,
                metric_name="arkhe_serving_request_duration_seconds",
                help_text="Duração das requisições HTTP em segundos.",
                label_names=("method", "route"),
                series_map=self._request_durations,
            )

            self._append_histogram(
                lines,
                metric_name="arkhe_serving_ttft_seconds",
                help_text="Time to First Token (TTFT) em segundos no serving gateway.",
                label_names=("backend", "route"),
                series_map=self._ttft_seconds,
            )

            self._append_histogram(
                lines,
                metric_name="arkhe_serving_tpot_seconds",
                help_text="Time Per Output Token (TPOT) em segundos no serving gateway.",
                label_names=("backend", "route"),
                series_map=self._tpot_seconds,
            )

            lines.append(
                "# HELP arkhe_serving_context_limit_rejections_total "
                "Total de rejeições fail-closed por orçamento de contexto/KV cache."
            )
            lines.append("# TYPE arkhe_serving_context_limit_rejections_total counter")
            for (route, reason), count in sorted(self._context_limit_rejections_total.items()):
                labels = _format_prom_labels((("route", route), ("reason", reason)))
                lines.append(f"arkhe_serving_context_limit_rejections_total{labels} {count}")

            lines.append(
                "# HELP arkhe_serving_ws_rejections_total "
                "Total de rejeições fail-closed na borda WebSocket do serving gateway."
            )
            lines.append("# TYPE arkhe_serving_ws_rejections_total counter")
            for (route, reason), count in sorted(self._ws_rejections_total.items()):
                labels = _format_prom_labels((("route", route), ("reason", reason)))
                lines.append(f"arkhe_serving_ws_rejections_total{labels} {count}")

            lines.append(
                "# HELP arkhe_serving_upstream_errors_total Total de falhas em backends upstream e fila."
            )
            lines.append("# TYPE arkhe_serving_upstream_errors_total counter")
            for (backend, error_code), count in sorted(self._upstream_errors_total.items()):
                labels = _format_prom_labels((("backend", backend), ("error_code", error_code)))
                lines.append(f"arkhe_serving_upstream_errors_total{labels} {count}")

            lines.append(
                "# HELP arkhe_serving_queue_enqueued_total Total de jobs assíncronos enfileirados."
            )
            lines.append("# TYPE arkhe_serving_queue_enqueued_total counter")
            for (queue_name, backend), count in sorted(self._queue_enqueued_total.items()):
                labels = _format_prom_labels((("queue_name", queue_name), ("backend", backend)))
                lines.append(f"arkhe_serving_queue_enqueued_total{labels} {count}")

        return "\n".join(lines) + "\n"
