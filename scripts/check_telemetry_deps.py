#!/usr/bin/env python3
"""Verify arkhe-telemetry Cargo dependencies and observability backend contracts.

Checks:
1. Active runtime service crates depend on `arkhe-telemetry` with proper features.
2. `ops/prometheus/otel-collector.yaml` routes traces to `otlp/backend` using
   `${env:ARKHE_OTLP_TRACES_ENDPOINT}` with explicit TLS env vars and never `debug`.
3. `ops/prometheus/alertmanager.yml` defines explicit routing for `critical` and
   `warning` SLO alerts to webhook receivers (never a silent null sink).
4. All three Prometheus configs use `file_sd_configs` pointing to
   `/etc/prometheus/targets/alertmanager-targets.json` with no hardcoded
   `alertmanager:9093` static targets.
5. `ops/grafana/provisioning/datasources/datasource.yml` parameterizes Tempo via
   `${ARKHE_TEMPO_URL:-http://tempo:3200}`.
6. Root `docker-compose.yml` isolates optional `tempo` and `alertmanager` behind
   `local-observability`, while jobplan and solana-swap-firewall do not duplicate
   those services, and no Compose stack uses Compose v2 `include:` directives.
7. Prometheus `file_sd_configs` JSON target files conform to the expected schema.
8. Live `ops/prometheus/prometheus.yml` scrapes `runtime:8080/metrics` (`arkhe-runtime`)
   and `mcp:8787/metrics` (`arkhe-provenance-mcp`) with `honor_labels: true` so all
   `arkhe_acal_*` series referenced by `ops/prometheus/slo-rules.yml` (`arkhe_acal_slo_rules`)
   reach Prometheus.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent

SUPPORTED_LOCKFILE_ECOSYSTEMS: frozenset[str] = frozenset({"cargo", "uv", "npm", "pnpm"})
ALLOWED_DEP_ROLES: frozenset[str] = frozenset({"telemetry", "eval_harness"})


@dataclass(frozen=True)
class LockedDepSpec:
    """Contrato fail-closed de dependência fixada por versão exata e hash em lockfile."""

    name: str
    ecosystem: str
    lockfile: str
    exact_version: str
    expected_hash: str
    role: str = "telemetry"


# Catálogo canônico de dependências de telemetria e harness de avaliação fixadas em lockfile.
LOCKED_TELEMETRY_AND_EVAL_DEPS: tuple[LockedDepSpec, ...] = (
    # Telemetria Rust (Cargo.lock)
    LockedDepSpec(
        name="opentelemetry",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.33.1",
        expected_hash="8c1f1a6ac9c875a4941e4c7c085b61e8f4daa326de03b4701768c3491a6ad9ee",
        role="telemetry",
    ),
    LockedDepSpec(
        name="opentelemetry_sdk",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.33.1",
        expected_hash="372a912db2974d1990207006fd0e3aa0ef3fd4ad3be43c65cfaadf2206866061",
        role="telemetry",
    ),
    LockedDepSpec(
        name="opentelemetry-otlp",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.33.1",
        expected_hash="0756af24841e367128ef31c831999937b8b5c5197d47914590d8f4e2e88c2e1a",
        role="telemetry",
    ),
    LockedDepSpec(
        name="tracing",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.1.44",
        expected_hash="63e71662fa4b2a2c3a26f570f037eb95bb1f85397f3cd8076caed2f026a6d100",
        role="telemetry",
    ),
    LockedDepSpec(
        name="tracing-opentelemetry",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.34.0",
        expected_hash="0a904802a1b902f43638b677ff2a650847e3b4404101b6c586d648e8c1e3e8fe",
        role="telemetry",
    ),
    LockedDepSpec(
        name="tracing-subscriber",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.3.23",
        expected_hash="cb7f578e5945fb242538965c2d0b04418d38ec25c79d160cd279bf0731c8d319",
        role="telemetry",
    ),
    LockedDepSpec(
        name="metrics",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.24.6",
        expected_hash="89550ee9f79e88fef3119de263694973a8adb26c21d75322164fb8c493039fe2",
        role="telemetry",
    ),
    LockedDepSpec(
        name="metrics-exporter-prometheus",
        ecosystem="cargo",
        lockfile="Cargo.lock",
        exact_version="0.18.3",
        expected_hash="1db0d8f1fc9e62caebd0319e11eaec5822b0186c171568f0480b46a0137f9108",
        role="telemetry",
    ),
    # Telemetria e harness de avaliação Python (uv.lock)
    LockedDepSpec(
        name="pytest",
        ecosystem="uv",
        lockfile="uv.lock",
        exact_version="9.2.0",
        expected_hash="sha256:97c4f3b1f3c7414aa36465e09b8220f1d03627993bd51b1282e193753c80557b",
        role="eval_harness",
    ),
    LockedDepSpec(
        name="httpx",
        ecosystem="uv",
        lockfile="uv.lock",
        exact_version="0.29.0",
        expected_hash="sha256:700928ee6c1f4213795e67c47eba8f8553639069fea89199f71d654e38edc593",
        role="eval_harness",
    ),
    LockedDepSpec(
        name="opentelemetry-api",
        ecosystem="uv",
        lockfile="uv.lock",
        exact_version="1.46.1",
        expected_hash="sha256:070965952c8c5c5fe4784b19c1a413aaa9d4f9e0651bc3cbac4aa8a74888acd9",
        role="telemetry",
    ),
    LockedDepSpec(
        name="prometheus-client",
        ecosystem="uv",
        lockfile="uv.lock",
        exact_version="0.26.0",
        expected_hash="sha256:04a91bcf94e2cf74a44a1a874d651a2e853ed354b6e822f3b7487751465d5c2b",
        role="telemetry",
    ),
    # Harness de avaliação Web/A11y (pnpm-lock.yaml)
    LockedDepSpec(
        name="@playwright/test",
        ecosystem="pnpm",
        lockfile="pnpm-lock.yaml",
        exact_version="1.65.2",
        expected_hash="sha512-YCNiTHPXCL7V3SOXfjAW27WcmwhqtInvsSbz8by1nRKZ7n6/GGgZfXtEx2ALLs+yUpiMptPFCT9V4HskTVw8Tg==",
        role="eval_harness",
    ),
    LockedDepSpec(
        name="@axe-core/playwright",
        ecosystem="pnpm",
        lockfile="pnpm-lock.yaml",
        exact_version="4.10.2",
        expected_hash="sha512-6/b5BJjG6hDaRNtgzLIfKr5DfwyiLHO4+ByTLB0cJgWSM8Ll7KqtdblIS6bEkwSF642/Ex91vNqIl3GLXGlceg==",
        role="eval_harness",
    ),
)


def check_locked_telemetry_and_eval_deps(
    root: pathlib.Path = ROOT,
    specs: Sequence[LockedDepSpec] = LOCKED_TELEMETRY_AND_EVAL_DEPS,
) -> list[str]:
    """Valida que cada LockedDepSpec possui versão exata e hash verificado em lockfile."""
    # Interface definida no Commit 1; validação implementada no Commit 2.
    _ = (root, specs)
    return []

ALERTMANAGER_FILE_SD_CONTAINER_PATH = "/etc/prometheus/targets/alertmanager-targets.json"
ALERTMANAGER_FILE_SD_HOST_PATH = ROOT / "ops/local/alertmanager-targets.json"

PROMETHEUS_CONFIGS: tuple[str, ...] = (
    "ops/prometheus/prometheus.yml",
    "ops/jobplan/telemetry/prometheus.yml",
    "ops/solana-swap-firewall/prometheus.yml",
)

SECONDARY_COMPOSE_FILES: tuple[str, ...] = (
    "ops/jobplan/docker-compose.yml",
    "ops/solana-swap-firewall/docker-compose.yml",
)

TARGET_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9._-]+:(\d{1,5})$")

# Active runtime service crates in arkhe-chain: (relative_dir, is_http_service)
RUNTIME_SERVICES: list[tuple[str, bool]] = [
    ("apps/arkhe-ask", True),
    ("apps/arkhe-custody", True),
    ("integration/arkhe-anchor-gateway", True),
    ("orchestration/arkhe-runtime", True),
    ("orchestration/arkhe-attestation-daemon", False),
    ("orchestration/arkhe-broker-daemon", False),
    ("orchestration/arkhe-safety-daemon", False),
    ("verification/crates/arkhe-license-issuer", True),
    ("p2p/services/l4-governance-gateway", True),
    ("p2p/services/governance-sidecar", False),
    ("p2p/services/omninode", False),
    ("p2p/services/hyperspace-node", False),
    ("packaging/core/crates/arkhe-provenance-mcp", True),
]


def _strip_yaml_comment(line: str) -> str:
    """Remove trailing YAML comments outside single/double quotes."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _parse_top_level_blocks(text: str) -> dict[str, list[str]]:
    """Split a YAML document into top-level key -> indented body lines."""
    blocks: dict[str, list[str]] = {}
    current_key: str | None = None
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line.rstrip("\r"))
        if not cleaned.strip():
            continue
        indent = _indent_of(cleaned)
        if indent == 0:
            match = re.match(r"^([A-Za-z0-9_./-]+)\s*:(.*)$", cleaned)
            if match:
                current_key = match.group(1)
                blocks.setdefault(current_key, [])
                inline_val = match.group(2).strip()
                if inline_val:
                    blocks[current_key].append("  " + inline_val)
            else:
                current_key = None
        elif current_key is not None:
            blocks[current_key].append(cleaned)
    return blocks


def _extract_yaml_block(text: str, key: str, indent: int = 0) -> str:
    """Return the indented block following `<spaces><key>:` in a YAML document."""
    lines = text.splitlines()
    prefix = " " * indent
    header = f"{prefix}{key}:"
    start_idx: int | None = None
    for idx, line in enumerate(lines):
        stripped = line.rstrip()
        if stripped == header or stripped.startswith(header + " "):
            start_idx = idx + 1
            break
    if start_idx is None:
        return ""

    block_lines: list[str] = []
    for line in lines[start_idx:]:
        if not line.strip() or line.lstrip().startswith("#"):
            block_lines.append(line)
            continue
        leading_spaces = len(line) - len(line.lstrip(" "))
        if leading_spaces <= indent:
            break
        block_lines.append(line)
    return "\n".join(block_lines)


def _parse_inline_yaml_list(value: str) -> list[str]:
    """Parse a simple inline YAML list like `[otlp/backend]` or `[a, b]`."""
    raw = value.strip()
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [item.strip().strip("\"'") for item in inner.split(",") if item.strip()]
    return []


def validate_alertmanager_file_sd_payload(payload: Any) -> list[str]:
    """Validate a Prometheus `file_sd_configs` JSON payload for Alertmanager targets."""
    errors: list[str] = []
    if not isinstance(payload, list) or not payload:
        return ["file_sd_configs payload must be a non-empty JSON array"]

    for idx, entry in enumerate(payload):
        if not isinstance(entry, dict):
            errors.append(f"file_sd_configs[{idx}] must be a JSON object")
            continue

        targets = entry.get("targets")
        if not isinstance(targets, list) or not targets:
            errors.append(f"file_sd_configs[{idx}].targets must be a non-empty list")
        else:
            for t_idx, target in enumerate(targets):
                if not isinstance(target, str) or not target.strip():
                    errors.append(
                        f"file_sd_configs[{idx}].targets[{t_idx}] must be a non-empty string"
                    )
                    continue
                if "://" in target:
                    errors.append(
                        f"file_sd_configs[{idx}].targets[{t_idx}] must be host:port without URL scheme: {target!r}"
                    )
                    continue
                match = TARGET_HOST_PORT_RE.fullmatch(target)
                if not match:
                    errors.append(
                        f"file_sd_configs[{idx}].targets[{t_idx}] is not a valid host:port target: {target!r}"
                    )
                    continue
                port = int(match.group(1))
                if not (1 <= port <= 65535):
                    errors.append(
                        f"file_sd_configs[{idx}].targets[{t_idx}] port out of range: {port}"
                    )

        labels = entry.get("labels")
        if labels is not None:
            if not isinstance(labels, dict):
                errors.append(f"file_sd_configs[{idx}].labels must be a JSON object")
            else:
                for k, v in labels.items():
                    if not isinstance(k, str) or not isinstance(v, str):
                        errors.append(f"file_sd_configs[{idx}].labels must map strings to strings")
                        break

    return errors


def validate_alertmanager_file_sd_file(path: pathlib.Path) -> list[str]:
    """Load and validate a Prometheus `file_sd_configs` JSON file on disk."""
    if not path.is_file():
        return [f"missing file_sd_configs target file: {path}"]
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"invalid JSON in {path}: {exc}"]
    return [f"{path}: {err}" for err in validate_alertmanager_file_sd_payload(payload)]


def check_runtime_service_deps(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    for rel_dir, is_http in RUNTIME_SERVICES:
        manifest_path = root / rel_dir / "Cargo.toml"
        if not manifest_path.is_file():
            errors.append(f"missing manifest: {rel_dir}/Cargo.toml")
            continue

        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        deps = data.get("dependencies", {})

        if "arkhe-observability" not in deps:
            errors.append(f"{rel_dir}: missing `arkhe-observability` dependency")

        if "arkhe-telemetry" not in deps:
            errors.append(f"{rel_dir}: missing `arkhe-telemetry` dependency")
            continue

        telemetry_dep = deps["arkhe-telemetry"]
        features = telemetry_dep.get("features", []) if isinstance(telemetry_dep, dict) else []

        if is_http:
            if "http" not in features:
                errors.append(
                    f"{rel_dir}: HTTP service must enable `http` feature on `arkhe-telemetry`"
                )
        else:
            if "http" in features:
                errors.append(
                    f"{rel_dir}: non-HTTP daemon must not enable `http` feature on `arkhe-telemetry`"
                )
            if "axum" in deps:
                errors.append(f"{rel_dir}: non-HTTP daemon must not depend on `axum`")

        if "tracing-subscriber" in deps:
            errors.append(
                f"{rel_dir}: must use `arkhe-telemetry` instead of direct `tracing-subscriber` dependency"
            )
    return errors


def check_otel_collector_contract(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    otel_path = root / "ops/prometheus/otel-collector.yaml"
    if not otel_path.is_file():
        return ["missing ops/prometheus/otel-collector.yaml"]

    text = otel_path.read_text(encoding="utf-8")
    exporters_block = _extract_yaml_block(text, "exporters", indent=0)
    if not exporters_block:
        return ["ops/prometheus/otel-collector.yaml: missing top-level `exporters:` section"]

    if re.search(r"^\s{2}debug\s*:", exporters_block, flags=re.MULTILINE):
        errors.append(
            "ops/prometheus/otel-collector.yaml: `debug` exporter must be removed from `exporters`"
        )

    otlp_backend_block = _extract_yaml_block(exporters_block, "otlp/backend", indent=2)
    if not otlp_backend_block:
        errors.append(
            "ops/prometheus/otel-collector.yaml: missing `otlp/backend` exporter under `exporters`"
        )
    else:
        if "${env:ARKHE_OTLP_TRACES_ENDPOINT}" not in otlp_backend_block:
            errors.append(
                "ops/prometheus/otel-collector.yaml: `otlp/backend` must read `${env:ARKHE_OTLP_TRACES_ENDPOINT}`"
            )
        if (
            "tls:" not in otlp_backend_block
            or "ARKHE_OTLP_TRACES_TLS_INSECURE" not in otlp_backend_block
        ):
            errors.append(
                "ops/prometheus/otel-collector.yaml: `otlp/backend` must configure explicit `tls` via `ARKHE_OTLP_TRACES_TLS_INSECURE`"
            )

    service_block = _extract_yaml_block(text, "service", indent=0)
    pipelines_block = _extract_yaml_block(service_block, "pipelines", indent=2)
    traces_block = _extract_yaml_block(pipelines_block, "traces", indent=4)
    if not traces_block:
        errors.append(
            "ops/prometheus/otel-collector.yaml: missing `service.pipelines.traces` section"
        )
    else:
        exporters_match = re.search(
            r"^\s{6}exporters\s*:\s*(.*)$", traces_block, flags=re.MULTILINE
        )
        if not exporters_match:
            errors.append(
                "ops/prometheus/otel-collector.yaml: missing `exporters` in `service.pipelines.traces`"
            )
        else:
            inline = exporters_match.group(1).strip()
            if inline:
                trace_exporters = _parse_inline_yaml_list(inline)
            else:
                list_block = _extract_yaml_block(traces_block, "exporters", indent=6)
                trace_exporters = [
                    line.strip().lstrip("-").strip().strip("\"'")
                    for line in list_block.splitlines()
                    if line.strip().startswith("-")
                ]
            if "debug" in trace_exporters:
                errors.append(
                    "ops/prometheus/otel-collector.yaml: `service.pipelines.traces` must not export to `debug`"
                )
            if "otlp/backend" not in trace_exporters:
                errors.append(
                    "ops/prometheus/otel-collector.yaml: `service.pipelines.traces` must export to `otlp/backend`"
                )

    return errors


def check_alertmanager_config(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    am_path = root / "ops/prometheus/alertmanager.yml"
    if not am_path.is_file():
        return ["missing Alertmanager config: ops/prometheus/alertmanager.yml"]

    text = am_path.read_text(encoding="utf-8")
    blocks = _parse_top_level_blocks(text)

    route_text = "\n".join(blocks.get("route", []))
    if not route_text:
        errors.append("ops/prometheus/alertmanager.yml: missing top-level `route` block")
    else:
        for severity in ("critical", "warning"):
            if not re.search(
                rf'severity\s*=\s*"{severity}"|severity\s*:\s*["\']?{severity}["\']?',
                route_text,
            ):
                errors.append(
                    f"ops/prometheus/alertmanager.yml: missing explicit route matcher for severity `{severity}`"
                )

    routed_receivers = re.findall(r"receiver\s*:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?", route_text)
    if not routed_receivers:
        errors.append("ops/prometheus/alertmanager.yml: no receivers configured in `route`")

    receivers_lines = blocks.get("receivers", [])
    if not receivers_lines:
        errors.append("ops/prometheus/alertmanager.yml: missing top-level `receivers` block")
        return errors

    receivers_map: dict[str, list[str]] = {}
    current_name: str | None = None
    for line in receivers_lines:
        name_match = re.match(r"^\s*-\s*name\s*:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?\s*$", line)
        if name_match:
            current_name = name_match.group(1)
            receivers_map[current_name] = []
        elif current_name is not None:
            receivers_map[current_name].append(line)

    for receiver in sorted(set(routed_receivers)):
        if receiver.lower() in {"null", "blackhole", "devnull"}:
            errors.append(
                f"ops/prometheus/alertmanager.yml: receiver `{receiver}` must not be a silent null sink"
            )
            continue
        if receiver not in receivers_map:
            errors.append(
                f"ops/prometheus/alertmanager.yml: routed receiver `{receiver}` is not defined under `receivers`"
            )
            continue
        body = "\n".join(receivers_map[receiver])
        if "webhook_configs:" not in body or not re.search(r"url\s*:\s*['\"]?https?://\S+", body):
            errors.append(
                f"ops/prometheus/alertmanager.yml: receiver `{receiver}` must configure a `webhook_configs` HTTP(S) URL"
            )

    return errors


def check_prometheus_file_sd_contract(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    for rel_path in PROMETHEUS_CONFIGS:
        path = root / rel_path
        if not path.is_file():
            errors.append(f"missing Prometheus config: {rel_path}")
            continue
        text = path.read_text(encoding="utf-8")
        alerting_block = _extract_yaml_block(text, "alerting", indent=0)
        if not alerting_block:
            errors.append(f"{rel_path}: missing `alerting:` section")
            continue
        if "alertmanager:9093" in alerting_block:
            errors.append(
                f"{rel_path}: must not hardcode `alertmanager:9093` static target under `alerting`"
            )
        if "file_sd_configs:" not in alerting_block:
            errors.append(f"{rel_path}: `alerting.alertmanagers` must use `file_sd_configs`")
        if ALERTMANAGER_FILE_SD_CONTAINER_PATH not in alerting_block:
            errors.append(
                f"{rel_path}: `file_sd_configs` must reference `{ALERTMANAGER_FILE_SD_CONTAINER_PATH}`"
            )
    return errors


def check_grafana_datasource_contract(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    ds_path = root / "ops/grafana/provisioning/datasources/datasource.yml"
    if not ds_path.is_file():
        return ["missing ops/grafana/provisioning/datasources/datasource.yml"]
    text = ds_path.read_text(encoding="utf-8")
    expected = "url: ${ARKHE_TEMPO_URL:-http://tempo:3200}"
    if expected not in text:
        errors.append(
            f"ops/grafana/provisioning/datasources/datasource.yml: Tempo datasource must declare `{expected}`"
        )
    if re.search(r"^\s*url:\s*http://tempo:3200\s*$", text, flags=re.MULTILINE):
        errors.append(
            "ops/grafana/provisioning/datasources/datasource.yml: hardcoded `url: http://tempo:3200` is forbidden"
        )
    return errors


def _parse_scrape_jobs(prometheus_text: str) -> dict[str, str]:
    """Return mapping of job_name -> YAML text block under `scrape_configs:`."""
    scrape_block = _extract_yaml_block(prometheus_text, "scrape_configs", indent=0)
    if not scrape_block:
        return {}
    jobs: dict[str, list[str]] = {}
    current_job: str | None = None
    for raw_line in scrape_block.splitlines():
        cleaned = _strip_yaml_comment(raw_line.rstrip("\r"))
        if not cleaned.strip():
            continue
        match = re.match(r"^\s*-\s*job_name\s*:\s*['\"]?([A-Za-z0-9_.-]+)['\"]?\s*$", cleaned)
        if match:
            current_job = match.group(1)
            jobs[current_job] = [cleaned]
        elif current_job is not None:
            jobs[current_job].append(cleaned)
    return {name: "\n".join(lines) for name, lines in jobs.items()}


def check_prometheus_live_scrape_contract(root: pathlib.Path = ROOT) -> list[str]:
    """Verify live Prometheus scrapes runtime/mcp `/metrics` for `arkhe_acal_slo_rules`."""
    errors: list[str] = []
    prom_path = root / "ops/prometheus/prometheus.yml"
    slo_path = root / "ops/prometheus/slo-rules.yml"

    if not prom_path.is_file():
        return ["missing ops/prometheus/prometheus.yml"]
    if not slo_path.is_file():
        return ["missing ops/prometheus/slo-rules.yml"]

    prom_text = prom_path.read_text(encoding="utf-8")
    jobs = _parse_scrape_jobs(prom_text)

    required_jobs: tuple[tuple[str, str], ...] = (
        ("arkhe-runtime", "runtime:8080"),
        ("arkhe-provenance-mcp", "mcp:8787"),
    )
    for job_name, expected_target in required_jobs:
        job_block = jobs.get(job_name)
        if not job_block:
            errors.append(
                f"ops/prometheus/prometheus.yml: missing scrape job `{job_name}` targeting `{expected_target}`"
            )
            continue
        if not re.search(rf"['\"]?{re.escape(expected_target)}['\"]?", job_block):
            errors.append(
                f"ops/prometheus/prometheus.yml: scrape job `{job_name}` must target `{expected_target}`"
            )
        if not re.search(r"^\s*honor_labels\s*:\s*true\s*$", job_block, flags=re.MULTILINE):
            errors.append(
                f"ops/prometheus/prometheus.yml: scrape job `{job_name}` must set `honor_labels: true`"
            )
        metrics_path_match = re.search(
            r"^\s*metrics_path\s*:\s*['\"]?([^\s'\"]+)['\"]?\s*$",
            job_block,
            flags=re.MULTILINE,
        )
        if metrics_path_match and metrics_path_match.group(1) != "/metrics":
            errors.append(
                f"ops/prometheus/prometheus.yml: scrape job `{job_name}` must use `metrics_path: /metrics`"
            )

    slo_text = slo_path.read_text(encoding="utf-8")
    acal_group_match = re.search(
        r"-\s*name\s*:\s*arkhe_acal_slo_rules\b(.*?)(?=\n\s*-\s*name\s*:|\Z)",
        slo_text,
        flags=re.DOTALL,
    )
    if not acal_group_match:
        errors.append("ops/prometheus/slo-rules.yml: missing `arkhe_acal_slo_rules` rule group")
    else:
        acal_metrics = sorted(
            set(re.findall(r"\barkhe_acal_[a-z0-9_]+\b", acal_group_match.group(1)))
        )
        if not acal_metrics:
            errors.append(
                "ops/prometheus/slo-rules.yml: `arkhe_acal_slo_rules` must reference at least one `arkhe_acal_*` metric"
            )
        elif "arkhe-runtime" not in jobs:
            errors.append(
                "ops/prometheus/prometheus.yml: `arkhe_acal_slo_rules` references "
                f"{', '.join(acal_metrics)} without an active `arkhe-runtime` scrape job"
            )

    return errors


def check_compose_observability_contract(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    root_compose = root / "docker-compose.yml"
    if not root_compose.is_file():
        errors.append("missing docker-compose.yml")
    else:
        text = root_compose.read_text(encoding="utf-8")
        if "include" in _parse_top_level_blocks(text):
            errors.append(
                "docker-compose.yml: must not use Compose v2 `include:` directives (podman-compose 1.5 compatibility)"
            )
        services_block = _extract_yaml_block(text, "services", indent=0)
        for svc in ("tempo", "alertmanager"):
            svc_block = _extract_yaml_block(services_block, svc, indent=2)
            if not svc_block:
                errors.append(f"docker-compose.yml: missing optional `{svc}` service")
            elif "local-observability" not in svc_block:
                errors.append(
                    f"docker-compose.yml: `{svc}` must belong to the `local-observability` profile"
                )
        if "./ops/local:/etc/prometheus/targets:ro" not in text:
            errors.append(
                "docker-compose.yml: prometheus must mount `./ops/local:/etc/prometheus/targets:ro`"
            )
        if "ARKHE_OTLP_TRACES_ENDPOINT" not in text:
            errors.append(
                "docker-compose.yml: otel-collector must receive `ARKHE_OTLP_TRACES_ENDPOINT`"
            )
        if "ARKHE_TEMPO_URL" not in text:
            errors.append("docker-compose.yml: grafana must receive `ARKHE_TEMPO_URL`")

    for rel_path in SECONDARY_COMPOSE_FILES:
        path = root / rel_path
        if not path.is_file():
            errors.append(f"missing compose file: {rel_path}")
            continue
        text = path.read_text(encoding="utf-8")
        if "include" in _parse_top_level_blocks(text):
            errors.append(
                f"{rel_path}: must not use Compose v2 `include:` directives (podman-compose 1.5 compatibility)"
            )
        services_block = _extract_yaml_block(text, "services", indent=0)
        for svc in ("tempo", "alertmanager"):
            if _extract_yaml_block(services_block, svc, indent=2):
                errors.append(
                    f"{rel_path}: must not duplicate `{svc}` service (keep local-observability only in root docker-compose.yml)"
                )
        if "../local:/etc/prometheus/targets:ro" not in text:
            errors.append(
                f"{rel_path}: prometheus must mount `../local:/etc/prometheus/targets:ro`"
            )
        if "ARKHE_OTLP_TRACES_ENDPOINT" not in text:
            errors.append(f"{rel_path}: otel-collector must receive `ARKHE_OTLP_TRACES_ENDPOINT`")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--verify-file-sd",
        type=pathlib.Path,
        default=None,
        help="Validate a generated Prometheus file_sd_configs JSON target file.",
    )
    args = parser.parse_args(argv)

    if args.verify_file_sd is not None:
        sd_errors = validate_alertmanager_file_sd_file(args.verify_file_sd)
        if sd_errors:
            for err in sd_errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(f"OK: verified Prometheus file_sd_configs target schema in {args.verify_file_sd}.")
        return 0

    errors: list[str] = []
    errors.extend(check_runtime_service_deps())
    errors.extend(check_otel_collector_contract())
    errors.extend(check_alertmanager_config())
    errors.extend(check_prometheus_file_sd_contract())
    errors.extend(check_prometheus_live_scrape_contract())
    errors.extend(check_grafana_datasource_contract())
    errors.extend(check_compose_observability_contract())

    if ALERTMANAGER_FILE_SD_HOST_PATH.is_file():
        errors.extend(validate_alertmanager_file_sd_file(ALERTMANAGER_FILE_SD_HOST_PATH))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: verified arkhe-telemetry dependency contract across {len(RUNTIME_SERVICES)} runtime services, "
        "Alertmanager SLO routing, and external observability backend wiring."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
