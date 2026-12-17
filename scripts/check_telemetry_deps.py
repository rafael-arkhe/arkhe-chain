#!/usr/bin/env python3
"""Verify arkhe-telemetry Cargo dependencies and observability backend contracts.

Checks:
1. Active runtime service crates depend on `arkhe-telemetry` with proper features.
2. `ops/prometheus/otel-collector.yaml` routes traces to `otlp/backend` using
   `${env:ARKHE_OTLP_TRACES_ENDPOINT}` with explicit TLS env vars and never `debug`.
3. All three Prometheus configs use `file_sd_configs` pointing to
   `/etc/prometheus/targets/alertmanager-targets.json` with no hardcoded
   `alertmanager:9093` static targets.
4. `ops/grafana/provisioning/datasources/datasource.yml` parameterizes Tempo via
   `${ARKHE_TEMPO_URL:-http://tempo:3200}`.
5. Root `docker-compose.yml` isolates optional `tempo` and `alertmanager` behind
   `local-observability`, while jobplan and solana-swap-firewall do not duplicate
   those services.
6. Prometheus `file_sd_configs` JSON target files conform to the expected schema.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
import tomllib
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent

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
    ("orchestration/arkhe-runtime", True),
    ("orchestration/arkhe-broker-daemon", False),
    ("orchestration/arkhe-safety-daemon", False),
    ("verification/crates/arkhe-license-issuer", True),
    ("p2p/services/l4-governance-gateway", True),
    ("p2p/services/governance-sidecar", False),
    ("p2p/services/omninode", False),
    ("p2p/services/hyperspace-node", False),
    ("packaging/core/crates/arkhe-provenance-mcp", True),
]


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


def check_compose_observability_contract(root: pathlib.Path = ROOT) -> list[str]:
    errors: list[str] = []
    root_compose = root / "docker-compose.yml"
    if not root_compose.is_file():
        errors.append("missing docker-compose.yml")
    else:
        text = root_compose.read_text(encoding="utf-8")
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
    errors.extend(check_prometheus_file_sd_contract())
    errors.extend(check_grafana_datasource_contract())
    errors.extend(check_compose_observability_contract())

    if ALERTMANAGER_FILE_SD_HOST_PATH.is_file():
        errors.extend(validate_alertmanager_file_sd_file(ALERTMANAGER_FILE_SD_HOST_PATH))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: verified arkhe-telemetry dependency contract across {len(RUNTIME_SERVICES)} runtime services "
        "and external observability backend wiring."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
