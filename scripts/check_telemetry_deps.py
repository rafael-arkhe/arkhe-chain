#!/usr/bin/env python3
"""Verify telemetry dependency boundaries and observability wiring contracts.

Checks:
1. Every active runtime service binary crate in arkhe-chain depends on
   `arkhe-telemetry`, and non-HTTP daemons do not pull in `axum`.
2. `ops/prometheus/otel-collector.yaml` exports OTLP traces to `otlp/tempo`
   (`tempo:4317`, insecure local transport) and never routes traces to `debug`.
3. `ops/prometheus/alertmanager.yml` defines explicit routing for `critical`
   and `warning` SLO alerts to webhook receivers (never a silent null sink).
4. Every Compose stack mounting `otel-collector.yaml` or targeting
   `alertmanager:9093` defines both `tempo` and `alertmanager` services with
   the required config mounts, `tempo-data` volume, and `podman-compose 1.5`
   compatibility (no Compose v2 `include:` directives).
"""

from __future__ import annotations

import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent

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

REQUIRED_COMPOSE_FILES: tuple[str, ...] = (
    "docker-compose.yml",
    "ops/jobplan/docker-compose.yml",
    "ops/solana-swap-firewall/docker-compose.yml",
)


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


def _parse_named_subblocks(lines: list[str]) -> dict[str, list[str]]:
    """Parse first-level indented mapping keys within a YAML block."""
    if not lines:
        return {}
    non_empty = [line for line in lines if line.strip()]
    if not non_empty:
        return {}
    base_indent = min(_indent_of(line) for line in non_empty)
    subblocks: dict[str, list[str]] = {}
    current_key: str | None = None
    for line in non_empty:
        indent = _indent_of(line)
        if indent == base_indent:
            match = re.match(r"^\s*([A-Za-z0-9_./-]+)\s*:(.*)$", line)
            if match:
                current_key = match.group(1)
                subblocks.setdefault(current_key, [])
                inline_val = match.group(2).strip()
                if inline_val:
                    subblocks[current_key].append(" " * (base_indent + 2) + inline_val)
            else:
                current_key = None
        elif current_key is not None and indent > base_indent:
            subblocks[current_key].append(line)
    return subblocks


def _parse_yaml_list_field(lines: list[str], field: str) -> list[str]:
    """Extract string items from an inline or block YAML list field."""
    for idx, line in enumerate(lines):
        match = re.match(rf"^(\s*){re.escape(field)}\s*:\s*(.*)$", line)
        if not match:
            continue
        field_indent = len(match.group(1))
        rest = match.group(2).strip()
        if rest.startswith("[") and rest.endswith("]"):
            inner = rest[1:-1].strip()
            if not inner:
                return []
            return [item.strip().strip("'\"") for item in inner.split(",") if item.strip()]
        items: list[str] = []
        for follow in lines[idx + 1 :]:
            follow_indent = _indent_of(follow)
            if follow_indent <= field_indent and not follow.lstrip().startswith("-"):
                break
            item_match = re.match(r"^\s*-\s*(.+?)\s*$", follow)
            if item_match:
                items.append(item_match.group(1).strip().strip("'\""))
            elif follow_indent <= field_indent:
                break
        return items
    return []


def check_cargo_telemetry_deps(root: pathlib.Path) -> list[str]:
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


def check_otel_collector_config(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    otel_path = root / "ops/prometheus/otel-collector.yaml"
    if not otel_path.is_file():
        return ["missing OpenTelemetry collector config: ops/prometheus/otel-collector.yaml"]

    blocks = _parse_top_level_blocks(otel_path.read_text(encoding="utf-8"))
    exporters = _parse_named_subblocks(blocks.get("exporters", []))
    if "otlp/tempo" not in exporters:
        errors.append(
            "ops/prometheus/otel-collector.yaml: exporters must define `otlp/tempo` targeting tempo:4317"
        )
    else:
        tempo_exporter_text = "\n".join(exporters["otlp/tempo"])
        if not re.search(r"endpoint\s*:\s*['\"]?tempo:4317['\"]?", tempo_exporter_text):
            errors.append(
                "ops/prometheus/otel-collector.yaml: `exporters.otlp/tempo.endpoint` must target `tempo:4317`"
            )
        if not re.search(r"insecure\s*:\s*true\b", tempo_exporter_text):
            errors.append(
                "ops/prometheus/otel-collector.yaml: `exporters.otlp/tempo.tls.insecure` must be `true` for local Compose"
            )

    service_blocks = _parse_named_subblocks(blocks.get("service", []))
    pipelines = _parse_named_subblocks(service_blocks.get("pipelines", []))
    if "traces" not in pipelines:
        errors.append("ops/prometheus/otel-collector.yaml: missing `service.pipelines.traces`")
    else:
        trace_exporters = _parse_yaml_list_field(pipelines["traces"], "exporters")
        if "debug" in trace_exporters:
            errors.append(
                "ops/prometheus/otel-collector.yaml: `service.pipelines.traces.exporters` must not include `debug`"
            )
        if "otlp/tempo" not in trace_exporters:
            errors.append(
                "ops/prometheus/otel-collector.yaml: `service.pipelines.traces.exporters` must include `otlp/tempo`"
            )

    return errors


def check_alertmanager_config(root: pathlib.Path) -> list[str]:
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

    # Parse receiver entries `- name: <receiver_name>`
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


def _compose_targets_observability(compose_path: pathlib.Path, text: str) -> bool:
    if "otel-collector.yaml" in text:
        return True
    # Check any prometheus.yml mounted by this compose file for alertmanager:9093
    for match in re.finditer(r"([^\s'\"]+prometheus\.ya?ml)\s*:", text):
        candidate = (compose_path.parent / match.group(1)).resolve()
        if candidate.is_file() and "alertmanager:9093" in candidate.read_text(encoding="utf-8"):
            return True
    return False


def _discover_observability_compose_files(root: pathlib.Path) -> list[pathlib.Path]:
    discovered: dict[str, pathlib.Path] = {}
    for rel in REQUIRED_COMPOSE_FILES:
        discovered[rel] = root / rel

    skip_parts = {".git", "node_modules", "target", ".venv", "__pycache__"}
    for pattern in ("*compose*.yml", "*compose*.yaml"):
        for path in root.rglob(pattern):
            if any(part in skip_parts for part in path.parts):
                continue
            if not path.is_file():
                continue
            rel = path.relative_to(root).as_posix()
            if rel in discovered:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            if _compose_targets_observability(path, text):
                discovered[rel] = path

    return [discovered[key] for key in sorted(discovered)]


def check_compose_observability_wiring(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for compose_path in _discover_observability_compose_files(root):
        rel = compose_path.relative_to(root).as_posix()
        if not compose_path.is_file():
            errors.append(f"missing required Compose file: {rel}")
            continue

        text = compose_path.read_text(encoding="utf-8")
        blocks = _parse_top_level_blocks(text)

        if "include" in blocks:
            errors.append(
                f"{rel}: must not use Compose v2 `include:` directives (podman-compose 1.5 compatibility)"
            )

        services = _parse_named_subblocks(blocks.get("services", []))
        top_volumes = _parse_named_subblocks(blocks.get("volumes", []))

        # Check tempo service
        if "tempo" not in services:
            errors.append(f"{rel}: missing `tempo` service")
        else:
            tempo_text = "\n".join(services["tempo"])
            if "tempo.yml:" not in tempo_text:
                errors.append(f"{rel}: `tempo` service must mount `ops/tempo/tempo.yml`")
            if "tempo-data:/var/tempo" not in tempo_text:
                errors.append(f"{rel}: `tempo` service must mount `tempo-data:/var/tempo`")
            if "tempo-data" not in top_volumes:
                errors.append(f"{rel}: top-level `volumes` must declare `tempo-data`")
            if rel == "docker-compose.yml" and "127.0.0.1:3200:3200" not in tempo_text:
                errors.append(f"{rel}: `tempo` service must bind `127.0.0.1:3200:3200`")

        # Check alertmanager service
        if "alertmanager" not in services:
            errors.append(f"{rel}: missing `alertmanager` service")
        else:
            am_text = "\n".join(services["alertmanager"])
            if "alertmanager.yml:" not in am_text:
                errors.append(
                    f"{rel}: `alertmanager` service must mount `ops/prometheus/alertmanager.yml`"
                )
            if rel == "docker-compose.yml" and "127.0.0.1:9093:9093" not in am_text:
                errors.append(f"{rel}: `alertmanager` service must bind `127.0.0.1:9093:9093`")

        # If otel-collector or prometheus attaches to a named custom network, ensure tempo and alertmanager do too
        expected_networks: set[str] = set()
        for ref_svc in ("otel-collector", "prometheus"):
            if ref_svc in services:
                for net in _parse_yaml_list_field(services[ref_svc], "networks"):
                    expected_networks.add(net)
        if expected_networks:
            for svc_name in ("tempo", "alertmanager"):
                if svc_name in services:
                    svc_nets = set(_parse_yaml_list_field(services[svc_name], "networks"))
                    missing_nets = expected_networks - svc_nets
                    if missing_nets:
                        errors.append(
                            f"{rel}: `{svc_name}` service must join network(s): {', '.join(sorted(missing_nets))}"
                        )

    return errors


def main() -> int:
    errors: list[str] = []
    errors.extend(check_cargo_telemetry_deps(ROOT))
    errors.extend(check_otel_collector_config(ROOT))
    errors.extend(check_alertmanager_config(ROOT))
    errors.extend(check_compose_observability_wiring(ROOT))

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(
        f"OK: verified arkhe-telemetry dependency contract across {len(RUNTIME_SERVICES)} runtime services, "
        "OTel Tempo export, Alertmanager SLO routing, and Compose observability wiring."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
