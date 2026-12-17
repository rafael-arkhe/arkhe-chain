"""Build/adopt the local Compose stack; preserve PostgreSQL data and route telemetry backends."""

import argparse
import base64
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import time
import urllib.parse
import urllib.request

from live_runtime import APP, DB, ROOT, inspect

ENGINE = ["podman", "--connection", "arkhe-runtime"]
COMPOSE = [
    sys.executable,
    str(ROOT / "scripts/compose_local.py"),
    "--env-file",
    str(ROOT / "ops/local/compose.env"),
    "-p",
    "arkhe_environment",
    "-f",
    str(ROOT / "docker-compose.yml"),
]

ALERTMANAGER_TARGETS_PATH = ROOT / "ops/local/alertmanager-targets.json"
TARGET_HOST_PORT_RE = re.compile(r"^[A-Za-z0-9._-]+:(\d{1,5})$")


def run(command):
    subprocess.run(
        command, cwd=ROOT, check=True, env={**os.environ, "CONTAINER_CONNECTION": "arkhe-runtime"}
    )


def request(url, headers=None, data=None, method=None, timeout=10):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    with opener.open(req, timeout=timeout) as response:
        return response.read().decode()


def load_compose_env(path: pathlib.Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.is_file():
        return values
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip()
    return values


def resolve_observability_env(
    existing_env: dict[str, str], local_observability: bool = False
) -> dict[str, str]:
    defaults = {
        "ARKHE_OTLP_TRACES_ENDPOINT": "tempo:4317",
        "ARKHE_OTLP_TRACES_TLS_INSECURE": "true",
        "ARKHE_OTLP_TRACES_CA_FILE": "",
        "ARKHE_TEMPO_URL": "http://tempo:3200",
        "ARKHE_ALERTMANAGER_TARGET": "alertmanager:9093",
    }
    resolved: dict[str, str] = {}
    for key, default in defaults.items():
        if key in os.environ and os.environ[key].strip() != "":
            resolved[key] = os.environ[key].strip()
        elif not local_observability and key in existing_env and existing_env[key].strip() != "":
            resolved[key] = existing_env[key].strip()
        else:
            resolved[key] = default
    return resolved


def parse_alertmanager_targets(raw_targets: str) -> list[str]:
    targets = [item.strip() for item in raw_targets.split(",") if item.strip()]
    if not targets:
        raise ValueError("ARKHE_ALERTMANAGER_TARGET must specify at least one host:port target")
    for target in targets:
        if "://" in target:
            raise ValueError(
                f"ARKHE_ALERTMANAGER_TARGET entry must be host:port without scheme: {target!r}"
            )
        match = TARGET_HOST_PORT_RE.fullmatch(target)
        if not match or not (1 <= int(match.group(1)) <= 65535):
            raise ValueError(f"Invalid ARKHE_ALERTMANAGER_TARGET entry: {target!r}")
    return targets


def write_alertmanager_targets(
    raw_targets: str, output_path: pathlib.Path | None = None
) -> pathlib.Path:
    targets = parse_alertmanager_targets(raw_targets)
    dest = output_path or ALERTMANAGER_TARGETS_PATH
    dest.parent.mkdir(parents=True, exist_ok=True)
    payload = [
        {
            "targets": targets,
            "labels": {
                "job": "arkhe-alertmanager",
                "source": "arkhe-file-sd",
            },
        }
    ]
    tmp_path = dest.with_name(dest.name + ".tmp")
    tmp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, dest)
    return dest


def _resolve_tempo_probe_url(tempo_url: str) -> str:
    override = os.environ.get("ARKHE_TEMPO_PROBE_URL", "").strip()
    if override:
        return override.rstrip("/")
    parsed = urllib.parse.urlparse(tempo_url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid ARKHE_TEMPO_URL: {tempo_url!r}")
    if parsed.hostname == "tempo":
        port = parsed.port or 3200
        return f"http://127.0.0.1:{port}"
    return tempo_url.rstrip("/")


def _resolve_alertmanager_probe_url(raw_targets: str) -> str:
    override = os.environ.get("ARKHE_ALERTMANAGER_PROBE_URL", "").strip()
    if override:
        return override.rstrip("/")
    first_target = parse_alertmanager_targets(raw_targets)[0]
    host, port = first_target.rsplit(":", 1)
    if host == "alertmanager":
        return f"http://127.0.0.1:{port}"
    return f"http://{host}:{port}"


def probe_alertmanager(raw_targets: str, retries: int = 30, delay: float = 1.0) -> str:
    base_url = _resolve_alertmanager_probe_url(raw_targets)
    ready_url = f"{base_url}/-/ready"
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            request(ready_url, timeout=5)
            return ready_url
        except Exception as exc:
            last_exc = exc
            if attempt < retries - 1:
                time.sleep(delay)
    raise RuntimeError(f"Alertmanager endpoint unreachable at {ready_url}: {last_exc}")


def probe_tempo(tempo_url: str, retries: int = 30, delay: float = 1.0) -> str:
    base_url = _resolve_tempo_probe_url(tempo_url)
    ready_url = f"{base_url}/ready"
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            request(ready_url, timeout=5)
            return ready_url
        except Exception as exc:
            last_exc = exc
            if attempt < retries - 1:
                time.sleep(delay)
    raise RuntimeError(f"Tempo endpoint unreachable at {ready_url}: {last_exc}")


def build_synthetic_otlp_trace(
    trace_id: str, span_id: str, span_name: str = "arkhe.synthetic.otlp.roundtrip"
) -> dict:
    now_ns = time.time_ns()
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": {"stringValue": "arkhe-telemetry-probe"},
                        }
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "arkhe.full_stack.verify"},
                        "spans": [
                            {
                                "traceId": trace_id,
                                "spanId": span_id,
                                "name": span_name,
                                "kind": 1,
                                "startTimeUnixNano": str(now_ns),
                                "endTimeUnixNano": str(now_ns + 5_000_000),
                            }
                        ],
                    }
                ],
            }
        ]
    }


def verify_synthetic_otlp_trace_roundtrip(
    tempo_url: str,
    collector_otlp_http_url: str = "http://127.0.0.1:4318",
    retries: int = 15,
    delay: float = 1.0,
) -> str:
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    payload = build_synthetic_otlp_trace(trace_id, span_id)
    ingest_url = collector_otlp_http_url.rstrip("/") + "/v1/traces"
    request(
        ingest_url,
        headers={"Content-Type": "application/json"},
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        timeout=10,
    )

    tempo_base = _resolve_tempo_probe_url(tempo_url)
    query_url = f"{tempo_base}/api/traces/{trace_id}"
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            body = request(query_url, timeout=5)
            parsed = json.loads(body) if body.strip() else {}
            if trace_id.lower() in body.lower() or parsed.get("batches"):
                return trace_id
            last_exc = RuntimeError(f"Tempo returned empty trace payload for {trace_id}")
        except Exception as exc:
            last_exc = exc
        if attempt < retries - 1:
            time.sleep(delay)
    raise RuntimeError(
        f"Synthetic OTLP trace {trace_id} not observed in Tempo at {query_url}: {last_exc}"
    )


def verify(cfg, env_values=None):
    observability = env_values or resolve_observability_env(
        load_compose_env(ROOT / "ops/local/compose.env")
    )
    expected_am_targets = parse_alertmanager_targets(observability["ARKHE_ALERTMANAGER_TARGET"])
    target_file = write_alertmanager_targets(observability["ARKHE_ALERTMANAGER_TARGET"])
    print(f"PASS generated Prometheus file_sd_configs targets: {target_file}")

    alertmanager_url = probe_alertmanager(observability["ARKHE_ALERTMANAGER_TARGET"])
    print(f"PASS Alertmanager ready: {alertmanager_url}")

    tempo_ready_url = probe_tempo(observability["ARKHE_TEMPO_URL"])
    print(f"PASS Tempo ready: {tempo_ready_url}")

    for port, path in [
        (8788, "/health"),
        (8787, "/health"),
        (9090, "/-/ready"),
        (3002, "/api/health"),
    ]:
        for attempt in range(90):
            try:
                body = request(
                    f"http://127.0.0.1:{port}{path}",
                    {"Authorization": "Bearer " + cfg["token"]} if port == 8788 else None,
                )
                if port == 8787:
                    assert json.loads(body)["authority"] == "none"
                if port == 3002:
                    assert json.loads(body)["database"] == "ok"
                break
            except Exception:
                if attempt == 89:
                    raise
                time.sleep(1)
        print(f"PASS service health localhost:{port}")
    assert (
        subprocess.check_output(
            ENGINE + ["exec", "arkhe-live-redis", "redis-cli", "PING"], text=True
        ).strip()
        == "PONG"
    )
    assert "arkhe_mcp_http_requests_total" in request("http://127.0.0.1:8787/metrics")
    auth = base64.b64encode(("arkhe-admin:" + cfg["grafana_password"]).encode()).decode()
    for attempt in range(30):
        try:
            url = "http://127.0.0.1:9090/api/v1/query?query=up%7Bjob%3D%22arkhe%22%7D"
            result = json.loads(request(url))["data"]["result"]
            assert result and all(row["value"][1] == "1" for row in result)
            am_data = json.loads(request("http://127.0.0.1:9090/api/v1/alertmanagers"))["data"]
            active_ams = [am.get("url", "") for am in am_data.get("activeAlertmanagers", [])]
            assert any(
                target in am_url for target in expected_am_targets for am_url in active_ams
            ), f"Prometheus activeAlertmanagers missing {expected_am_targets}: {active_ams}"
            proxy = "http://127.0.0.1:3002/api/datasources/proxy/uid/arkhe-prometheus/api/v1/query?query=up"
            assert (
                json.loads(request(proxy, {"Authorization": "Basic " + auth}))["status"]
                == "success"
            )
            tempo_proxy = "http://127.0.0.1:3002/api/datasources/proxy/uid/arkhe-tempo/ready"
            assert "ready" in request(tempo_proxy, {"Authorization": "Basic " + auth}).lower()
            break
        except Exception:
            if attempt == 29:
                raise
            time.sleep(2)
    print(
        "PASS Redis PING; Prometheus scraped MCP & Alertmanager; "
        "Grafana proxies (arkhe-prometheus, arkhe-tempo) ready"
    )

    trace_id = verify_synthetic_otlp_trace_roundtrip(
        observability["ARKHE_TEMPO_URL"],
        collector_otlp_http_url=os.environ.get(
            "ARKHE_OTLP_COLLECTOR_HTTP_URL", "http://127.0.0.1:4318"
        ),
    )
    print(f"PASS synthetic OTLP trace round-trip confirmed in Tempo (trace_id={trace_id})")

    run(
        [sys.executable, "scripts/live_http_conformance.py", "--engine", ENGINE[0]]
        + (["--connection", ENGINE[2]] if ENGINE[0] == "podman" else [])
    )
    run(
        ENGINE
        + [
            "ps",
            "--filter",
            "label=io.arkhe.environment=live-v1",
            "--format",
            "{{.Names}} {{.Status}}",
        ]
    )


def main():
    global ENGINE, COMPOSE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", choices=["podman", "docker"], default="podman")
    parser.add_argument("--verify", action="store_true")
    parser.add_argument(
        "--local-observability",
        action="store_true",
        help="Enable optional local tempo and alertmanager services in root docker-compose.yml.",
    )
    parser.add_argument(
        "--write-alertmanager-targets",
        action="store_true",
        help="Generate the Prometheus file_sd_configs Alertmanager JSON target file and exit.",
    )
    parser.add_argument(
        "--alertmanager-target",
        default=None,
        help="Override ARKHE_ALERTMANAGER_TARGET when generating the file_sd_configs target file.",
    )
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=None,
        help="Optional output path for --write-alertmanager-targets.",
    )
    args = parser.parse_args()

    envpath = ROOT / "ops/local/compose.env"
    existing_env = load_compose_env(envpath)
    observability_env = resolve_observability_env(
        existing_env, local_observability=args.local_observability
    )
    if args.alertmanager_target is not None:
        observability_env["ARKHE_ALERTMANAGER_TARGET"] = args.alertmanager_target

    if args.write_alertmanager_targets:
        written = write_alertmanager_targets(
            observability_env["ARKHE_ALERTMANAGER_TARGET"], output_path=args.output
        )
        print(f"OK: wrote Alertmanager file_sd_configs targets to {written}")
        return

    if args.engine == "docker":
        ENGINE = ["docker"]
        COMPOSE = [
            "docker",
            "compose",
            "--env-file",
            str(envpath),
            "-p",
            "arkhe_environment",
            "-f",
            str(ROOT / "docker-compose.yml"),
        ]
    if args.local_observability:
        COMPOSE = COMPOSE + ["--profile", "local-observability"]

    cfgpath = ROOT / "ops/local/live.json"
    if not cfgpath.exists():
        raise RuntimeError("Run scripts/live_runtime.py up first to apply and audit migrations")
    cfg = json.loads(cfgpath.read_text())
    cfg.setdefault("grafana_password", secrets.token_hex(32))
    for key in ["admin_password", "runtime_password", "token", "grafana_password"]:
        if not re.fullmatch("[a-f0-9]{64}", cfg[key]):
            raise ValueError("Invalid local credential")
    cfgpath.write_text(json.dumps(cfg, indent=2) + "\n")
    values = {
        "ARKHE_POSTGRES_PASSWORD": cfg["admin_password"],
        "ARKHE_RUNTIME_DATABASE_URL": "postgresql://arkhe_live:"
        + cfg["runtime_password"]
        + "@postgres:5432/arkhe",
        "ARKHE_API_TOKEN": cfg["token"],
        "ARKHE_GRAFANA_PASSWORD": cfg["grafana_password"],
        **observability_env,
    }
    envpath.write_text("".join(k + "=" + v + "\n" for k, v in values.items()))
    if os.name != "nt":
        cfgpath.chmod(0o600)
        envpath.chmod(0o600)
    write_alertmanager_targets(observability_env["ARKHE_ALERTMANAGER_TARGET"])
    if args.verify:
        verify(cfg, observability_env)
        return
    # Build succeeds before replacing the existing owned application containers.
    run(COMPOSE + ["build"])
    db = inspect(ENGINE, DB)
    if db and not any(
        m.get("Name") == "arkhe-live-pgdata" and m.get("Destination") == "/var/lib/postgresql/data"
        for m in db["Mounts"]
    ):
        raise RuntimeError("Unexpected PostgreSQL storage; refusing adoption")
    for name in [APP, DB]:
        data = inspect(ENGINE, name)
        labels = data["Config"].get("Labels", {}) if data else {}
        if data and not (
            labels.get("io.podman.compose.project") or labels.get("com.docker.compose.project")
        ):
            run(ENGINE + ["stop", name])
            run(ENGINE + ["rm", name])
    run(COMPOSE + ["up", "-d"])
    verify(cfg, observability_env)


if __name__ == "__main__":
    main()
