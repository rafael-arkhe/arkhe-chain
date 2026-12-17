"""Build/adopt the local six-service Compose stack; preserve PostgreSQL data."""

import argparse
import base64
import json
import os
import re
import secrets
import subprocess
import sys
import time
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


def run(command):
    subprocess.run(
        command, cwd=ROOT, check=True, env={**os.environ, "CONTAINER_CONNECTION": "arkhe-runtime"}
    )


def request(url, headers=None, data=None, method=None):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    with opener.open(req, timeout=10) as response:
        return response.read().decode()


def build_synthetic_otlp_trace(trace_id, span_id, span_name="arkhe.verify.synthetic"):
    start_ns = time.time_ns()
    end_ns = start_ns + 1_000_000
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": {"stringValue": "arkhe-full-stack-verify"},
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
                                "startTimeUnixNano": str(start_ns),
                                "endTimeUnixNano": str(end_ns),
                            }
                        ],
                    }
                ],
            }
        ]
    }


def verify_otlp_trace_roundtrip(
    otlp_url="http://127.0.0.1:4318/v1/traces",
    tempo_base="http://127.0.0.1:3200",
    attempts=30,
    delay=2,
):
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    span_name = "arkhe.verify.synthetic"
    payload = json.dumps(build_synthetic_otlp_trace(trace_id, span_id, span_name)).encode()
    request(
        otlp_url,
        headers={"Content-Type": "application/json"},
        data=payload,
        method="POST",
    )
    query_url = f"{tempo_base}/api/traces/{trace_id}"
    for attempt in range(attempts):
        try:
            body = request(query_url)
            parsed = json.loads(body)
            assert parsed and span_name in body, f"Synthetic span {span_name} missing in Tempo"
            return trace_id
        except Exception:
            if attempt == attempts - 1:
                raise
            time.sleep(delay)
    return trace_id


def verify(cfg):
    for port, path in [
        (8788, "/health"),
        (8787, "/health"),
        (9090, "/-/ready"),
        (3002, "/api/health"),
        (3200, "/ready"),
        (9093, "/-/ready"),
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
            assert any("alertmanager:9093" in am_url for am_url in active_ams), (
                f"Prometheus activeAlertmanagers missing alertmanager:9093: {active_ams}"
            )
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
    trace_id = verify_otlp_trace_roundtrip()
    print(
        f"PASS Redis PING; Prometheus scraped MCP & Alertmanager; "
        f"Grafana proxies (arkhe-prometheus, arkhe-tempo) ready; "
        f"OTLP synthetic trace {trace_id} retrieved from Tempo"
    )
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
    args = parser.parse_args()
    if args.engine == "docker":
        ENGINE = ["docker"]
        COMPOSE = [
            "docker",
            "compose",
            "--env-file",
            str(ROOT / "ops/local/compose.env"),
            "-p",
            "arkhe_environment",
            "-f",
            str(ROOT / "docker-compose.yml"),
        ]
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
    }
    envpath = ROOT / "ops/local/compose.env"
    envpath.write_text("".join(k + "=" + v + "\n" for k, v in values.items()))
    if os.name != "nt":
        cfgpath.chmod(0o600)
        envpath.chmod(0o600)
    if args.verify:
        verify(cfg)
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
    verify(cfg)


if __name__ == "__main__":
    main()
