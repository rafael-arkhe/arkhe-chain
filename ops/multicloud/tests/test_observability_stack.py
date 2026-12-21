import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = ROOT / "docker-compose.yml"
OTEL_CONFIG = ROOT / "ops/prometheus/otel-collector.yaml"
GRAFANA_DATASOURCES = ROOT / "ops/grafana/provisioning/datasources/datasource.yml"
LOKI_CONFIG = ROOT / "ops/loki/loki.yml"


def _extract_yaml_block(text: str, key: str, indent: int = 0) -> str:
    """Retorna o bloco indentado abaixo de `<spaces><key>:` em um documento YAML."""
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
    raw = value.strip()
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [item.strip().strip("\"'") for item in inner.split(",") if item.strip()]
    return []


def _extract_pipeline_list(pipeline_block: str, field: str) -> list[str]:
    match = re.search(
        rf"^\s{{6}}{re.escape(field)}\s*:\s*(.*)$", pipeline_block, flags=re.MULTILINE
    )
    if not match:
        return []
    inline = match.group(1).strip()
    if inline:
        return _parse_inline_yaml_list(inline)
    list_block = _extract_yaml_block(pipeline_block, field, indent=6)
    return [
        line.strip().lstrip("-").strip().strip("\"'")
        for line in list_block.splitlines()
        if line.strip().startswith("-")
    ]


class ObservabilityStackTests(unittest.TestCase):
    def test_otel_loki_and_grafana_log_correlation_wiring(self) -> None:
        # 1. OpenTelemetry Collector: exportador otlphttp/loki e pipeline service.pipelines.logs
        otel_text = OTEL_CONFIG.read_text(encoding="utf-8")
        exporters_block = _extract_yaml_block(otel_text, "exporters", indent=0)
        loki_exporter_block = _extract_yaml_block(exporters_block, "otlphttp/loki", indent=2)
        self.assertTrue(
            loki_exporter_block,
            "ops/prometheus/otel-collector.yaml deve declarar exportador `otlphttp/loki`",
        )
        self.assertIn(
            "${env:ARKHE_LOKI_OTLP_ENDPOINT:-http://loki:3100/otlp}",
            loki_exporter_block,
        )

        service_block = _extract_yaml_block(otel_text, "service", indent=0)
        pipelines_block = _extract_yaml_block(service_block, "pipelines", indent=2)
        logs_pipeline = _extract_yaml_block(pipelines_block, "logs", indent=4)
        self.assertTrue(
            logs_pipeline,
            "ops/prometheus/otel-collector.yaml deve declarar `service.pipelines.logs`",
        )

        receivers = _extract_pipeline_list(logs_pipeline, "receivers")
        processors = _extract_pipeline_list(logs_pipeline, "processors")
        exporters = _extract_pipeline_list(logs_pipeline, "exporters")

        self.assertIn("otlp", receivers)
        self.assertIn("memory_limiter", processors)
        self.assertIn("attributes/drop_high_cardinality", processors)
        self.assertIn("otlphttp/loki", exporters)
        self.assertNotIn("debug", exporters)

        # 2. Grafana provisioning: datasource Loki (uid: arkhe-loki) correlacionado a arkhe-tempo
        ds_text = GRAFANA_DATASOURCES.read_text(encoding="utf-8")
        self.assertRegex(ds_text, r"(?m)^\s*-\s*name:\s*Loki\s*$")
        self.assertRegex(ds_text, r"(?m)^\s*uid:\s*arkhe-loki\s*$")
        self.assertRegex(ds_text, r"(?m)^\s*type:\s*loki\s*$")
        self.assertIn("${ARKHE_LOKI_URL:-http://loki:3100}", ds_text)
        self.assertIn("derivedFields:", ds_text)
        self.assertIn("datasourceUid: arkhe-tempo", ds_text)
        self.assertIn("trace_id", ds_text)

        # 3. Loki single-binary config: TSDB v13, retenção 168h e ingestão OTLP nativa
        self.assertTrue(
            LOKI_CONFIG.is_file(),
            "ops/loki/loki.yml deve existir para o serviço Loki single-binary",
        )
        loki_text = LOKI_CONFIG.read_text(encoding="utf-8")
        self.assertIn("store: tsdb", loki_text)
        self.assertIn("schema: v13", loki_text)
        self.assertIn("retention_period: 168h", loki_text)
        self.assertIn("retention_enabled: true", loki_text)
        self.assertIn("allow_structured_metadata: true", loki_text)

        # 4. docker-compose.yml: serviço loki no profile local-observability, sem Promtail/ELK
        compose_text = COMPOSE_FILE.read_text(encoding="utf-8")
        services_block = _extract_yaml_block(compose_text, "services", indent=0)
        loki_service = _extract_yaml_block(services_block, "loki", indent=2)
        self.assertTrue(loki_service, "docker-compose.yml deve declarar serviço `loki`")
        self.assertIn("grafana/loki:3.3.2", loki_service)
        self.assertIn("local-observability", loki_service)
        self.assertIn("./ops/loki/loki.yml:/etc/loki/loki.yml:ro", loki_service)
        self.assertIn("loki-data:/loki", loki_service)

        otel_service = _extract_yaml_block(services_block, "otel-collector", indent=2)
        self.assertIn("ARKHE_LOKI_OTLP_ENDPOINT", otel_service)

        grafana_service = _extract_yaml_block(services_block, "grafana", indent=2)
        self.assertIn("ARKHE_LOKI_URL", grafana_service)

        volumes_block = _extract_yaml_block(compose_text, "volumes", indent=0)
        self.assertRegex(volumes_block, r"(?m)^\s{2}loki-data\s*:")

        self.assertNotIn("promtail", compose_text.lower())
        self.assertNotIn("elasticsearch", compose_text.lower())

    def test_docker_compose_local_observability_config_validates(self) -> None:
        docker = shutil.which("docker")
        if not docker:
            self.skipTest("docker CLI não instalado no ambiente local")

        env = os.environ.copy()
        env.setdefault("ARKHE_POSTGRES_PASSWORD", "ci")
        env.setdefault("ARKHE_RUNTIME_DATABASE_URL", "postgres://u:p@postgres/arkhe")
        env.setdefault("ARKHE_API_TOKEN", "ci")
        env.setdefault("ARKHE_GRAFANA_PASSWORD", "ci")

        res = subprocess.run(
            [
                docker,
                "compose",
                "--profile",
                "local-observability",
                "-f",
                str(COMPOSE_FILE),
                "config",
                "-q",
            ],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)


if __name__ == "__main__":
    unittest.main()
