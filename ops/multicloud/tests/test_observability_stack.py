import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = ROOT / "docker-compose.yml"
OTEL_CONFIG = ROOT / "ops/prometheus/otel-collector.yaml"
GRAFANA_DATASOURCES = ROOT / "ops/grafana/provisioning/datasources/datasource.yml"
LOKI_CONFIG = ROOT / "ops/loki/loki.yml"
TEMPO_CONFIG = ROOT / "ops/tempo/tempo.yml"

LGPD_PII_SAMPLES: dict[str, str] = {
    "cpf": "titular cpf=123.456.789-01 cadastrado",
    "cnpj": "emissor cnpj=12.345.678/0001-99 ativo",
    "email": "contato titular.silva@arkhe.example.br",
    "telefone_br": "telefone +55 (11) 98765-4321 confirmado",
    "cartao_credito": "pagamento cartao 4111-1111-1111-1111 recusado",
    "bearer": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
    "authorization": "Authorization: Basic dXNlcjpzZWNyZXQ=",
}

BENIGN_TELEMETRY_SAMPLES: tuple[str, ...] = (
    "GET /v1/health 200 OK",
    "1700000000123",
    "arkhe-runtime",
    "4bf92f3577b34da6a3ce929d0e0e4736",
)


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


def _parse_duration_hours(raw: object) -> float:
    """Converte uma duração Go/Grafana (ex.: 168h, 7d) para horas."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"Duração inválida ou ausente: {raw!r}")
    token_re = re.compile(r"(\d+(?:\.\d+)?)([dhms])")
    text = raw.strip()
    pos = 0
    total_hours = 0.0
    multipliers = {"d": 24.0, "h": 1.0, "m": 1.0 / 60.0, "s": 1.0 / 3600.0}
    for match in token_re.finditer(text):
        if match.start() != pos:
            raise ValueError(f"Formato de duração não suportado: {raw!r}")
        total_hours += float(match.group(1)) * multipliers[match.group(2)]
        pos = match.end()
    if pos != len(text) or total_hours <= 0:
        raise ValueError(f"Duração deve ser positiva e válida: {raw!r}")
    return total_hours


def _extract_ottl_patterns(statements: list[str], func_prefix: str) -> list[re.Pattern[str]]:
    """Extrai regexes compiladas de chamadas OTTL `replace_pattern` ou `replace_all_patterns`."""
    patterns: list[re.Pattern[str]] = []
    if func_prefix == "replace_pattern(body,":
        call_re = re.compile(r'replace_pattern\(\s*body\s*,\s*"((?:\\.|[^"\\])*)"')
    elif func_prefix == "replace_all_patterns(attributes,":
        call_re = re.compile(
            r'replace_all_patterns\(\s*attributes\s*,\s*"value"\s*,\s*"((?:\\.|[^"\\])*)"'
        )
    else:
        raise ValueError(f"Prefixo OTTL desconhecido: {func_prefix}")

    for stmt in statements:
        match = call_re.search(stmt)
        if match:
            unescaped = json.loads(f'"{match.group(1)}"')
            patterns.append(re.compile(unescaped))
    return patterns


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

    def test_otel_pii_redaction_and_tempo_retention_lgpd(self) -> None:
        # 1. OpenTelemetry Collector: redação LGPD em traces (redaction/lgpd_pii) e logs (transform/redact_log_pii)
        otel_cfg = yaml.safe_load(OTEL_CONFIG.read_text(encoding="utf-8"))
        self.assertIsInstance(otel_cfg, dict)
        processors_cfg = otel_cfg.get("processors", {})
        self.assertIn(
            "redaction/lgpd_pii",
            processors_cfg,
            "ops/prometheus/otel-collector.yaml deve declarar processador `redaction/lgpd_pii`",
        )
        self.assertIn(
            "transform/redact_log_pii",
            processors_cfg,
            "ops/prometheus/otel-collector.yaml deve declarar processador `transform/redact_log_pii`",
        )

        # 1a. Validar redaction/lgpd_pii (traces)
        redaction_cfg = processors_cfg["redaction/lgpd_pii"]
        self.assertTrue(
            redaction_cfg.get("allow_all_keys"),
            "`redaction/lgpd_pii` deve definir `allow_all_keys: true` para preservar atributos técnicos não sensíveis",
        )
        blocked_values = redaction_cfg.get("blocked_values", [])
        self.assertIsInstance(blocked_values, list)
        self.assertTrue(blocked_values, "`redaction/lgpd_pii.blocked_values` não pode estar vazio")
        trace_patterns = [re.compile(pat) for pat in blocked_values]

        for category, sample in LGPD_PII_SAMPLES.items():
            self.assertTrue(
                any(pat.search(sample) for pat in trace_patterns),
                f"`redaction/lgpd_pii.blocked_values` deve cobrir PII da categoria `{category}`",
            )
        for benign in BENIGN_TELEMETRY_SAMPLES:
            self.assertFalse(
                any(pat.search(benign) for pat in trace_patterns),
                f"`redaction/lgpd_pii.blocked_values` não deve redigir valor técnico benigno: {benign!r}",
            )

        # 1b. Validar transform/redact_log_pii (logs: body e attributes)
        transform_cfg = processors_cfg["transform/redact_log_pii"]
        log_statements_blocks = transform_cfg.get("log_statements", [])
        self.assertTrue(
            log_statements_blocks,
            "`transform/redact_log_pii` deve declarar `log_statements`",
        )
        all_log_statements: list[str] = []
        for block in log_statements_blocks:
            all_log_statements.extend(block.get("statements", []))

        body_patterns = _extract_ottl_patterns(all_log_statements, "replace_pattern(body,")
        attr_patterns = _extract_ottl_patterns(
            all_log_statements, "replace_all_patterns(attributes,"
        )
        self.assertTrue(
            body_patterns,
            "`transform/redact_log_pii` deve aplicar `replace_pattern` em `body`",
        )
        self.assertTrue(
            attr_patterns,
            "`transform/redact_log_pii` deve aplicar `replace_all_patterns` em `attributes`",
        )
        for category, sample in LGPD_PII_SAMPLES.items():
            self.assertTrue(
                any(pat.search(sample) for pat in body_patterns),
                f"`transform/redact_log_pii` (body) deve cobrir PII da categoria `{category}`",
            )
            self.assertTrue(
                any(pat.search(sample) for pat in attr_patterns),
                f"`transform/redact_log_pii` (attributes) deve cobrir PII da categoria `{category}`",
            )
        for benign in BENIGN_TELEMETRY_SAMPLES:
            self.assertFalse(
                any(pat.search(benign) for pat in body_patterns),
                f"`transform/redact_log_pii` (body) não deve redigir valor técnico benigno: {benign!r}",
            )

        # 1c. Validar conexão nos pipelines antes dos exporters otlp/backend e otlphttp/loki
        pipelines = otel_cfg.get("service", {}).get("pipelines", {})
        traces_pipeline = pipelines.get("traces", {})
        traces_procs = traces_pipeline.get("processors", [])
        traces_exporters = traces_pipeline.get("exporters", [])
        self.assertIn("otlp/backend", traces_exporters)
        self.assertIn(
            "redaction/lgpd_pii",
            traces_procs,
            "`service.pipelines.traces.processors` deve incluir `redaction/lgpd_pii`",
        )
        if "batch" in traces_procs:
            self.assertLess(
                traces_procs.index("redaction/lgpd_pii"),
                traces_procs.index("batch"),
                "`redaction/lgpd_pii` deve executar antes de `batch` no pipeline `traces`",
            )

        logs_pipeline = pipelines.get("logs", {})
        logs_procs = logs_pipeline.get("processors", [])
        logs_exporters = logs_pipeline.get("exporters", [])
        self.assertIn("otlphttp/loki", logs_exporters)
        self.assertIn(
            "transform/redact_log_pii",
            logs_procs,
            "`service.pipelines.logs.processors` deve incluir `transform/redact_log_pii`",
        )
        if "batch" in logs_procs:
            self.assertLess(
                logs_procs.index("transform/redact_log_pii"),
                logs_procs.index("batch"),
                "`transform/redact_log_pii` deve executar antes de `batch` no pipeline `logs`",
            )

        # 2. Grafana Tempo: retenção limitada compactor.compaction.block_retention <= 168h (alinhada ao Loki)
        self.assertTrue(TEMPO_CONFIG.is_file(), "ops/tempo/tempo.yml deve existir")
        tempo_cfg = yaml.safe_load(TEMPO_CONFIG.read_text(encoding="utf-8"))
        self.assertIsInstance(tempo_cfg, dict)
        block_retention = (
            tempo_cfg.get("compactor", {}).get("compaction", {}).get("block_retention")
        )
        self.assertIsNotNone(
            block_retention,
            "ops/tempo/tempo.yml deve definir `compactor.compaction.block_retention` (sem retenção ilimitada)",
        )
        tempo_retention_hours = _parse_duration_hours(block_retention)
        self.assertLessEqual(
            tempo_retention_hours,
            168.0,
            f"Retenção do Tempo ({block_retention}) excede o limite LGPD de 168h",
        )

        loki_cfg = yaml.safe_load(LOKI_CONFIG.read_text(encoding="utf-8"))
        loki_retention = loki_cfg.get("limits_config", {}).get("retention_period")
        loki_retention_hours = _parse_duration_hours(loki_retention)
        self.assertLessEqual(
            tempo_retention_hours,
            loki_retention_hours,
            f"Retenção do Tempo ({block_retention}) deve estar alinhada ou inferior à do Loki ({loki_retention})",
        )


if __name__ == "__main__":
    unittest.main()
