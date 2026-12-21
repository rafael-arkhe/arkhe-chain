import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
HEALTH_AGENT_WORKFLOW = ROOT / ".github/workflows/health-agent.yml"
MULTICLOUD_WORKFLOW = ROOT / ".github/workflows/multicloud-validate.yml"
ENVOY_CONFIG = ROOT / "ops/otel/envoy.yaml"
GLOBAL_LB_MAIN = ROOT / "ops/multicloud/infra/modules/global-lb/main.tf"
PROMETHEUS_DIR = ROOT / "ops/prometheus"
ENTERPRISE_DIR = ROOT / "ops/enterprise"
TESTNET_SYSTEMD_DIR = ROOT / "testnet/systemd"

COMPOSE_FILES = (
    ROOT / "docker-compose.yml",
    ROOT / "ops/jobplan/docker-compose.yml",
    ROOT / "deploy/federation/docker-compose.yml",
    ROOT / "ops/solana-swap-firewall/docker-compose.yml",
    ROOT / "testnet/docker-compose.yml",
)

SYSTEMD_UNITS = (
    TESTNET_SYSTEMD_DIR / "arkhe-node@.service",
    TESTNET_SYSTEMD_DIR / "arkhe-health-agent@.service",
    ENTERPRISE_DIR / "arkhe-backup.service",
    ENTERPRISE_DIR / "arkhe-backup.timer",
)

RUNNER_ABSENT_BINARIES = (
    "/usr/local/bin/arkhe-chain",
    "/usr/local/bin/arkhe-health-agent",
)


class InfraManifestTests(unittest.TestCase):
    def test_no_crlf_and_strict_systemd_ci_gate(self):
        crlf_targets = [
            *sorted(p for p in ENTERPRISE_DIR.iterdir() if p.is_file()),
            *sorted(p for p in TESTNET_SYSTEMD_DIR.iterdir() if p.is_file()),
            *COMPOSE_FILES,
        ]
        crlf_offenders = [
            str(path.relative_to(ROOT)) for path in crlf_targets if b"\r\n" in path.read_bytes()
        ]
        self.assertEqual(
            crlf_offenders,
            [],
            f"Arquivos de infra contêm terminadores CRLF: {crlf_offenders}",
        )

        health_wf = HEALTH_AGENT_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("systemd-analyze verify", health_wf)
        self.assertIn("--man=no", health_wf)
        self.assertIn("ops/enterprise/arkhe-backup.service", health_wf)
        self.assertIn("ops/enterprise/arkhe-backup.timer", health_wf)
        for line in health_wf.splitlines():
            if "systemd-analyze" in line:
                self.assertNotIn(
                    "|| true",
                    line,
                    "Verificação systemd-analyze verify não pode mascarar falhas com '|| true'",
                )

        multicloud_wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        for compose_path in COMPOSE_FILES:
            rel = str(compose_path.relative_to(ROOT))
            self.assertIn(
                rel,
                multicloud_wf,
                f"multicloud-validate.yml deve cobrir {rel}",
            )
        self.assertIn("docker compose", multicloud_wf)
        self.assertIn("sh -n", multicloud_wf)
        self.assertIn("ops/otel/envoy.yaml", multicloud_wf)

    def test_yaml_manifests_are_syntactically_valid(self):
        prometheus_files = sorted([*PROMETHEUS_DIR.glob("*.yml"), *PROMETHEUS_DIR.glob("*.yaml")])
        self.assertGreater(len(prometheus_files), 0, "Esperados manifests YAML em ops/prometheus/")

        yaml_targets = [ENVOY_CONFIG, *prometheus_files, *COMPOSE_FILES]
        for path in yaml_targets:
            with self.subTest(manifest=str(path.relative_to(ROOT))):
                self.assertTrue(path.is_file(), f"Manifesto ausente: {path}")
                parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
                self.assertIsInstance(
                    parsed,
                    dict,
                    f"Manifesto YAML deve resultar em mapeamento: {path.relative_to(ROOT)}",
                )
                self.assertGreater(len(parsed), 0)

    def test_envoy_config_structure_and_cluster_references(self):
        config = yaml.safe_load(ENVOY_CONFIG.read_text(encoding="utf-8"))
        static_resources = config.get("static_resources")
        self.assertIsInstance(static_resources, dict)

        clusters = static_resources.get("clusters")
        listeners = static_resources.get("listeners")
        self.assertIsInstance(clusters, list)
        self.assertGreater(len(clusters), 0)
        self.assertIsInstance(listeners, list)
        self.assertGreater(len(listeners), 0)

        declared_clusters: set[str] = set()
        for cluster in clusters:
            name = cluster.get("name")
            self.assertIsInstance(name, str)
            self.assertTrue(name)
            declared_clusters.add(name)

            endpoints = cluster.get("load_assignment", {}).get("endpoints", [])
            self.assertGreater(len(endpoints), 0, f"Cluster {name} sem endpoints")
            for locality in endpoints:
                for lb_ep in locality.get("lb_endpoints", []):
                    sock = lb_ep["endpoint"]["address"]["socket_address"]
                    self.assertIsInstance(sock["address"], str)
                    self.assertTrue(sock["address"])
                    self.assertIsInstance(sock["port_value"], int)
                    self.assertGreater(sock["port_value"], 0)

        referenced_clusters: set[str] = set()
        for listener in listeners:
            for chain in listener.get("filter_chains", []):
                for flt in chain.get("filters", []):
                    typed = flt.get("typed_config", {})
                    otel_cluster = (
                        typed.get("tracing", {})
                        .get("provider", {})
                        .get("typed_config", {})
                        .get("grpc_service", {})
                        .get("envoy_grpc", {})
                        .get("cluster_name")
                    )
                    if otel_cluster:
                        referenced_clusters.add(otel_cluster)
                    for vhost in typed.get("route_config", {}).get("virtual_hosts", []):
                        for route in vhost.get("routes", []):
                            target = route.get("route", {}).get("cluster")
                            if target:
                                referenced_clusters.add(target)

        self.assertGreater(len(referenced_clusters), 0)
        self.assertTrue(
            referenced_clusters.issubset(declared_clusters),
            f"Clusters referenciados não declarados: {referenced_clusters - declared_clusters}",
        )

    def test_systemd_units_pass_strict_verify_when_available(self):
        systemd_analyze = shutil.which("systemd-analyze")
        if not systemd_analyze:
            self.skipTest("systemd-analyze não instalado no ambiente local")

        with tempfile.TemporaryDirectory() as tmpdir:
            staged_units: list[str] = []
            for unit in SYSTEMD_UNITS:
                content = unit.read_text(encoding="utf-8")
                for binary in RUNNER_ABSENT_BINARIES:
                    content = content.replace(f"ExecStart={binary}", "ExecStart=/bin/true")
                dest = Path(tmpdir) / unit.name
                dest.write_text(content, encoding="utf-8", newline="\n")
                staged_units.append(str(dest))

            res = subprocess.run(
                [systemd_analyze, "verify", "--man=no", *staged_units],
                capture_output=True,
                text=True,
                check=False,
            )
            combined = (res.stdout + res.stderr).strip()
            self.assertEqual(res.returncode, 0, combined)
            self.assertEqual(combined, "", f"systemd-analyze emitiu diagnósticos: {combined}")

    def test_global_lb_uses_readyz_and_latency_steering(self):
        self.assertTrue(GLOBAL_LB_MAIN.is_file(), f"Módulo ausente: {GLOBAL_LB_MAIN}")
        raw = GLOBAL_LB_MAIN.read_bytes()
        self.assertNotIn(b"\r\n", raw, "global-lb/main.tf não pode conter CRLF")
        content = raw.decode("utf-8")

        health_var = re.search(
            r'variable\s+"health_path"\s*\{(?P<body>.*?)\n\}',
            content,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            health_var, 'Variável "health_path" não declarada em global-lb/main.tf'
        )
        self.assertRegex(
            health_var.group("body"),
            r'default\s*=\s*"/readyz"',
            'Variável "health_path" deve usar "/readyz" como padrão',
        )
        self.assertIn(
            "validation {",
            health_var.group("body"),
            'Variável "health_path" deve definir bloco validation',
        )

        steering_var = re.search(
            r'variable\s+"steering_policy"\s*\{(?P<body>.*?)\n\}',
            content,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            steering_var, 'Variável "steering_policy" não declarada em global-lb/main.tf'
        )
        self.assertRegex(
            steering_var.group("body"),
            r'default\s*=\s*"dynamic_latency"',
            'Variável "steering_policy" deve usar "dynamic_latency" como padrão',
        )
        self.assertIn(
            "validation {",
            steering_var.group("body"),
            'Variável "steering_policy" deve definir bloco validation',
        )

        monitor_block = re.search(
            r'resource\s+"cloudflare_load_balancer_monitor"\s+"http"\s*\{(?P<body>.*?)\n\}',
            content,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            monitor_block,
            'Recurso "cloudflare_load_balancer_monitor.http" não encontrado',
        )
        self.assertRegex(
            monitor_block.group("body"),
            r"\bpath\s*=\s*var\.health_path\b",
            "Monitor HTTP do global-lb deve sondar var.health_path (/readyz)",
        )
        self.assertNotIn(
            '"/healthz"',
            content,
            "global-lb não deve sondar /healthz (liveness) como padrão de readiness",
        )

        lb_block = re.search(
            r'resource\s+"cloudflare_load_balancer"\s+"data"\s*\{(?P<body>.*?)\n\}',
            content,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            lb_block,
            'Recurso "cloudflare_load_balancer.data" não encontrado',
        )
        self.assertRegex(
            lb_block.group("body"),
            r'steering_policy\s*=\s*var\.active_active_reads\s*\?\s*var\.steering_policy\s*:\s*"off"',
            "Load balancer deve usar var.steering_policy (dynamic_latency) em active_active_reads",
        )
        self.assertRegex(
            lb_block.group("body"),
            r"adaptive_routing\s*\{[^}]*failover_across_pools\s*=\s*true[^}]*\}",
            "Load balancer deve habilitar adaptive_routing com failover_across_pools = true",
        )


if __name__ == "__main__":
    unittest.main()
