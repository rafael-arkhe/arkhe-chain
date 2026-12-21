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


if __name__ == "__main__":
    unittest.main()
