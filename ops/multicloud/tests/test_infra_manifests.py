import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[3]
HEALTH_AGENT_WORKFLOW = ROOT / ".github/workflows/health-agent.yml"
MULTICLOUD_WORKFLOW = ROOT / ".github/workflows/multicloud-validate.yml"
ENVOY_CONFIG = ROOT / "ops/otel/envoy.yaml"
ENVOY_MTLS_CONFIG = ROOT / "ops/otel/envoy-mtls.yaml"
GLOBAL_LB_TF = ROOT / "ops/multicloud/infra/modules/global-lb/main.tf"
AWS_EKS_TF = ROOT / "ops/multicloud/infra/modules/aws-eks/main.tf"
AZURE_AKS_TF = ROOT / "ops/multicloud/infra/modules/azure-aks/main.tf"
EVIDENCE_STORAGE_TF = ROOT / "ops/multicloud/infra/modules/evidence-storage/main.tf"
DEV_ENV_TF = ROOT / "ops/multicloud/infra/environments/dev/main.tf"
ROUTING_ENV_TF = ROOT / "ops/multicloud/infra/environments/routing/main.tf"
INFRACOST_CONFIG = ROOT / "ops/multicloud/infra/infracost.yml"
INFRACOST_USAGE = ROOT / "ops/multicloud/infra/infracost-usage.yml"
MULTICLOUD_ARCH_DOC = ROOT / "ops/multicloud/docs/ARCHITECTURE.md"
CADDYFILE = ROOT / "ops/enterprise/Caddyfile"
CONSISTENT_HASH_SCRIPT = ROOT / "ops/multicloud/scripts/consistent_hash.py"
PROMETHEUS_DIR = ROOT / "ops/prometheus"
ENTERPRISE_DIR = ROOT / "ops/enterprise"
TESTNET_SYSTEMD_DIR = ROOT / "testnet/systemd"
CNPG_GITOPS_DIR = ROOT / "ops/multicloud/gitops/cnpg"
CNPG_KUSTOMIZATION = CNPG_GITOPS_DIR / "kustomization.yaml"
CNPG_MANIFESTS = CNPG_GITOPS_DIR / "cluster-and-pooler.yaml"
CNPG_AZURE_OVERLAY = CNPG_GITOPS_DIR / "overlays/azure/kustomization.yaml"
CNPG_APPLICATIONSET = ROOT / "ops/multicloud/gitops/applicationsets/cnpg-data-plane.yaml"
CNPG_APP_PROJECT = ROOT / "ops/multicloud/gitops/projects/arkhe.yaml.example"
PITR_WAL_PROFILE = ROOT / "ops/multicloud/postgres/pitr-wal-profile.yaml"
ARKHE_SERVICE_SCHEMA = ROOT / "ops/multicloud/charts/arkhe-service/values.schema.json"
ARKHE_SERVICE_VALUES = ROOT / "ops/multicloud/charts/arkhe-service/values.yaml"
JOBPLAN_COMPOSE = ROOT / "ops/jobplan/docker-compose.yml"
ASK_EVENTS_RS = ROOT / "apps/arkhe-ask/src/events.rs"
ASK_MAIN_RS = ROOT / "apps/arkhe-ask/src/main.rs"
ASK_PGVECTOR_RS = ROOT / "apps/arkhe-ask/src/providers/pgvector.rs"
ARKHE_SQL_POOL_RS = ROOT / "storage/sql/crates/arkhe-sql/src/pool.rs"
CUSTODY_MAIN_RS = ROOT / "apps/arkhe-custody/src/main.rs"
BUGBOUNTY_POSTGRES_RS = ROOT / "integration/arkhe-bugbounty/src/postgres.rs"
ASK_MIGRATIONS_DIR = ROOT / "apps/arkhe-ask/migrations"

COMPOSE_FILES = (
    ROOT / "docker-compose.yml",
    ROOT / "ops/mlops/docker-compose.yml",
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

    def test_envoy_mtls_ci_validation_wired(self):
        multicloud_wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "envoy --mode validate -c ops/otel/envoy.yaml",
            multicloud_wf,
            "multicloud-validate.yml deve validar ops/otel/envoy.yaml com envoy --mode validate",
        )
        self.assertIn(
            "envoy --mode validate -c ops/otel/envoy-mtls.yaml",
            multicloud_wf,
            "multicloud-validate.yml deve validar ops/otel/envoy-mtls.yaml com envoy --mode validate",
        )
        self.assertIn(
            "test_envoy_config_structure_and_cluster_references",
            multicloud_wf,
            "Fallback Python em multicloud-validate.yml deve executar test_envoy_config_structure_and_cluster_references",
        )
        self.assertIn(
            "test_envoy_mtls_upstream_transport_socket_configured",
            multicloud_wf,
            "Fallback Python em multicloud-validate.yml deve validar ops/otel/envoy-mtls.yaml via test_envoy_mtls_upstream_transport_socket_configured",
        )

    def test_yaml_manifests_are_syntactically_valid(self):
        prometheus_files = sorted([*PROMETHEUS_DIR.glob("*.yml"), *PROMETHEUS_DIR.glob("*.yaml")])
        self.assertGreater(len(prometheus_files), 0, "Esperados manifests YAML em ops/prometheus/")

        yaml_targets = [ENVOY_CONFIG, ENVOY_MTLS_CONFIG, *prometheus_files, *COMPOSE_FILES]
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
        for envoy_path in (ENVOY_CONFIG, ENVOY_MTLS_CONFIG):
            with self.subTest(envoy=str(envoy_path.relative_to(ROOT))):
                config = yaml.safe_load(envoy_path.read_text(encoding="utf-8"))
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

    def test_global_lb_uses_readyz_and_latency_steering(self):
        self.assertTrue(GLOBAL_LB_TF.is_file(), f"Módulo ausente: {GLOBAL_LB_TF}")
        raw_global_lb = GLOBAL_LB_TF.read_bytes()
        self.assertNotIn(b"\r\n", raw_global_lb, "global-lb/main.tf não pode conter CRLF")
        global_lb = raw_global_lb.decode("utf-8")
        routing_env = ROUTING_ENV_TF.read_text(encoding="utf-8")

        # Variáveis validadas declaradas no módulo e propagadas no ambiente routing
        for var_name in ("health_path", "steering_policy", "enable_caa_records", "caa_issuers"):
            self.assertRegex(
                global_lb,
                rf'variable\s+"{var_name}"',
                f"modules/global-lb/main.tf deve declarar variable {var_name}",
            )
            self.assertRegex(
                routing_env,
                rf'variable\s+"{var_name}"',
                f"environments/routing/main.tf deve declarar variable {var_name}",
            )
            self.assertRegex(
                routing_env,
                rf"{var_name}\s*=\s*var\.{var_name}",
                f"environments/routing/main.tf deve propagar {var_name} para module.routing",
            )

        health_var = re.search(
            r'variable\s+"health_path"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            health_var, 'Variável "health_path" não declarada em global-lb/main.tf'
        )
        self.assertRegex(
            health_var.group("body"),
            r'default\s*=\s*"/readyz"',
            "health_path deve ter default '/readyz'",
        )
        self.assertIn(
            "validation {",
            health_var.group("body"),
            'Variável "health_path" deve definir bloco validation',
        )

        steering_var = re.search(
            r'variable\s+"steering_policy"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            steering_var, 'Variável "steering_policy" não declarada em global-lb/main.tf'
        )
        self.assertRegex(
            steering_var.group("body"),
            r'default\s*=\s*"dynamic_latency"',
            "steering_policy deve ter default 'dynamic_latency'",
        )
        self.assertIn(
            "validation {",
            steering_var.group("body"),
            'Variável "steering_policy" deve definir bloco validation',
        )
        self.assertIn('"geo"', global_lb)

        monitor_match = re.search(
            r'resource\s+"cloudflare_load_balancer_monitor"\s+"http"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(monitor_match, "Bloco cloudflare_load_balancer_monitor.http ausente")
        monitor_body = monitor_match.group("body")
        self.assertRegex(
            monitor_body,
            r"path\s*=\s*var\.health_path",
            "Monitor Cloudflare deve sondar var.health_path (/readyz)",
        )
        self.assertNotIn(
            '"/healthz"',
            monitor_body,
            "Monitor Cloudflare não deve sondar liveness /healthz",
        )

        lb_match = re.search(
            r'resource\s+"cloudflare_load_balancer"\s+"data"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(lb_match, "Bloco cloudflare_load_balancer.data ausente")
        lb_body = lb_match.group("body")
        self.assertNotIn(
            '"random"',
            lb_body,
            "cloudflare_load_balancer.data não deve usar steering_policy random",
        )
        self.assertRegex(
            lb_body,
            r'steering_policy\s*=\s*var\.active_active_reads\s*\?\s*var\.steering_policy\s*:\s*"off"',
            "steering_policy deve delegar para var.steering_policy quando active_active_reads=true",
        )
        self.assertRegex(
            lb_body,
            r"adaptive_routing\s*\{[^}]*failover_across_pools\s*=\s*true",
            "cloudflare_load_balancer.data deve habilitar adaptive_routing.failover_across_pools = true",
        )
        self.assertIn(
            "location_strategy",
            lb_body,
            "cloudflare_load_balancer.data deve declarar location_strategy",
        )

        caa_match = re.search(
            r'resource\s+"cloudflare_record"\s+"caa"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(caa_match, "Recurso opcional cloudflare_record.caa ausente")
        caa_body = caa_match.group("body")
        self.assertIn("var.enable_caa_records", caa_body)
        self.assertRegex(caa_body, r'type\s*=\s*"CAA"')

    def test_envoy_mtls_upstream_transport_socket_configured(self):
        self.assertTrue(
            ENVOY_MTLS_CONFIG.is_file(), "Perfil de produção ops/otel/envoy-mtls.yaml ausente"
        )
        self.assertNotIn(
            b"\r\n",
            ENVOY_MTLS_CONFIG.read_bytes(),
            "ops/otel/envoy-mtls.yaml não deve conter terminadores CRLF",
        )

        # Perfil local Compose permanece funcional sem exigir certificados montados no dev local
        local_cfg = yaml.safe_load(ENVOY_CONFIG.read_text(encoding="utf-8"))
        local_clusters = {c["name"] for c in local_cfg["static_resources"]["clusters"]}
        expected_clusters = {"arkhe_runtime_cluster", "arkhe_mcp_cluster", "otel_collector"}
        self.assertTrue(expected_clusters.issubset(local_clusters))

        # Perfil de produção exige transport_socket TLS/mTLS com validação de CA e cert cliente
        mtls_cfg = yaml.safe_load(ENVOY_MTLS_CONFIG.read_text(encoding="utf-8"))
        mtls_clusters = {c["name"]: c for c in mtls_cfg["static_resources"]["clusters"]}
        self.assertEqual(set(mtls_clusters.keys()), expected_clusters)

        for name, cluster in mtls_clusters.items():
            with self.subTest(cluster=name):
                transport = cluster.get("transport_socket")
                self.assertIsInstance(
                    transport,
                    dict,
                    f"Cluster {name} em envoy-mtls.yaml deve definir transport_socket",
                )
                self.assertEqual(transport.get("name"), "envoy.transport_sockets.tls")

                typed = transport.get("typed_config", {})
                self.assertEqual(
                    typed.get("@type"),
                    "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
                )
                self.assertTrue(
                    isinstance(typed.get("sni"), str) and bool(typed["sni"]),
                    f"Cluster {name} deve declarar SNI explícito",
                )

                common = typed.get("common_tls_context", {})
                tls_params = common.get("tls_params", {})
                self.assertEqual(tls_params.get("tls_minimum_protocol_version"), "TLSv1_3")

                certs = common.get("tls_certificates", [])
                self.assertGreater(
                    len(certs), 0, f"Cluster {name} deve configurar certificado cliente mTLS"
                )
                self.assertTrue(certs[0].get("certificate_chain", {}).get("filename"))
                self.assertTrue(certs[0].get("private_key", {}).get("filename"))

                val_ctx = common.get("validation_context", {})
                self.assertTrue(
                    val_ctx.get("trusted_ca", {}).get("filename"),
                    f"Cluster {name} deve validar CA confiável",
                )
                san_matchers = val_ctx.get("match_typed_subject_alt_names", [])
                self.assertGreater(
                    len(san_matchers),
                    0,
                    f"Cluster {name} deve validar SAN do servidor upstream",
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

    def test_pgbouncer_and_pitr_wal_contracts(self):
        # 1. PgBouncer em ops/jobplan/docker-compose.yml (pinado por digest, transaction mode)
        jobplan_compose = ROOT / "ops/jobplan/docker-compose.yml"
        compose_data = yaml.safe_load(jobplan_compose.read_text(encoding="utf-8"))
        services = compose_data.get("services", {})
        self.assertIn(
            "pgbouncer", services, "ops/jobplan/docker-compose.yml deve definir serviço pgbouncer"
        )
        pgb = services["pgbouncer"]
        image = str(pgb.get("image", ""))
        self.assertIn("edoburu/pgbouncer", image)
        self.assertIn(
            "@sha256:", image, "Imagem edoburu/pgbouncer deve ser pinada por digest sha256"
        )
        pgb_env = pgb.get("environment", {})
        self.assertEqual(pgb_env.get("POOL_MODE"), "transaction")
        self.assertIn("extra_float_digits", str(pgb_env.get("IGNORE_STARTUP_PARAMETERS", "")))
        self.assertEqual(pgb_env.get("SERVER_RESET_QUERY"), "DISCARD ALL")

        ask_env = services.get("ask", {}).get("environment", {})
        self.assertEqual(str(ask_env.get("ARKHE_PG_TRANSACTION_POOLING", "")).lower(), "true")
        self.assertIn("pgbouncer:6432", str(ask_env.get("DATABASE_URL", "")))

        # 2. Chart arkhe-service: valores, schema e template com opção pgbouncer
        chart_dir = ROOT / "ops/multicloud/charts/arkhe-service"
        values = yaml.safe_load((chart_dir / "values.yaml").read_text(encoding="utf-8"))
        pgb_values = values.get("pgbouncer", {})
        self.assertEqual(pgb_values.get("poolMode"), "transaction")
        self.assertIn("extra_float_digits", str(pgb_values.get("ignoreStartupParameters", "")))
        self.assertEqual(pgb_values.get("serverResetQuery"), "DISCARD ALL")

        workload_tpl = (chart_dir / "templates/workload.yaml").read_text(encoding="utf-8")
        self.assertIn("ARKHE_PG_TRANSACTION_POOLING", workload_tpl)
        self.assertIn("POOL_MODE", workload_tpl)
        self.assertIn("IGNORE_STARTUP_PARAMETERS", workload_tpl)
        self.assertIn("SERVER_RESET_QUERY", workload_tpl)
        self.assertIn("pgbouncer.image.digest must be a sha256 digest", workload_tpl)

        # 3. Perfil PostgreSQL PITR/WAL contínuo apontando para evidence-storage imutável
        pitr_manifest = ROOT / "ops/multicloud/postgres/pitr-wal-profile.yaml"
        self.assertTrue(pitr_manifest.is_file(), f"Manifesto PITR/WAL ausente: {pitr_manifest}")
        self.assertNotIn(
            b"\r\n", pitr_manifest.read_bytes(), "pitr-wal-profile.yaml não pode conter CRLF"
        )
        pitr = yaml.safe_load(pitr_manifest.read_text(encoding="utf-8"))
        spec = pitr.get("spec", {})
        pg_cfg = spec.get("postgresql", {})
        self.assertEqual(pg_cfg.get("wal_level"), "replica")
        self.assertEqual(str(pg_cfg.get("archive_mode")).lower(), "on")
        archive_cmd = str(pg_cfg.get("archive_command", ""))
        self.assertTrue(
            "pgbackrest" in archive_cmd or "wal-g" in archive_cmd,
            f"archive_command deve usar pgBackRest ou WAL-G: {archive_cmd}",
        )
        self.assertIn("recovery_target_time", spec.get("recovery", {}))

        evidence_ref = spec.get("evidenceStorageRef", {})
        tf_module = ROOT / str(evidence_ref.get("terraformModule", ""))
        self.assertTrue(tf_module.is_file(), f"Módulo evidence-storage ausente: {tf_module}")
        tf_text = tf_module.read_text(encoding="utf-8")
        self.assertIn("object_lock_enabled", tf_text)
        self.assertIn("azurerm_storage_container_immutability_policy", tf_text)

        # 4. Runbook operacional de restore pontual (recovery_target_time)
        runbook = ROOT / "ops/multicloud/docs/RUNBOOK-PITR-WAL.md"
        self.assertTrue(runbook.is_file(), f"Runbook PITR/WAL ausente: {runbook}")
        runbook_text = runbook.read_text(encoding="utf-8")
        for required_term in (
            "recovery_target_time",
            "wal_level",
            "archive_mode",
            "archive_command",
            "evidence-storage",
        ):
            self.assertIn(required_term, runbook_text)

        # 5. Linter de migrações zero-downtime conectado ao workflow multicloud-validate.yml
        multicloud_wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("scripts/check_sql_migrations_zero_downtime.py", multicloud_wf)
        self.assertIn("scripts/tests/test_sql_migrations_zero_downtime.py", multicloud_wf)

    def test_cnpg_cluster_pitr_and_pooler_contract(self):
        # 1. Manifestos CNPG presentes, sem CRLF e sintaticamente válidos
        for path in (
            CNPG_KUSTOMIZATION,
            CNPG_MANIFESTS,
            CNPG_AZURE_OVERLAY,
            CNPG_APPLICATIONSET,
            CNPG_APP_PROJECT,
        ):
            self.assertTrue(path.is_file(), f"Manifesto CNPG ausente: {path.relative_to(ROOT)}")
            self.assertNotIn(
                b"\r\n",
                path.read_bytes(),
                f"Manifesto CNPG contém CRLF: {path.relative_to(ROOT)}",
            )

        kustomization = yaml.safe_load(CNPG_KUSTOMIZATION.read_text(encoding="utf-8"))
        self.assertEqual(kustomization.get("kind"), "Kustomization")
        self.assertIn("cluster-and-pooler.yaml", kustomization.get("resources", []))

        docs = [
            doc
            for doc in yaml.safe_load_all(CNPG_MANIFESTS.read_text(encoding="utf-8"))
            if isinstance(doc, dict)
        ]
        by_kind = {doc.get("kind"): doc for doc in docs}
        self.assertEqual(set(by_kind.keys()), {"Cluster", "ScheduledBackup", "Pooler"})

        # 2. Cluster CNPG com imagem PG16 + pgvector, archive_timeout 60s e PITR via barmanObjectStore (S3)
        pgvector_pg16_re = re.compile(
            r"^(?:.+pgvector.*:16(?:\.[0-9]+)?(?:[-._a-zA-Z0-9]+)?|.+:16(?:\.[0-9]+)?-pgvector(?:[-._a-zA-Z0-9]+)?)(?:@sha256:[a-f0-9]{64})?$"
        )
        cluster = by_kind["Cluster"]
        self.assertEqual(cluster.get("apiVersion"), "postgresql.cnpg.io/v1")
        cluster_spec = cluster.get("spec", {})
        self.assertGreaterEqual(cluster_spec.get("instances", 0), 2)
        cluster_image = str(cluster_spec.get("imageName", ""))
        self.assertRegex(
            cluster_image,
            pgvector_pg16_re,
            f"Cluster CNPG deve usar imagem PG16 com pgvector (obtido: {cluster_image!r})",
        )
        pitr_profile = yaml.safe_load(PITR_WAL_PROFILE.read_text(encoding="utf-8"))
        expected_archive_timeout = pitr_profile["spec"]["postgresql"]["archive_timeout"]
        self.assertEqual(expected_archive_timeout, "60s")
        pg_params = cluster_spec.get("postgresql", {}).get("parameters", {})
        self.assertEqual(
            pg_params.get("archive_timeout"),
            expected_archive_timeout,
            "Cluster CNPG deve alinhar archive_timeout=60s com pitr-wal-profile.yaml",
        )
        backup = cluster_spec.get("backup", {})
        self.assertTrue(backup.get("retentionPolicy"))
        barman = backup.get("barmanObjectStore", {})
        self.assertTrue(str(barman.get("destinationPath", "")).startswith("s3://"))
        self.assertIn("s3Credentials", barman)
        self.assertEqual(barman.get("wal", {}).get("compression"), "gzip")

        # 3. ScheduledBackup vinculado ao Cluster via barmanObjectStore
        sched = by_kind["ScheduledBackup"]
        self.assertEqual(sched.get("apiVersion"), "postgresql.cnpg.io/v1")
        self.assertEqual(sched.get("spec", {}).get("method"), "barmanObjectStore")
        self.assertEqual(
            sched.get("spec", {}).get("cluster", {}).get("name"),
            cluster.get("metadata", {}).get("name"),
        )

        # 4. Pooler CNPG com PgBouncer em poolMode: transaction
        pooler = by_kind["Pooler"]
        self.assertEqual(pooler.get("apiVersion"), "postgresql.cnpg.io/v1")
        pooler_spec = pooler.get("spec", {})
        self.assertEqual(
            pooler_spec.get("cluster", {}).get("name"),
            cluster.get("metadata", {}).get("name"),
        )
        self.assertEqual(pooler_spec.get("type"), "rw")
        pgbouncer = pooler_spec.get("pgbouncer", {})
        self.assertEqual(pgbouncer.get("poolMode"), "transaction")
        self.assertIn("max_client_conn", pgbouncer.get("parameters", {}))
        self.assertIn("default_pool_size", pgbouncer.get("parameters", {}))

        # 5. Overlay Azure Blob PITR via azureCredentials
        azure_overlay = yaml.safe_load(CNPG_AZURE_OVERLAY.read_text(encoding="utf-8"))
        self.assertEqual(azure_overlay.get("kind"), "Kustomization")
        patches = azure_overlay.get("patches", [])
        self.assertGreater(len(patches), 0)
        patch_text = str(patches[0].get("patch", ""))
        self.assertIn("blob.core.windows.net", patch_text)
        self.assertIn("azureCredentials", patch_text)

        # 6. AppProject e ApplicationSet ArgoCD reconciliam ops/multicloud/gitops/cnpg (AWS base / overlay Azure)
        app_project = yaml.safe_load(CNPG_APP_PROJECT.read_text(encoding="utf-8"))
        wl = {
            (item.get("group"), item.get("kind"))
            for item in app_project.get("spec", {}).get("namespaceResourceWhitelist", [])
        }
        self.assertTrue(
            {
                ("postgresql.cnpg.io", "Cluster"),
                ("postgresql.cnpg.io", "Pooler"),
                ("postgresql.cnpg.io", "ScheduledBackup"),
            }.issubset(wl)
        )

        cnpg_appset = yaml.safe_load(CNPG_APPLICATIONSET.read_text(encoding="utf-8"))
        self.assertEqual(cnpg_appset.get("apiVersion"), "argoproj.io/v1alpha1")
        self.assertEqual(cnpg_appset.get("kind"), "ApplicationSet")
        appset_spec = cnpg_appset.get("spec", {})
        self.assertTrue(appset_spec.get("goTemplate"))
        generators = appset_spec.get("generators", [])
        self.assertGreater(len(generators), 0)
        cluster_selector = generators[0].get("clusters", {}).get("selector", {})
        self.assertEqual(cluster_selector.get("matchLabels", {}).get("arkhe.io/plane"), "data")
        cloud_exprs = [
            expr
            for expr in cluster_selector.get("matchExpressions", [])
            if expr.get("key") == "arkhe.io/cloud"
        ]
        self.assertEqual(len(cloud_exprs), 1)
        self.assertEqual(set(cloud_exprs[0].get("values", [])), {"aws", "azure"})
        template_spec = appset_spec.get("template", {}).get("spec", {})
        self.assertEqual(template_spec.get("project"), "arkhe")
        source_path = str(template_spec.get("source", {}).get("path", ""))
        self.assertIn("ops/multicloud/gitops/cnpg", source_path)
        self.assertIn("ops/multicloud/gitops/cnpg/overlays/azure", source_path)
        self.assertEqual(template_spec.get("destination", {}).get("namespace"), "arkhe-system")

        # 7. Schema Helm e values.yaml preservam contrato CNPG fail-closed (pgvector PG16 + archive_timeout 60s)
        schema = json.loads(ARKHE_SERVICE_SCHEMA.read_text(encoding="utf-8"))
        cnpg_schema = schema["properties"]["cnpg"]
        then_clause = cnpg_schema["allOf"][0]["then"]
        self.assertEqual(then_clause["properties"]["instances"]["minimum"], 2)
        self.assertIn("pgvector", then_clause["properties"]["imageName"].get("pattern", ""))
        self.assertEqual(
            then_clause["properties"]["postgresql"]["properties"]["parameters"]["properties"][
                "archive_timeout"
            ]["const"],
            "60s",
        )
        self.assertEqual(
            then_clause["properties"]["pooler"]["properties"]["poolMode"]["const"],
            "transaction",
        )
        self.assertEqual(
            set(then_clause["properties"]["backup"]["properties"]["provider"]["enum"]),
            {"s3", "azure"},
        )
        values = yaml.safe_load(ARKHE_SERVICE_VALUES.read_text(encoding="utf-8"))
        self.assertFalse(values["cnpg"]["enabled"])
        self.assertRegex(
            str(values["cnpg"].get("imageName", "")),
            pgvector_pg16_re,
            "values.yaml cnpg.imageName deve usar imagem PG16 com pgvector",
        )
        self.assertEqual(
            values["cnpg"].get("postgresql", {}).get("parameters", {}).get("archive_timeout"),
            "60s",
            "values.yaml cnpg.postgresql.parameters.archive_timeout deve ser '60s'",
        )
        self.assertEqual(values["cnpg"]["pooler"]["poolMode"], "transaction")

        # Validação negativa fail-closed no schema CNPG (rejeita imagem sem pgvector e archive_timeout != 60s)
        valid_cnpg_enabled = {
            **values["cnpg"],
            "enabled": True,
            "backup": {
                **values["cnpg"]["backup"],
                "destinationPath": "s3://arkhe-postgres-wal-pitr/aws",
            },
        }
        jsonschema.validate(instance=valid_cnpg_enabled, schema=cnpg_schema)
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(
                instance={
                    **valid_cnpg_enabled,
                    "imageName": "ghcr.io/cloudnative-pg/postgresql:16.4",
                },
                schema=cnpg_schema,
            )
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(
                instance={
                    **valid_cnpg_enabled,
                    "postgresql": {"parameters": {"archive_timeout": "5min"}},
                },
                schema=cnpg_schema,
            )

        # 8. Dev local (ops/jobplan/docker-compose.yml) sem WAL-G e com PgBouncer em transaction mode
        jobplan_compose = yaml.safe_load(JOBPLAN_COMPOSE.read_text(encoding="utf-8"))
        jobplan_services = set(jobplan_compose.get("services", {}).keys())
        self.assertNotIn("wal-g", jobplan_services)

        # 9. Consumidores Rust/sqlx (arkhe-ask, arkhe-sql, arkhe-custody, arkhe-bugbounty) aplicam statement_cache_capacity(0)
        events_src = ASK_EVENTS_RS.read_text(encoding="utf-8")
        main_src = ASK_MAIN_RS.read_text(encoding="utf-8")
        pgvector_src = ASK_PGVECTOR_RS.read_text(encoding="utf-8")
        self.assertIn("DEFAULT_PG_STATEMENT_CACHE_CAPACITY: usize = 0", events_src)
        self.assertIn(".statement_cache_capacity(self.statement_cache_capacity)", events_src)
        self.assertIn("http_pool_cfg\n            .connect(&database_url)", main_src)
        self.assertIn("DbPoolConfig::http_from_env()", pgvector_src)

        arkhe_sql_pool_src = ARKHE_SQL_POOL_RS.read_text(encoding="utf-8")
        self.assertIn("DEFAULT_PG_STATEMENT_CACHE_CAPACITY: usize = 0", arkhe_sql_pool_src)
        self.assertIn("ARKHE_PG_TRANSACTION_POOLING", arkhe_sql_pool_src)
        self.assertIn("PgConnectOptions::from_str(database_url)?", arkhe_sql_pool_src)
        self.assertIn(".statement_cache_capacity(", arkhe_sql_pool_src)
        self.assertIn(".connect_with(", arkhe_sql_pool_src)

        custody_main_src = CUSTODY_MAIN_RS.read_text(encoding="utf-8")
        self.assertIn("arkhe_sql::pool::connect", custody_main_src)
        self.assertNotIn(
            "PgPoolOptions::new()",
            custody_main_src,
            "apps/arkhe-custody/src/main.rs não deve duplicar PgPoolOptions::new(); usar arkhe_sql::pool::connect",
        )

        bugbounty_pg_src = BUGBOUNTY_POSTGRES_RS.read_text(encoding="utf-8")
        self.assertIn(
            "arkhe_sql::pool::PgPoolConfig",
            bugbounty_pg_src,
            "integration/arkhe-bugbounty/src/postgres.rs deve usar arkhe_sql::pool::PgPoolConfig (statement_cache_capacity=0)",
        )
        self.assertNotIn(
            "PgPoolOptions::new()",
            bugbounty_pg_src,
            "integration/arkhe-bugbounty/src/postgres.rs não deve usar PgPoolOptions::new() direto; usar arkhe_sql::pool::PgPoolConfig",
        )

        # 10. Índice B-Tree CONCURRENTLY em ask_kafka_quarantine (expires_at) e purga em lotes (LIMIT 1000 / ctid)
        ask_migrations_sql = "\n".join(
            p.read_text(encoding="utf-8") for p in sorted(ASK_MIGRATIONS_DIR.glob("*.sql"))
        )
        self.assertRegex(
            ask_migrations_sql,
            r"CREATE\s+INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+\w+\s+ON\s+ask_kafka_quarantine\s*\(\s*expires_at\s*\)",
            "apps/arkhe-ask/migrations/ deve criar índice B-Tree CONCURRENTLY em ask_kafka_quarantine (expires_at)",
        )
        self.assertRegex(
            ask_migrations_sql,
            r"WITH\s+batch\s+AS\s*\(\s*SELECT\s+ctid\s+FROM\s+%I\.ask_kafka_quarantine\s+WHERE\s+expires_at\s*<=[\s\S]*?LIMIT\s+1000\s*\)",
            "ask_quarantine_purge_expired deve paginar DELETE por lotes (LIMIT 1000 via ctid)",
        )

    def test_global_lb_cdn_cache_rules_and_purge_contract(self):
        self.assertTrue(GLOBAL_LB_TF.is_file(), f"Módulo ausente: {GLOBAL_LB_TF}")
        self.assertTrue(ROUTING_ENV_TF.is_file(), f"Ambiente ausente: {ROUTING_ENV_TF}")
        self.assertTrue(CADDYFILE.is_file(), f"Caddyfile ausente: {CADDYFILE}")
        self.assertTrue(
            MULTICLOUD_ARCH_DOC.is_file(), f"ARCHITECTURE.md ausente: {MULTICLOUD_ARCH_DOC}"
        )

        raw_global_lb = GLOBAL_LB_TF.read_bytes()
        raw_routing_env = ROUTING_ENV_TF.read_bytes()
        self.assertNotIn(b"\r\n", raw_global_lb, "global-lb/main.tf não pode conter CRLF")
        self.assertNotIn(b"\r\n", raw_routing_env, "routing/main.tf não pode conter CRLF")

        global_lb = raw_global_lb.decode("utf-8")
        routing_env = raw_routing_env.decode("utf-8")
        caddyfile = CADDYFILE.read_text(encoding="utf-8")
        arch_doc = MULTICLOUD_ARCH_DOC.read_text(encoding="utf-8")

        # 1. Alinhamento com ops/enterprise/Caddyfile (no-store em /api/* e immutable em /assets/*)
        self.assertIn("@api path /api/*", caddyfile)
        self.assertIn('Cache-Control "no-store"', caddyfile)
        self.assertIn("@assets path /assets/*", caddyfile)
        self.assertIn('Cache-Control "public, max-age=31536000, immutable"', caddyfile)

        # 2. Variáveis de contrato declaradas e propagadas no módulo e no ambiente routing
        for var_name in ("enable_cdn_cache_rules", "cdn_bypass_paths", "cdn_immutable_prefixes"):
            self.assertRegex(
                global_lb,
                rf'variable\s+"{var_name}"',
                f"modules/global-lb/main.tf deve declarar variable {var_name}",
            )
            self.assertRegex(
                routing_env,
                rf'variable\s+"{var_name}"',
                f"environments/routing/main.tf deve declarar variable {var_name}",
            )
            self.assertRegex(
                routing_env,
                rf"{var_name}\s*=\s*var\.{var_name}",
                f"environments/routing/main.tf deve propagar {var_name} para module.routing",
            )

        for output_name in ("cdn_cache_policy", "cdn_cache_ruleset_id"):
            self.assertRegex(
                global_lb,
                rf'output\s+"{output_name}"',
                f"modules/global-lb/main.tf deve expor output {output_name}",
            )
            self.assertRegex(
                routing_env,
                rf'output\s+"{output_name}"',
                f"environments/routing/main.tf deve expor output {output_name}",
            )

        bypass_var = re.search(
            r'variable\s+"cdn_bypass_paths"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(bypass_var)
        self.assertIn('"/api/"', bypass_var.group("body"))
        self.assertIn("validation {", bypass_var.group("body"))

        immutable_var = re.search(
            r'variable\s+"cdn_immutable_prefixes"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(immutable_var)
        self.assertIn('"/assets/"', immutable_var.group("body"))
        self.assertIn("validation {", immutable_var.group("body"))
        self.assertIn('!startswith(p, "/api")', immutable_var.group("body"))

        # 3. Recurso cloudflare_ruleset.cdn_cache com phase http_request_cache_settings
        ruleset_match = re.search(
            r'resource\s+"cloudflare_ruleset"\s+"cdn_cache"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            ruleset_match,
            'Recurso obrigatório resource "cloudflare_ruleset" "cdn_cache" ausente em global-lb/main.tf',
        )
        ruleset_body = ruleset_match.group("body")
        self.assertIn("var.enable_cdn_cache_rules", ruleset_body)
        self.assertRegex(ruleset_body, r'kind\s*=\s*"zone"')
        self.assertRegex(ruleset_body, r'phase\s*=\s*"http_request_cache_settings"')
        self.assertIn("var.cdn_bypass_paths", ruleset_body)
        self.assertIn("var.cdn_immutable_prefixes", ruleset_body)

        # Precedência Cloudflare Ruleset Engine: bypass de /api/* deve ser avaliado por último
        # com cache = false (eligible=false / no-store) para nunca ser sobrescrito por /assets/*
        immutable_pos = ruleset_body.find("var.cdn_immutable_prefixes")
        bypass_pos = ruleset_body.find("var.cdn_bypass_paths")
        self.assertGreater(
            bypass_pos,
            immutable_pos,
            "Regra de bypass (/api/*) deve aparecer após cdn_immutable_prefixes para prevalecer fail-closed no Cloudflare Ruleset Engine",
        )
        bypass_tail = ruleset_body[bypass_pos:]
        self.assertRegex(
            bypass_tail,
            r"cache\s*=\s*false",
            "Regra de bypass /api/* deve declarar cache = false (eligible=false / no-store)",
        )
        self.assertRegex(
            ruleset_body[immutable_pos:bypass_pos],
            r"cache\s*=\s*true",
            "Regra de ativos imutáveis /assets/* deve declarar cache = true",
        )
        self.assertIn(
            "31536000",
            ruleset_body[immutable_pos:bypass_pos],
            "Regra de ativos imutáveis /assets/* deve alinhar TTL de 31536000s com Caddyfile",
        )

        # Output cdn_cache_ruleset_id deve referenciar o recurso real
        self.assertIn("cloudflare_ruleset.cdn_cache[0].id", global_lb)

        # 4. Runbook determinístico de purge por tag/prefixo documentado em ARCHITECTURE.md
        for required_term in (
            "http_request_cache_settings",
            "purge_cache",
            "prefixes",
            "tags",
            "/api/*",
            "/assets/*",
            "no-store",
        ):
            self.assertIn(
                required_term,
                arch_doc,
                f"ops/multicloud/docs/ARCHITECTURE.md deve documentar '{required_term}' no procedimento de cache/purge CDN",
            )

    def test_consistent_hash_router_stability_and_fail_closed(self):
        self.assertTrue(
            CONSISTENT_HASH_SCRIPT.is_file(),
            f"Módulo de consistent hashing ausente: {CONSISTENT_HASH_SCRIPT}",
        )
        spec = importlib.util.spec_from_file_location("consistent_hash", CONSISTENT_HASH_SCRIPT)
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["consistent_hash"] = mod
        spec.loader.exec_module(mod)

        # 1. Fail-closed para entradas inválidas
        with self.assertRaises(ValueError):
            mod.ConsistentHashRouter([])
        with self.assertRaises(ValueError):
            mod.ConsistentHashRouter(["shard-a", "shard-a"])
        with self.assertRaises(ValueError):
            mod.ConsistentHashRouter(["  "])
        with self.assertRaises(ValueError):
            mod.jump_consistent_hash("key-1", 0)
        with self.assertRaises(ValueError):
            mod.jump_consistent_hash("key-1", True)  # type: ignore[arg-type]

        # 2. Estabilidade de redistribuição no Rendezvous Hashing (HRW) ao adicionar nó
        initial_nodes = [f"worker-{i}" for i in range(5)]
        expanded_nodes = [*initial_nodes, "worker-5"]
        router_n = mod.ConsistentHashRouter(initial_nodes)
        router_n1 = router_n.add_node("worker-5")
        self.assertEqual(router_n1.nodes, tuple(expanded_nodes))

        keys = [f"tenant-stream-key-{i}" for i in range(5000)]
        before = {k: router_n.route(k) for k in keys}
        after = {k: router_n1.route(k) for k in keys}

        # Determinismo absoluto
        self.assertEqual(before, {k: router_n.route(k) for k in keys})

        moved_keys = [k for k in keys if before[k] != after[k]]
        lateral_churn = [k for k in moved_keys if after[k] != "worker-5"]
        self.assertEqual(
            lateral_churn,
            [],
            "Ao adicionar nó, nenhuma chave pode migrar entre nós pré-existentes",
        )
        # Limite teórico esperado 1/(N+1) = 1/6 (~16.67%) com margem estatística estreita
        n = len(initial_nodes)
        moved_ratio = len(moved_keys) / len(keys)
        self.assertLessEqual(
            moved_ratio,
            (1 / (n + 1)) + 0.02,
            f"Redistribuição excessiva ao adicionar nó: {moved_ratio:.4f} vs 1/(N+1)={1 / (n + 1):.4f}",
        )
        self.assertGreater(moved_ratio, 0.10, "Novo nó deve receber parcela equilibrada das chaves")

        # 3. Estabilidade no Jump Consistent Hashing ao escalar de N para N+1 shards
        jump_before = [mod.jump_consistent_hash(k, n) for k in keys]
        jump_after = [mod.jump_consistent_hash(k, n + 1) for k in keys]
        jump_moved = [i for i in range(len(keys)) if jump_before[i] != jump_after[i]]
        jump_lateral = [i for i in jump_moved if jump_after[i] != n]
        self.assertEqual(
            jump_lateral,
            [],
            "Jump Consistent Hash não pode mover chaves entre shards pré-existentes",
        )
        jump_ratio = len(jump_moved) / len(keys)
        self.assertLessEqual(
            jump_ratio,
            (1 / (n + 1)) + 0.02,
            f"Redistribuição excessiva no Jump Consistent Hash: {jump_ratio:.4f}",
        )

        # 4. Réplicas distintas e remoção fail-closed
        replicas = router_n1.route_replicas("tenant-stream-key-42", 3)
        self.assertEqual(len(replicas), 3)
        self.assertEqual(len(set(replicas)), 3)
        self.assertEqual(replicas[0], router_n1.route("tenant-stream-key-42"))

        router_back = router_n1.remove_node("worker-5")
        self.assertEqual({k: router_back.route(k) for k in keys}, before)
        with self.assertRaises(ValueError):
            mod.ConsistentHashRouter(["only-node"]).remove_node("only-node")

    def test_multicloud_finops_infracost_and_budget_contracts(self):
        # 1. Manifestos Infracost presentes, sem CRLF e com esquema determinístico
        for path in (INFRACOST_CONFIG, INFRACOST_USAGE):
            self.assertTrue(
                path.is_file(),
                f"Manifesto FinOps/Infracost ausente: {path.relative_to(ROOT)}",
            )
            self.assertNotIn(
                b"\r\n",
                path.read_bytes(),
                f"Manifesto FinOps/Infracost contém CRLF: {path.relative_to(ROOT)}",
            )

        infracost_cfg = yaml.safe_load(INFRACOST_CONFIG.read_text(encoding="utf-8"))
        self.assertIsInstance(infracost_cfg, dict)
        self.assertEqual(str(infracost_cfg.get("version")), "0.1")

        projects = infracost_cfg.get("projects")
        self.assertIsInstance(projects, list)
        projects_by_path = {
            str(project.get("path", "")): project
            for project in projects
            if isinstance(project, dict)
        }
        for expected_path in ("environments/dev", "environments/routing"):
            self.assertIn(
                expected_path,
                projects_by_path,
                f"ops/multicloud/infra/infracost.yml deve declarar projeto {expected_path}",
            )
            project = projects_by_path[expected_path]
            self.assertEqual(
                project.get("usage_file"),
                "infracost-usage.yml",
                f"Projeto {expected_path} em infracost.yml deve referenciar infracost-usage.yml",
            )
            tf_vars = project.get("terraform_vars")
            self.assertIsInstance(
                tf_vars,
                dict,
                f"Projeto {expected_path} em infracost.yml deve fornecer terraform_vars determinísticas",
            )
            self.assertGreater(len(tf_vars), 0)

        usage_cfg = yaml.safe_load(INFRACOST_USAGE.read_text(encoding="utf-8"))
        self.assertIsInstance(usage_cfg, dict)
        self.assertEqual(str(usage_cfg.get("version")), "0.1")
        resource_usage = usage_cfg.get("resource_usage")
        self.assertIsInstance(resource_usage, dict)
        self.assertGreater(
            len(resource_usage),
            0,
            "ops/multicloud/infra/infracost-usage.yml deve declarar resource_usage base",
        )

        # 2. Contrato de variáveis, validação fail-closed e output finops_budget nos 4 módulos IaC
        modules = {
            "aws-eks": AWS_EKS_TF,
            "azure-aks": AZURE_AKS_TF,
            "evidence-storage": EVIDENCE_STORAGE_TF,
            "global-lb": GLOBAL_LB_TF,
        }
        required_vars = (
            "environment",
            "cost_center",
            "monthly_budget_usd",
            "budget_alert_thresholds_pct",
            "cost_tags",
        )
        module_texts: dict[str, str] = {}
        for mod_name, tf_path in modules.items():
            with self.subTest(module=mod_name):
                self.assertTrue(tf_path.is_file(), f"Módulo ausente: {tf_path}")
                raw = tf_path.read_bytes()
                self.assertNotIn(b"\r\n", raw, f"{tf_path.relative_to(ROOT)} não pode conter CRLF")
                tf_text = raw.decode("utf-8")
                module_texts[mod_name] = tf_text

                for var_name in required_vars:
                    self.assertRegex(
                        tf_text,
                        rf'variable\s+"{var_name}"',
                        f"Módulo {mod_name} deve declarar variable {var_name}",
                    )

                budget_var = re.search(
                    r'variable\s+"monthly_budget_usd"\s*\{(?P<body>.*?)\n\}',
                    tf_text,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(budget_var, f"{mod_name} deve declarar monthly_budget_usd")
                self.assertIn(
                    "validation {",
                    budget_var.group("body"),
                    f"{mod_name}.monthly_budget_usd deve ter bloco validation fail-closed",
                )
                self.assertRegex(
                    budget_var.group("body"),
                    r"var\.monthly_budget_usd\s*>\s*0",
                    f"{mod_name}.monthly_budget_usd deve validar var.monthly_budget_usd > 0",
                )

                thresholds_var = re.search(
                    r'variable\s+"budget_alert_thresholds_pct"\s*\{(?P<body>.*?)\n\}',
                    tf_text,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(
                    thresholds_var, f"{mod_name} deve declarar budget_alert_thresholds_pct"
                )
                self.assertIn(
                    "validation {",
                    thresholds_var.group("body"),
                    f"{mod_name}.budget_alert_thresholds_pct deve ter bloco validation",
                )

                output_match = re.search(
                    r'output\s+"finops_budget"\s*\{(?P<body>.*?)\n\}',
                    tf_text,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(
                    output_match,
                    f'Módulo {mod_name} deve expor output "finops_budget"',
                )
                output_body = output_match.group("body")
                for field in (
                    "environment",
                    "cost_center",
                    "monthly_budget_usd",
                    "alert_thresholds_pct",
                ):
                    self.assertIn(
                        field,
                        output_body,
                        f'output "finops_budget" em {mod_name} deve incluir {field}',
                    )

        # 3. Recursos declarativos de orçamento/alerta por provedor
        for aws_mod in ("aws-eks", "evidence-storage"):
            aws_budget = re.search(
                r'resource\s+"aws_budgets_budget"\s+"monthly"\s*\{(?P<body>.*?)\n\}',
                module_texts[aws_mod],
                flags=re.DOTALL,
            )
            self.assertIsNotNone(
                aws_budget,
                f'Módulo {aws_mod} deve declarar resource "aws_budgets_budget" "monthly"',
            )
            aws_budget_body = aws_budget.group("body")
            self.assertIn("var.monthly_budget_usd", aws_budget_body)
            self.assertRegex(aws_budget_body, r'limit_unit\s*=\s*"USD"')
            self.assertRegex(aws_budget_body, r'time_unit\s*=\s*"MONTHLY"')
            self.assertIn("var.budget_alert_thresholds_pct", aws_budget_body)
            self.assertIn("aws_budgets_budget.monthly.id", module_texts[aws_mod])

        azure_budget = re.search(
            r'resource\s+"azurerm_consumption_budget_resource_group"\s+"monthly"\s*\{(?P<body>.*?)\n\}',
            module_texts["azure-aks"],
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            azure_budget,
            'Módulo azure-aks deve declarar resource "azurerm_consumption_budget_resource_group" "monthly"',
        )
        azure_budget_body = azure_budget.group("body")
        self.assertRegex(azure_budget_body, r"amount\s*=\s*var\.monthly_budget_usd")
        self.assertRegex(azure_budget_body, r'time_grain\s*=\s*"Monthly"')
        self.assertIn("var.budget_alert_thresholds_pct", azure_budget_body)
        self.assertIn(
            "azurerm_consumption_budget_resource_group.monthly.id",
            module_texts["azure-aks"],
        )

        # 4. Propagação nos ambientes dev e routing
        dev_env = DEV_ENV_TF.read_text(encoding="utf-8")
        self.assertNotIn(b"\r\n", DEV_ENV_TF.read_bytes())
        for dev_var in (
            "environment",
            "cost_center",
            "cost_tags",
            "budget_alert_thresholds_pct",
            "eks_monthly_budget_usd",
            "aks_monthly_budget_usd",
            "evidence_monthly_budget_usd",
        ):
            self.assertRegex(dev_env, rf'variable\s+"{dev_var}"')
        for dev_prop in (
            r"monthly_budget_usd\s*=\s*var\.eks_monthly_budget_usd",
            r"monthly_budget_usd\s*=\s*var\.aks_monthly_budget_usd",
            r"monthly_budget_usd\s*=\s*var\.evidence_monthly_budget_usd",
            r"module\.eks\.finops_budget",
            r"module\.aks\.finops_budget",
            r"module\.evidence\.finops_budget",
        ):
            self.assertRegex(dev_env, dev_prop)

        routing_env = ROUTING_ENV_TF.read_text(encoding="utf-8")
        for routing_var in required_vars:
            self.assertRegex(routing_env, rf'variable\s+"{routing_var}"')
            self.assertRegex(routing_env, rf"{routing_var}\s*=\s*var\.{routing_var}")
        self.assertRegex(routing_env, r'output\s+"finops_budget"')
        self.assertIn("module.routing.finops_budget", routing_env)

        # 5. Validação conectada ao workflow multicloud-validate.yml
        multicloud_wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "test_multicloud_finops_infracost_and_budget_contracts",
            multicloud_wf,
            "multicloud-validate.yml deve executar test_multicloud_finops_infracost_and_budget_contracts",
        )
        self.assertIn(
            "infracost breakdown --config-file ops/multicloud/infra/infracost.yml",
            multicloud_wf,
            "multicloud-validate.yml deve incluir passo opcional/local de infracost breakdown",
        )


if __name__ == "__main__":
    unittest.main()
