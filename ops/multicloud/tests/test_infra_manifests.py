import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
HEALTH_AGENT_WORKFLOW = ROOT / ".github/workflows/health-agent.yml"
MULTICLOUD_WORKFLOW = ROOT / ".github/workflows/multicloud-validate.yml"
ENVOY_CONFIG = ROOT / "ops/otel/envoy.yaml"
ENVOY_MTLS_CONFIG = ROOT / "ops/otel/envoy-mtls.yaml"
GLOBAL_LB_TF = ROOT / "ops/multicloud/infra/modules/global-lb/main.tf"
ROUTING_ENV_TF = ROOT / "ops/multicloud/infra/environments/routing/main.tf"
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
CNPG_APP_PROJECT = ROOT / "ops/multicloud/gitops/projects/arkhe.yaml.example"
ARKHE_SERVICE_SCHEMA = ROOT / "ops/multicloud/charts/arkhe-service/values.schema.json"
ARKHE_SERVICE_VALUES = ROOT / "ops/multicloud/charts/arkhe-service/values.yaml"
JOBPLAN_COMPOSE = ROOT / "ops/jobplan/docker-compose.yml"
ASK_EVENTS_RS = ROOT / "apps/arkhe-ask/src/events.rs"
ASK_MAIN_RS = ROOT / "apps/arkhe-ask/src/main.rs"
ASK_PGVECTOR_RS = ROOT / "apps/arkhe-ask/src/providers/pgvector.rs"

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
        for path in (CNPG_KUSTOMIZATION, CNPG_MANIFESTS, CNPG_AZURE_OVERLAY, CNPG_APP_PROJECT):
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

        # 2. Cluster CNPG com PITR contínuo via barmanObjectStore (S3)
        cluster = by_kind["Cluster"]
        self.assertEqual(cluster.get("apiVersion"), "postgresql.cnpg.io/v1")
        cluster_spec = cluster.get("spec", {})
        self.assertGreaterEqual(cluster_spec.get("instances", 0), 2)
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

        # 6. AppProject ArgoCD libera recursos postgresql.cnpg.io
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

        # 7. Schema Helm e values.yaml preservam contrato CNPG fail-closed
        schema = json.loads(ARKHE_SERVICE_SCHEMA.read_text(encoding="utf-8"))
        cnpg_schema = schema["properties"]["cnpg"]
        then_clause = cnpg_schema["allOf"][0]["then"]
        self.assertEqual(then_clause["properties"]["instances"]["minimum"], 2)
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
        self.assertEqual(values["cnpg"]["pooler"]["poolMode"], "transaction")

        # 8. Dev local (ops/jobplan/docker-compose.yml) sem WAL-G e com PgBouncer em transaction mode
        jobplan_compose = yaml.safe_load(JOBPLAN_COMPOSE.read_text(encoding="utf-8"))
        jobplan_services = set(jobplan_compose.get("services", {}).keys())
        self.assertNotIn("wal-g", jobplan_services)

        # 9. apps/arkhe-ask aplica statement_cache_capacity(0) para PgBouncer transaction mode
        events_src = ASK_EVENTS_RS.read_text(encoding="utf-8")
        main_src = ASK_MAIN_RS.read_text(encoding="utf-8")
        pgvector_src = ASK_PGVECTOR_RS.read_text(encoding="utf-8")
        self.assertIn("DEFAULT_PG_STATEMENT_CACHE_CAPACITY: usize = 0", events_src)
        self.assertIn(".statement_cache_capacity(self.statement_cache_capacity)", events_src)
        self.assertIn("http_pool_cfg\n            .connect(&database_url)", main_src)
        self.assertIn("DbPoolConfig::http_from_env()", pgvector_src)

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


if __name__ == "__main__":
    unittest.main()
