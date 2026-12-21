import json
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
ENVOY_MTLS_CONFIG = ROOT / "ops/otel/envoy-mtls.yaml"
GLOBAL_LB_TF = ROOT / "ops/multicloud/infra/modules/global-lb/main.tf"
ROUTING_ENV_TF = ROOT / "ops/multicloud/infra/environments/routing/main.tf"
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


if __name__ == "__main__":
    unittest.main()
