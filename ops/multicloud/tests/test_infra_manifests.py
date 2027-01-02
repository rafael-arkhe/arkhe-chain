import fnmatch
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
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
INFRA_ENVIRONMENTS_DIR = ROOT / "ops/multicloud/infra/environments"
INFRA_MODULES_DIR = ROOT / "ops/multicloud/infra/modules"
MULTICLOUD_POLICIES_DIR = ROOT / "ops/multicloud/policies"
TERRAFORM_REGO = MULTICLOUD_POLICIES_DIR / "terraform.rego"
KUBERNETES_REGO = MULTICLOUD_POLICIES_DIR / "kubernetes.rego"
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
ARKHE_SERVICE_VALUES_AWS = ROOT / "ops/multicloud/charts/arkhe-service/values-aws.yaml"
ARKHE_SERVICE_VALUES_AZURE = ROOT / "ops/multicloud/charts/arkhe-service/values-azure.yaml"
ARKHE_SERVICE_WORKLOAD = ROOT / "ops/multicloud/charts/arkhe-service/templates/workload.yaml"
JOBPLAN_COMPOSE = ROOT / "ops/jobplan/docker-compose.yml"
ASK_EVENTS_RS = ROOT / "apps/arkhe-ask/src/events.rs"
ASK_MAIN_RS = ROOT / "apps/arkhe-ask/src/main.rs"
ASK_PGVECTOR_RS = ROOT / "apps/arkhe-ask/src/providers/pgvector.rs"
ARKHE_SQL_POOL_RS = ROOT / "storage/sql/crates/arkhe-sql-pool/src/lib.rs"
CUSTODY_MAIN_RS = ROOT / "apps/arkhe-custody/src/main.rs"
BUGBOUNTY_POSTGRES_RS = ROOT / "integrations/arkhe-bugbounty/src/postgres.rs"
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

INFRACOST_BUDGET_SCHEMA = {
    "type": "object",
    "required": ["version", "projects", "finops_limits"],
    "additionalProperties": False,
    "properties": {
        "version": {"type": "string", "const": "0.1"},
        "projects": {
            "type": "array",
            "minItems": 2,
            "items": {
                "type": "object",
                "required": ["name", "path", "finops"],
                "additionalProperties": False,
                "properties": {
                    "name": {"type": "string", "minLength": 1},
                    "path": {"type": "string", "pattern": r"^environments/[a-z0-9-]+$"},
                    "terraform_workspace": {"type": "string", "minLength": 1},
                    "usage_file": {"type": "string", "minLength": 1},
                    "terraform_vars": {"type": "object", "minProperties": 1},
                    "finops": {
                        "type": "object",
                        "required": [
                            "environment",
                            "currency",
                            "monthly_budget_usd",
                            "alert_thresholds_percent",
                            "notes",
                        ],
                        "additionalProperties": False,
                        "properties": {
                            "environment": {"type": "string", "minLength": 1},
                            "currency": {"type": "string", "const": "USD"},
                            "monthly_budget_usd": {
                                "type": "number",
                                "exclusiveMinimum": 0,
                            },
                            "alert_thresholds_percent": {
                                "type": "array",
                                "minItems": 1,
                                "uniqueItems": True,
                                "items": {
                                    "type": "integer",
                                    "minimum": 1,
                                    "maximum": 100,
                                },
                            },
                            "notes": {"type": "string", "minLength": 10},
                        },
                    },
                },
            },
        },
        "finops_limits": {
            "type": "object",
            "required": ["eks_node_pool", "aks_node_pool", "storage_retention_days"],
            "additionalProperties": False,
            "properties": {
                "eks_node_pool": {
                    "type": "object",
                    "required": ["min_size_floor", "max_size_ceiling"],
                    "additionalProperties": False,
                    "properties": {
                        "min_size_floor": {"type": "integer", "minimum": 1},
                        "max_size_ceiling": {"type": "integer", "minimum": 1},
                    },
                },
                "aks_node_pool": {
                    "type": "object",
                    "required": ["min_count_floor", "max_count_ceiling"],
                    "additionalProperties": False,
                    "properties": {
                        "min_count_floor": {"type": "integer", "minimum": 1},
                        "max_count_ceiling": {"type": "integer", "minimum": 1},
                    },
                },
                "storage_retention_days": {
                    "type": "object",
                    "required": [
                        "evidence_default_max_days",
                        "evidence_validation_max_days",
                        "flow_logs_max_days",
                    ],
                    "additionalProperties": False,
                    "properties": {
                        "evidence_default_max_days": {"type": "integer", "minimum": 1},
                        "evidence_validation_max_days": {"type": "integer", "minimum": 1},
                        "flow_logs_max_days": {"type": "integer", "minimum": 1},
                    },
                },
            },
        },
    },
}


AZURE_STORAGE_ACCOUNT_ARM_ID_RE = re.compile(
    r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Storage/storageAccounts/[a-z0-9]{3,24}$"
)
FORBIDDEN_PLACEHOLDER_RE = re.compile(r"(?i)(placeholder|changeme|example|replace-me|todo|<|>)")


def _extract_required_terraform_vars(tf_text: str) -> set[str]:
    """Extrai nomes de declarações `variable "<nome>" { ... }` sem atributo `default`."""
    required: set[str] = set()
    for match in re.finditer(r'(?m)^variable\s+"([^"]+)"\s*\{', tf_text):
        var_name = match.group(1)
        idx = match.end()
        length = len(tf_text)
        depth = 1
        top_level_chunks: list[str] = []
        in_string = False

        while idx < length and depth > 0:
            ch = tf_text[idx]
            if in_string:
                if ch == "\\" and idx + 1 < length:
                    idx += 2
                    continue
                if ch == '"':
                    in_string = False
                idx += 1
                continue

            if ch == "#":
                newline = tf_text.find("\n", idx)
                if newline == -1:
                    break
                idx = newline + 1
                if depth == 1:
                    top_level_chunks.append("\n")
                continue

            if ch == "/" and idx + 1 < length and tf_text[idx + 1] == "/":
                newline = tf_text.find("\n", idx)
                if newline == -1:
                    break
                idx = newline + 1
                if depth == 1:
                    top_level_chunks.append("\n")
                continue

            if ch == "/" and idx + 1 < length and tf_text[idx + 1] == "*":
                end_comment = tf_text.find("*/", idx + 2)
                if end_comment == -1:
                    break
                idx = end_comment + 2
                continue

            if ch == '"':
                in_string = True
                idx += 1
                continue

            if ch == "{":
                depth += 1
                idx += 1
                continue

            if ch == "}":
                depth -= 1
                idx += 1
                continue

            if depth == 1:
                top_level_chunks.append(ch)
            idx += 1

        if depth != 0:
            raise ValueError(f"Bloco Terraform não fechado para variável {var_name!r}")

        top_level_body = "".join(top_level_chunks)
        if not re.search(r"\bdefault\s*=", top_level_body):
            required.add(var_name)

    return required


def _validate_infracost_project_required_vars(proj: dict, tf_text: str) -> None:
    """Valida fail-closed que `terraform_vars` cobre 100% das variáveis obrigatórias do root."""
    proj_name = proj.get("name", "<desconhecido>")
    required_vars = _extract_required_terraform_vars(tf_text)
    tf_vars = proj.get("terraform_vars")
    if not isinstance(tf_vars, dict):
        raise ValueError(
            f"Projeto {proj_name} em infracost.yml deve declarar mapa terraform_vars válido"
        )

    missing_vars = sorted(required_vars - set(tf_vars.keys()))
    if missing_vars:
        raise ValueError(
            f"Projeto {proj_name} em infracost.yml omite variáveis Terraform obrigatórias: "
            f"{missing_vars}"
        )

    for var_name in sorted(required_vars):
        val = tf_vars[var_name]
        if val is None or (isinstance(val, str) and not val.strip()):
            raise ValueError(
                f"Variável Terraform obrigatória {var_name!r} em {proj_name} não pode ser vazia"
            )

    if "azure_flow_logs_storage_account_id" in required_vars:
        flow_logs_id = tf_vars["azure_flow_logs_storage_account_id"]
        if not isinstance(flow_logs_id, str) or not AZURE_STORAGE_ACCOUNT_ARM_ID_RE.fullmatch(
            flow_logs_id
        ):
            raise ValueError(
                f"azure_flow_logs_storage_account_id em {proj_name} não satisfaz o regex "
                f"ARM Resource ID de Microsoft.Storage/storageAccounts: {flow_logs_id!r}"
            )
        if FORBIDDEN_PLACEHOLDER_RE.search(flow_logs_id):
            raise ValueError(
                f"azure_flow_logs_storage_account_id em {proj_name} contém substring proibida "
                f"de placeholder: {flow_logs_id!r}"
            )


def _read_ask_events_sources(src_dir: Path) -> str:
    """Lê ordenadamente os módulos `events*.rs` de `src_dir` com falha fechada se ausentes."""
    event_files = sorted(path for path in src_dir.glob("events*.rs") if path.is_file())
    if not event_files:
        raise FileNotFoundError(
            f"Nenhum arquivo events*.rs encontrado em {src_dir} (falha fechada)"
        )
    return "\n".join(path.read_text(encoding="utf-8") for path in event_files)


def _resolve_transitive_local_cargo_deps(repo_root: Path, crate_rel_dir: str) -> set[str]:
    """Resolve todas as dependências locais `path` transitivas de um crate Cargo."""
    resolved_root = repo_root.resolve()
    workspace_cache: dict[str, dict[str, str]] = {}

    def _load_workspace_deps(rel_dir: str) -> dict[str, str]:
        cur = Path(rel_dir) if rel_dir else Path("")
        while True:
            key = "" if cur.as_posix() == "." else cur.as_posix()
            if key in workspace_cache:
                return workspace_cache[key]
            manifest = (repo_root / key / "Cargo.toml") if key else (repo_root / "Cargo.toml")
            if manifest.is_file():
                data = tomllib.loads(manifest.read_text(encoding="utf-8"))
                ws = data.get("workspace")
                if isinstance(ws, dict):
                    ws_deps: dict[str, str] = {}
                    raw_ws_deps = ws.get("dependencies")
                    if isinstance(raw_ws_deps, dict):
                        for dep_name, spec in raw_ws_deps.items():
                            if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                                target = (manifest.parent / spec["path"]).resolve()
                                if target.is_dir():
                                    try:
                                        t_rel = target.relative_to(resolved_root).as_posix()
                                        ws_deps[dep_name] = "" if t_rel == "." else t_rel
                                    except ValueError:
                                        pass
                    workspace_cache[key] = ws_deps
                    return ws_deps
            if not key:
                break
            cur = cur.parent
        workspace_cache[rel_dir] = {}
        return {}

    def _direct_local_deps(rel_dir: str) -> set[str]:
        manifest = (repo_root / rel_dir / "Cargo.toml") if rel_dir else (repo_root / "Cargo.toml")
        if not manifest.is_file():
            raise FileNotFoundError(f"Cargo.toml ausente para crate local: {manifest}")
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        ws_deps = _load_workspace_deps(rel_dir)

        dep_tables: list[dict] = []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            tbl = data.get(section)
            if isinstance(tbl, dict):
                dep_tables.append(tbl)
        target_map = data.get("target")
        if isinstance(target_map, dict):
            for target_cfg in target_map.values():
                if not isinstance(target_cfg, dict):
                    continue
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    tbl = target_cfg.get(section)
                    if isinstance(tbl, dict):
                        dep_tables.append(tbl)

        deps: set[str] = set()
        base_dir = repo_root / rel_dir if rel_dir else repo_root
        for tbl in dep_tables:
            for dep_name, spec in tbl.items():
                if not isinstance(spec, dict):
                    continue
                if isinstance(spec.get("path"), str):
                    target = (base_dir / spec["path"]).resolve()
                    if target.is_dir():
                        try:
                            t_rel = target.relative_to(resolved_root).as_posix()
                            t_rel = "" if t_rel == "." else t_rel
                            if t_rel and t_rel != rel_dir:
                                deps.add(t_rel)
                        except ValueError:
                            pass
                elif spec.get("workspace") is True:
                    ws_key = (
                        spec.get("package") if isinstance(spec.get("package"), str) else dep_name
                    )
                    ws_target = ws_deps.get(ws_key)
                    if ws_target and ws_target != rel_dir:
                        deps.add(ws_target)
        return deps

    visited: set[str] = set()
    stack = list(_direct_local_deps(crate_rel_dir))
    while stack:
        dep = stack.pop()
        if dep in visited or dep == crate_rel_dir:
            continue
        visited.add(dep)
        for nxt in _direct_local_deps(dep):
            if nxt not in visited:
                stack.append(nxt)
    return visited


def _crate_dir_covered_by_workflow_paths(crate_dir: str, patterns: list[str]) -> bool:
    """Verifica se `crate_dir` é coberto por ao menos um padrão positivo de `paths`."""
    for raw_pattern in patterns:
        if not isinstance(raw_pattern, str) or raw_pattern.startswith("!"):
            continue
        norm_pat = raw_pattern.strip()
        while norm_pat.startswith("./"):
            norm_pat = norm_pat[2:]
        if norm_pat == "**":
            return True
        if norm_pat.endswith("/**"):
            prefix = norm_pat[:-3].rstrip("/")
            if crate_dir == prefix or crate_dir.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(crate_dir, norm_pat) or fnmatch.fnmatch(
            f"{crate_dir}/Cargo.toml", norm_pat
        ):
            return True
    return False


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

        for tf_name, tf_text in (
            ("modules/global-lb/main.tf", global_lb),
            ("environments/routing/main.tf", routing_env),
        ):
            caa_var = re.search(
                r'variable\s+"enable_caa_records"\s*\{(?P<body>.*?)\n\}',
                tf_text,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(
                caa_var, f'Variável "enable_caa_records" não declarada em {tf_name}'
            )
            self.assertRegex(
                caa_var.group("body"),
                r"\bdefault\s*=\s*true\b",
                f"enable_caa_records deve ter default = true em {tf_name}",
            )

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

    def _parse_systemd_service_directives(self, unit_path: Path) -> dict[str, list[str]]:
        directives: dict[str, list[str]] = {}
        in_service = False
        for raw_line in unit_path.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith(";"):
                continue
            if stripped.startswith("[") and stripped.endswith("]"):
                in_service = stripped == "[Service]"
                continue
            if not in_service or "=" not in stripped:
                continue
            key, value = stripped.split("=", 1)
            directives.setdefault(key.strip(), []).append(value.strip())
        return directives

    def _assert_testnet_systemd_sandboxing(self) -> None:
        common_directives = {
            "User": "arkhe",
            "Group": "arkhe",
            "NoNewPrivileges": "true",
            "ProtectSystem": "strict",
            "ProtectHome": "true",
            "PrivateTmp": "true",
            "PrivateDevices": "true",
            "ProtectKernelTunables": "true",
            "ProtectKernelModules": "true",
            "ProtectControlGroups": "true",
            "RestrictRealtime": "true",
            "CapabilityBoundingSet": "",
            "AmbientCapabilities": "",
            "LockPersonality": "true",
        }
        unit_requirements = {
            TESTNET_SYSTEMD_DIR / "arkhe-node@.service": {
                **common_directives,
                "ReadWritePaths": "/var/lib/arkhe",
            },
            TESTNET_SYSTEMD_DIR / "arkhe-health-agent@.service": common_directives,
        }
        for unit_path, required in unit_requirements.items():
            with self.subTest(systemd_unit=str(unit_path.relative_to(ROOT))):
                self.assertTrue(
                    unit_path.is_file(),
                    f"Unidade systemd esperada não encontrada: {unit_path}",
                )
                directives = self._parse_systemd_service_directives(unit_path)
                for key, expected_value in required.items():
                    with self.subTest(unit=unit_path.name, directive=key):
                        values = directives.get(key)
                        self.assertIsNotNone(
                            values,
                            f"{unit_path.relative_to(ROOT)} deve declarar "
                            f"`{key}={expected_value}` em [Service].",
                        )
                        assert values is not None
                        self.assertIn(
                            expected_value,
                            values,
                            f"{unit_path.relative_to(ROOT)} deve declarar "
                            f"`{key}={expected_value}` em [Service] (encontrado: {values!r}).",
                        )

    def test_testnet_systemd_units_enforce_sandboxing_directives(self):
        self._assert_testnet_systemd_sandboxing()

    def test_systemd_units_pass_strict_verify_when_available(self):
        self._assert_testnet_systemd_sandboxing()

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
        digest_match = re.search(r"@sha256:([a-f0-9]{64})$", image)
        self.assertIsNotNone(
            digest_match,
            f"Imagem edoburu/pgbouncer deve ser pinada por digest @sha256:<64-hex> válido (obtido: {image!r})",
        )
        assert digest_match is not None
        digest_hex = digest_match.group(1)
        synthetic_markers = (
            "a0b1c2d3",
            "12345678",
            "01234567",
            "deadbeef",
            "cafebabe",
            "feedface",
            "baadf00d",
            "abcdef01",
            "f2a1c3d5",
            "00000000",
            "ffffffff",
            "aaaaaaaa",
        )
        for marker in synthetic_markers:
            self.assertNotIn(
                marker,
                digest_hex,
                f"Digest SHA-256 de edoburu/pgbouncer não pode conter sequência sintética/placeholder ({marker!r}): {image!r}",
            )
        self.assertGreaterEqual(
            len(set(digest_hex)),
            8,
            f"Digest SHA-256 de edoburu/pgbouncer possui diversidade hexadecimal insuficiente: {image!r}",
        )
        security_opt = pgb.get("security_opt")
        self.assertIsInstance(
            security_opt,
            list,
            'Serviço pgbouncer deve declarar `security_opt: ["no-new-privileges:true"]`.',
        )
        self.assertIn(
            "no-new-privileges:true",
            security_opt,
            'Serviço pgbouncer deve declarar `security_opt: ["no-new-privileges:true"]`.',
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

    def test_read_ask_events_sources_deterministic_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            with self.assertRaises(FileNotFoundError):
                _read_ask_events_sources(tmp_path)

            (tmp_path / "events_z.rs").write_text("// z", encoding="utf-8")
            (tmp_path / "events.rs").write_text("// root", encoding="utf-8")
            (tmp_path / "events_a.rs").write_text("// a", encoding="utf-8")
            (tmp_path / "other.rs").write_text("// ignored", encoding="utf-8")

            combined = _read_ask_events_sources(tmp_path)
            self.assertEqual(combined, "// root\n// a\n// z")

    def _assert_cnpg_poolers_hardened(
        self,
        manifest_path: Path,
        expected_namespace: str,
        expected_cluster_name: str,
    ) -> dict[str, dict]:
        docs = [
            doc
            for doc in yaml.safe_load_all(manifest_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict)
        ]
        pooler_docs = [doc for doc in docs if doc.get("kind") == "Pooler"]
        expected_poolers = (
            ("arkhe-postgres-pooler-rw", "rw"),
            ("arkhe-postgres-pooler-ro", "ro"),
        )
        self.assertEqual(
            len(pooler_docs),
            len(expected_poolers),
            f"{manifest_path.relative_to(ROOT)} deve declarar exatamente 2 Poolers CNPG (rw e ro)",
        )
        poolers_by_name = {doc.get("metadata", {}).get("name"): doc for doc in pooler_docs}
        self.assertEqual(
            set(poolers_by_name.keys()),
            {name for name, _ in expected_poolers},
            f"{manifest_path.relative_to(ROOT)} deve declarar Poolers arkhe-postgres-pooler-rw e arkhe-postgres-pooler-ro",
        )
        for pooler_name, expected_type in expected_poolers:
            pooler = poolers_by_name[pooler_name]
            self.assertEqual(pooler.get("apiVersion"), "postgresql.cnpg.io/v1")
            self.assertEqual(
                pooler.get("metadata", {}).get("namespace"),
                expected_namespace,
                f"Pooler/{pooler_name} em {manifest_path.relative_to(ROOT)} deve usar namespace {expected_namespace!r}",
            )
            pooler_spec = pooler.get("spec", {})
            self.assertEqual(
                pooler_spec.get("cluster", {}).get("name"),
                expected_cluster_name,
            )
            self.assertGreaterEqual(pooler_spec.get("instances", 0), 2)
            self.assertEqual(
                pooler_spec.get("type"),
                expected_type,
                f"Pooler/{pooler_name} em {manifest_path.relative_to(ROOT)} deve definir spec.type={expected_type!r}",
            )
            pgbouncer = pooler_spec.get("pgbouncer", {})
            self.assertEqual(pgbouncer.get("poolMode"), "transaction")
            pgb_params = pgbouncer.get("parameters", {})
            self.assertIn("max_client_conn", pgb_params)
            self.assertIn("default_pool_size", pgb_params)
            self.assertEqual(str(pgb_params.get("reserve_pool_size", "")).strip(), "5")
            ignore_params = {
                item.strip()
                for item in str(pgb_params.get("ignore_startup_parameters", "")).split(",")
                if item.strip()
            }
            self.assertTrue(
                {"extra_float_digits", "options"}.issubset(ignore_params),
                f"Pooler/{pooler_name} em {manifest_path.relative_to(ROOT)} deve ignorar extra_float_digits e options em ignore_startup_parameters (obtido: {ignore_params!r})",
            )
            pooler_pod_spec = pooler_spec.get("template", {}).get("spec", {})
            zone_spread = [
                c
                for c in pooler_pod_spec.get("topologySpreadConstraints", [])
                if isinstance(c, dict) and c.get("topologyKey") == "topology.kubernetes.io/zone"
            ]
            self.assertEqual(
                len(zone_spread),
                1,
                f"Pooler/{pooler_name} em {manifest_path.relative_to(ROOT)} deve declarar topologySpreadConstraints por zona",
            )
            self.assertEqual(zone_spread[0].get("maxSkew"), 1)
            self.assertEqual(
                zone_spread[0].get("whenUnsatisfiable"),
                "DoNotSchedule",
                f"Pooler/{pooler_name} em {manifest_path.relative_to(ROOT)} deve exigir whenUnsatisfiable=DoNotSchedule",
            )
            self.assertEqual(
                zone_spread[0].get("labelSelector", {}).get("matchLabels"),
                {"cnpg.io/poolerName": pooler_name},
                f"Pooler/{pooler_name} em {manifest_path.relative_to(ROOT)} deve espalhar pods pelo label cnpg.io/poolerName={pooler_name!r}",
            )
            pooler_pod_seccomp = (
                pooler_pod_spec.get("securityContext", {}).get("seccompProfile", {}).get("type")
            )
            pooler_containers = pooler_pod_spec.get("containers", [])
            self.assertGreater(
                len(pooler_containers),
                0,
                f"Pooler/{pooler_name} em {manifest_path.relative_to(ROOT)} deve declarar spec.template.spec.containers com pgbouncer endurecido",
            )
            pgbouncer_containers = [
                c for c in pooler_containers if isinstance(c, dict) and c.get("name") == "pgbouncer"
            ]
            self.assertEqual(
                len(pgbouncer_containers),
                1,
                f"Pooler/{pooler_name} em {manifest_path.relative_to(ROOT)} deve declarar container pgbouncer",
            )
            for container in pooler_containers:
                sc = container.get("securityContext", {})
                self.assertIs(
                    sc.get("runAsNonRoot"),
                    True,
                    f"Pooler/{pooler_name} container {container.get('name')!r} deve definir securityContext.runAsNonRoot: true",
                )
                self.assertIs(
                    sc.get("allowPrivilegeEscalation"),
                    False,
                    f"Pooler/{pooler_name} container {container.get('name')!r} deve definir securityContext.allowPrivilegeEscalation: false",
                )
                self.assertIs(
                    sc.get("readOnlyRootFilesystem"),
                    True,
                    f"Pooler/{pooler_name} container {container.get('name')!r} deve definir securityContext.readOnlyRootFilesystem: true",
                )
                drops = [str(c).upper() for c in sc.get("capabilities", {}).get("drop", [])]
                self.assertIn(
                    "ALL",
                    drops,
                    f"Pooler/{pooler_name} container {container.get('name')!r} deve descartar todas as capabilities (capabilities.drop: [ALL])",
                )
                effective_seccomp = sc.get("seccompProfile", {}).get("type") or pooler_pod_seccomp
                self.assertEqual(
                    effective_seccomp,
                    "RuntimeDefault",
                    f"Pooler/{pooler_name} container {container.get('name')!r} deve definir seccompProfile.type: RuntimeDefault",
                )
        return poolers_by_name

    def test_cnpg_rw_and_ro_poolers_hardened_contract(self):
        cloud_pg_ha = ROOT / "packaging/core/deploy/cloud/postgres-ha.yaml"
        for manifest_path, expected_ns in (
            (CNPG_MANIFESTS, "arkhe-system"),
            (cloud_pg_ha, "arkhe-verify-cloud"),
        ):
            self.assertTrue(
                manifest_path.is_file(),
                f"Manifesto CNPG ausente: {manifest_path.relative_to(ROOT)}",
            )
            self.assertNotIn(
                b"\r\n",
                manifest_path.read_bytes(),
                f"Manifesto CNPG contém CRLF: {manifest_path.relative_to(ROOT)}",
            )
            self._assert_cnpg_poolers_hardened(manifest_path, expected_ns, "arkhe-postgres")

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

        # 2. Cluster CNPG com imagem PG16 com extensão pgvector >= 0.8 pinada por @sha256: (proibindo pgvecto.rs),
        # archive_timeout 60s e PITR via barmanObjectStore (S3)
        pgvector_pg16_re = re.compile(
            r"^(?:.+pgvector.*:16(?:\.[0-9]+)?(?:[-._a-zA-Z0-9]+)?|.+:16(?:\.[0-9]+)?-pgvector(?:[-._a-zA-Z0-9]+)?|ghcr\.io/cloudnative-pg/postgresql:16\.[0-9]+)@sha256:[a-f0-9]{64}$"
        )
        pinned_digest_re = re.compile(r"@sha256:[a-f0-9]{64}$")
        cluster = by_kind["Cluster"]
        self.assertEqual(cluster.get("apiVersion"), "postgresql.cnpg.io/v1")
        cluster_spec = cluster.get("spec", {})
        self.assertGreaterEqual(cluster_spec.get("instances", 0), 2)
        cluster_image = str(cluster_spec.get("imageName", ""))
        self.assertNotIn(
            "pgvecto.rs",
            cluster_image,
            f"Cluster CNPG não pode usar imagem incompatível pgvecto.rs (obtido: {cluster_image!r})",
        )
        self.assertRegex(
            cluster_image,
            pgvector_pg16_re,
            f"Cluster CNPG deve usar imagem PG16 com pgvector pinada por @sha256: (obtido: {cluster_image!r})",
        )
        self.assertRegex(
            cluster_image,
            pinned_digest_re,
            f"Cluster CNPG deve pinar spec.imageName por digest @sha256:<64-hex> (obtido: {cluster_image!r})",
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
        for param_key, expected_val in (
            ("ssl", "on"),
            ("log_connections", "on"),
            ("log_disconnections", "on"),
            ("wal_level", "replica"),
        ):
            self.assertEqual(
                pg_params.get(param_key),
                expected_val,
                f"Cluster CNPG em cluster-and-pooler.yaml deve definir postgresql.parameters.{param_key}={expected_val!r}",
            )
        backup = cluster_spec.get("backup", {})
        self.assertTrue(backup.get("retentionPolicy"))
        barman = backup.get("barmanObjectStore", {})
        self.assertTrue(str(barman.get("destinationPath", "")).startswith("s3://"))
        self.assertIn("s3Credentials", barman)
        self.assertEqual(barman.get("wal", {}).get("compression"), "gzip")
        self.assertEqual(
            barman.get("wal", {}).get("encryption"),
            "AES256",
            "Cluster CNPG em cluster-and-pooler.yaml deve criptografar WAL com barmanObjectStore.wal.encryption=AES256",
        )
        self.assertEqual(
            barman.get("data", {}).get("encryption"),
            "AES256",
            "Cluster CNPG em cluster-and-pooler.yaml deve criptografar backups com barmanObjectStore.data.encryption=AES256",
        )

        # 3. ScheduledBackup vinculado ao Cluster via barmanObjectStore
        sched = by_kind["ScheduledBackup"]
        self.assertEqual(sched.get("apiVersion"), "postgresql.cnpg.io/v1")
        self.assertEqual(sched.get("spec", {}).get("method"), "barmanObjectStore")
        self.assertEqual(
            sched.get("spec", {}).get("cluster", {}).get("name"),
            cluster.get("metadata", {}).get("name"),
        )

        # 4. Poolers CNPG (rw e ro) com PgBouncer em poolMode: transaction e securityContext endurecido
        poolers_by_name = self._assert_cnpg_poolers_hardened(
            CNPG_MANIFESTS,
            "arkhe-system",
            cluster.get("metadata", {}).get("name"),
        )

        # 4b. Manifesto cloud packaging/core/deploy/cloud/postgres-ha.yaml endurecido (digest @sha256:,
        # podAntiAffinityType: required, topologySpreadConstraints zonal e securityContext nos poolers rw e ro)
        cloud_pg_ha = ROOT / "packaging/core/deploy/cloud/postgres-ha.yaml"
        self.assertTrue(
            cloud_pg_ha.is_file(), "packaging/core/deploy/cloud/postgres-ha.yaml ausente"
        )
        cloud_pg_docs = [
            doc
            for doc in yaml.safe_load_all(cloud_pg_ha.read_text(encoding="utf-8"))
            if isinstance(doc, dict)
        ]
        cloud_pg_by_kind = {doc.get("kind"): doc for doc in cloud_pg_docs}
        cloud_cluster_spec = cloud_pg_by_kind["Cluster"].get("spec", {})
        cloud_cluster_image = str(cloud_cluster_spec.get("imageName", ""))
        self.assertRegex(
            cloud_cluster_image,
            pinned_digest_re,
            f"postgres-ha.yaml Cluster deve pinar spec.imageName por digest @sha256:<64-hex> (obtido: {cloud_cluster_image!r})",
        )
        cloud_affinity = cloud_cluster_spec.get("affinity", {})
        self.assertIs(cloud_affinity.get("enablePodAntiAffinity"), True)
        self.assertEqual(cloud_affinity.get("topologyKey"), "topology.kubernetes.io/zone")
        self.assertEqual(
            cloud_affinity.get("podAntiAffinityType"),
            "required",
            "postgres-ha.yaml Cluster deve definir affinity.podAntiAffinityType: required",
        )
        self._assert_cnpg_poolers_hardened(
            cloud_pg_ha,
            "arkhe-verify-cloud",
            cloud_pg_by_kind["Cluster"].get("metadata", {}).get("name"),
        )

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
        values_cnpg_image = str(values["cnpg"].get("imageName", ""))
        self.assertNotIn(
            "pgvecto.rs",
            values_cnpg_image,
            f"values.yaml cnpg.imageName não pode usar pgvecto.rs (obtido: {values_cnpg_image!r})",
        )
        self.assertRegex(
            values_cnpg_image,
            pgvector_pg16_re,
            f"values.yaml cnpg.imageName deve usar imagem PG16 com pgvector pinada por @sha256: (obtido: {values_cnpg_image!r})",
        )
        self.assertRegex(
            values_cnpg_image,
            pinned_digest_re,
            f"values.yaml cnpg.imageName deve pinar digest @sha256:<64-hex> (obtido: {values_cnpg_image!r})",
        )
        self.assertEqual(
            values_cnpg_image,
            cluster_image,
            "values.yaml cnpg.imageName deve estar alinhado com cluster-and-pooler.yaml spec.imageName",
        )
        self.assertEqual(
            values["cnpg"].get("postgresql", {}).get("parameters", {}).get("archive_timeout"),
            "60s",
            "values.yaml cnpg.postgresql.parameters.archive_timeout deve ser '60s'",
        )
        self.assertEqual(values["cnpg"]["pooler"]["poolMode"], "transaction")

        # Validação negativa fail-closed no schema CNPG (rejeita imagem sem digest/pgvector, pgvecto.rs e archive_timeout != 60s)
        valid_cnpg_enabled = {
            **values["cnpg"],
            "enabled": True,
            "backup": {
                **values["cnpg"]["backup"],
                "destinationPath": "s3://arkhe-postgres-wal-pitr/aws",
            },
        }
        jsonschema.validate(instance=valid_cnpg_enabled, schema=cnpg_schema)
        for rejected_image in (
            "ghcr.io/cloudnative-pg/postgresql:16.4",
            "ghcr.io/tensorchord/cloudnative-pgvector:16.4-0.8.0",
            "ghcr.io/tensorchord/cloudnative-pgvecto.rs:16.4-v0.3.0@sha256:bd3abf7655156c2c3822f640a9c39fd2f3eaccc8e61947ef1bb1b21efb04fdb6",
        ):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(
                    instance={
                        **valid_cnpg_enabled,
                        "imageName": rejected_image,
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
        events_sources = _read_ask_events_sources(ROOT / "apps/arkhe-ask/src")
        main_src = ASK_MAIN_RS.read_text(encoding="utf-8")
        pgvector_src = ASK_PGVECTOR_RS.read_text(encoding="utf-8")
        self.assertIn("DEFAULT_PG_STATEMENT_CACHE_CAPACITY: usize = 0", events_sources)
        self.assertIn(".statement_cache_capacity(self.statement_cache_capacity)", events_sources)
        self.assertRegex(
            events_src,
            r"pub\s+use\s+crate::events_pool_config::(?:\{[^}]*\bDEFAULT_PG_STATEMENT_CACHE_CAPACITY\b[^}]*\}|DEFAULT_PG_STATEMENT_CACHE_CAPACITY)\s*;",
            "apps/arkhe-ask/src/events.rs deve re-exportar DEFAULT_PG_STATEMENT_CACHE_CAPACITY via pub use",
        )
        self.assertRegex(
            events_src,
            r"pub\s+use\s+crate::events_pool_config::(?:\{[^}]*\bDbPoolConfig\b[^}]*\}|DbPoolConfig)\s*;",
            "apps/arkhe-ask/src/events.rs deve re-exportar DbPoolConfig via pub use",
        )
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
            "integrations/arkhe-bugbounty/src/postgres.rs deve usar arkhe_sql::pool::PgPoolConfig (statement_cache_capacity=0)",
        )
        self.assertNotIn(
            "PgPoolOptions::new()",
            bugbounty_pg_src,
            "integrations/arkhe-bugbounty/src/postgres.rs não deve usar PgPoolOptions::new() direto; usar arkhe_sql::pool::PgPoolConfig",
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

        # 11. Espalhamento zonal estrito em produção (CNPG podAntiAffinityType: required + Pooler DoNotSchedule)
        cluster_affinity = cluster_spec.get("affinity", {})
        self.assertIs(
            cluster_affinity.get("enablePodAntiAffinity"),
            True,
            "Cluster CNPG em cluster-and-pooler.yaml deve habilitar affinity.enablePodAntiAffinity=true",
        )
        self.assertEqual(
            cluster_affinity.get("topologyKey"),
            "topology.kubernetes.io/zone",
            "Cluster CNPG em cluster-and-pooler.yaml deve usar topologyKey=topology.kubernetes.io/zone",
        )
        self.assertEqual(
            cluster_affinity.get("podAntiAffinityType"),
            "required",
            "Cluster CNPG em cluster-and-pooler.yaml deve exigir podAntiAffinityType=required",
        )

        for pooler_name in ("arkhe-postgres-pooler-rw", "arkhe-postgres-pooler-ro"):
            pooler_spread = (
                poolers_by_name[pooler_name]
                .get("spec", {})
                .get("template", {})
                .get("spec", {})
                .get("topologySpreadConstraints", [])
            )
            pooler_zone_spread = [
                c
                for c in pooler_spread
                if isinstance(c, dict) and c.get("topologyKey") == "topology.kubernetes.io/zone"
            ]
            self.assertEqual(
                len(pooler_zone_spread),
                1,
                f"Pooler/{pooler_name} CNPG em cluster-and-pooler.yaml deve declarar topologySpreadConstraints por zona",
            )
            self.assertEqual(pooler_zone_spread[0].get("maxSkew"), 1)
            self.assertEqual(
                pooler_zone_spread[0].get("whenUnsatisfiable"),
                "DoNotSchedule",
                f"Pooler/{pooler_name} CNPG em cluster-and-pooler.yaml deve exigir whenUnsatisfiable=DoNotSchedule",
            )
            self.assertEqual(
                pooler_zone_spread[0].get("labelSelector", {}).get("matchLabels"),
                {"cnpg.io/poolerName": pooler_name},
            )

        # 11b. Endurecimento equivalente em packaging/core/deploy/cloud/postgres-ha.yaml
        cloud_pg_ha = ROOT / "packaging/core/deploy/cloud/postgres-ha.yaml"
        self.assertTrue(
            cloud_pg_ha.is_file(), f"Manifesto ausente: {cloud_pg_ha.relative_to(ROOT)}"
        )
        cloud_pg_docs = [
            doc
            for doc in yaml.safe_load_all(cloud_pg_ha.read_text(encoding="utf-8"))
            if isinstance(doc, dict)
        ]
        cloud_pg_by_kind = {doc.get("kind"): doc for doc in cloud_pg_docs}
        cloud_cluster_spec = cloud_pg_by_kind["Cluster"].get("spec", {})
        cloud_cluster_image = str(cloud_cluster_spec.get("imageName", ""))
        self.assertRegex(
            cloud_cluster_image,
            pinned_digest_re,
            f"Cluster CNPG em postgres-ha.yaml deve pinar spec.imageName por @sha256: (obtido: {cloud_cluster_image!r})",
        )
        cloud_affinity = cloud_cluster_spec.get("affinity", {})
        self.assertIs(
            cloud_affinity.get("enablePodAntiAffinity"),
            True,
            "Cluster CNPG em postgres-ha.yaml deve habilitar affinity.enablePodAntiAffinity=true",
        )
        self.assertEqual(
            cloud_affinity.get("topologyKey"),
            "topology.kubernetes.io/zone",
            "Cluster CNPG em postgres-ha.yaml deve usar topologyKey=topology.kubernetes.io/zone",
        )
        self.assertEqual(
            cloud_affinity.get("podAntiAffinityType"),
            "required",
            "Cluster CNPG em postgres-ha.yaml deve exigir podAntiAffinityType=required",
        )
        self._assert_cnpg_poolers_hardened(
            cloud_pg_ha,
            "arkhe-verify-cloud",
            cloud_pg_by_kind["Cluster"].get("metadata", {}).get("name"),
        )

        # 12. Chart arkhe-service: DoNotSchedule em AWS/Azure e ScheduleAnyway no default/dev
        self.assertIn(
            "topologySpread",
            schema["properties"],
            "values.schema.json deve declarar o contrato topologySpread",
        )
        default_spread = values.get("topologySpread", {})
        self.assertEqual(
            default_spread.get("zone", {}).get("topologyKey"),
            "topology.kubernetes.io/zone",
        )
        self.assertEqual(
            default_spread.get("zone", {}).get("whenUnsatisfiable"),
            "ScheduleAnyway",
            "values.yaml (default/dev) deve manter topologySpread.zone.whenUnsatisfiable=ScheduleAnyway",
        )
        self.assertEqual(
            default_spread.get("hostname", {}).get("topologyKey"),
            "kubernetes.io/hostname",
        )
        self.assertEqual(
            default_spread.get("hostname", {}).get("whenUnsatisfiable"),
            "ScheduleAnyway",
            "values.yaml (default/dev) deve manter topologySpread.hostname.whenUnsatisfiable=ScheduleAnyway",
        )

        workload_tpl = ARKHE_SERVICE_WORKLOAD.read_text(encoding="utf-8")
        self.assertIn(
            ".Values.topologySpread",
            workload_tpl,
            "workload.yaml deve parametrizar topologySpreadConstraints via .Values.topologySpread",
        )
        self.assertLess(
            workload_tpl.index("topology.kubernetes.io/zone"),
            workload_tpl.index("kubernetes.io/hostname"),
            "Spread por topology.kubernetes.io/zone deve preceder kubernetes.io/hostname em workload.yaml",
        )

        # Validação negativa fail-closed para política inválida em topologySpread.zone.whenUnsatisfiable
        zone_when_schema = schema["properties"]["topologySpread"]["properties"]["zone"][
            "properties"
        ]["whenUnsatisfiable"]
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(instance="InvalidPolicy", schema=zone_when_schema)

        def _deep_merge(base: dict, override: dict) -> dict:
            merged = dict(base)
            for key, val in override.items():
                if isinstance(val, dict) and isinstance(merged.get(key), dict):
                    merged[key] = _deep_merge(merged[key], val)
                else:
                    merged[key] = val
            return merged

        for profile_path in (ARKHE_SERVICE_VALUES_AWS, ARKHE_SERVICE_VALUES_AZURE):
            profile_name = profile_path.name
            with self.subTest(profile=profile_name):
                profile_values = yaml.safe_load(profile_path.read_text(encoding="utf-8"))
                zone_cfg = profile_values.get("topologySpread", {}).get("zone", {})
                self.assertIs(zone_cfg.get("enabled"), True)
                self.assertEqual(zone_cfg.get("maxSkew"), 1)
                self.assertEqual(zone_cfg.get("topologyKey"), "topology.kubernetes.io/zone")
                self.assertEqual(
                    zone_cfg.get("whenUnsatisfiable"),
                    "DoNotSchedule",
                    f"{profile_name} deve exigir topologySpread.zone.whenUnsatisfiable=DoNotSchedule",
                )
                merged_profile = _deep_merge(values, profile_values)
                jsonschema.validate(instance=merged_profile, schema=schema)

                # Fail-closed: enfraquecer para ScheduleAnyway ou desabilitar zona em AWS/Azure deve falhar
                weakened_when = _deep_merge(
                    merged_profile,
                    {"topologySpread": {"zone": {"whenUnsatisfiable": "ScheduleAnyway"}}},
                )
                with self.assertRaises(jsonschema.ValidationError):
                    jsonschema.validate(instance=weakened_when, schema=schema)

                weakened_disabled = _deep_merge(
                    merged_profile,
                    {"topologySpread": {"zone": {"enabled": False}}},
                )
                with self.assertRaises(jsonschema.ValidationError):
                    jsonschema.validate(instance=weakened_disabled, schema=schema)

        # Default/local com ScheduleAnyway permanece aceito pelo schema (não bloqueia clusters single-AZ)
        local_with_admission = {
            **values,
            "admissionPolicy": yaml.safe_load(ARKHE_SERVICE_VALUES_AWS.read_text(encoding="utf-8"))[
                "admissionPolicy"
            ],
        }
        jsonschema.validate(instance=local_with_admission, schema=schema)

        # Validação real de renderização via helm template quando disponível
        helm = shutil.which("helm")
        if helm:
            chart_dir = ROOT / "ops/multicloud/charts/arkhe-service"
            base_sets = [
                "--set",
                "image.repository=example/arkhe",
                "--set",
                f"image.digest=sha256:{'a' * 64}",
                "--set",
                "configSecret=arkhe-runtime",
            ]
            for profile_path in (ARKHE_SERVICE_VALUES_AWS, ARKHE_SERVICE_VALUES_AZURE):
                res = subprocess.run(
                    [
                        helm,
                        "template",
                        "arkhe-ask",
                        str(chart_dir),
                        "-f",
                        str(profile_path),
                        *base_sets,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                rendered_docs = [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict)]
                deploy = next(d for d in rendered_docs if d.get("kind") == "Deployment")
                constraints = deploy["spec"]["template"]["spec"]["topologySpreadConstraints"]
                zone_entries = [
                    c for c in constraints if c.get("topologyKey") == "topology.kubernetes.io/zone"
                ]
                self.assertEqual(len(zone_entries), 1)
                self.assertEqual(zone_entries[0]["whenUnsatisfiable"], "DoNotSchedule")
                self.assertEqual(zone_entries[0]["maxSkew"], 1)

                # Fail-closed via helm template ao tentar enfraquecer para ScheduleAnyway em prod
                fail_res = subprocess.run(
                    [
                        helm,
                        "template",
                        "arkhe-ask",
                        str(chart_dir),
                        "-f",
                        str(profile_path),
                        *base_sets,
                        "--set",
                        "topologySpread.zone.whenUnsatisfiable=ScheduleAnyway",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(
                    fail_res.returncode,
                    0,
                    f"helm template aceitou indevidamente ScheduleAnyway em {profile_path.name}",
                )

            # Default/dev (cloud=local) mantém ScheduleAnyway
            dev_res = subprocess.run(
                [
                    helm,
                    "template",
                    "arkhe-ask",
                    str(chart_dir),
                    "-f",
                    str(ARKHE_SERVICE_VALUES_AWS),
                    *base_sets,
                    "--set",
                    "cloud=local",
                    "--set",
                    "topologySpread.zone.whenUnsatisfiable=ScheduleAnyway",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dev_res.returncode, 0, dev_res.stderr)
            dev_docs = [d for d in yaml.safe_load_all(dev_res.stdout) if isinstance(d, dict)]
            dev_deploy = next(d for d in dev_docs if d.get("kind") == "Deployment")
            dev_constraints = dev_deploy["spec"]["template"]["spec"]["topologySpreadConstraints"]
            dev_zone_entries = [
                c for c in dev_constraints if c.get("topologyKey") == "topology.kubernetes.io/zone"
            ]
            self.assertEqual(len(dev_zone_entries), 1)
            self.assertEqual(dev_zone_entries[0]["whenUnsatisfiable"], "ScheduleAnyway")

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

    def test_infracost_config_covers_dev_and_routing(self):
        # 1. Arquivo infracost.yml presente, sem CRLF e aderente ao contrato JSON Schema
        self.assertTrue(
            INFRACOST_CONFIG.is_file(),
            f"Configuração Infracost ausente: {INFRACOST_CONFIG.relative_to(ROOT)}",
        )
        raw_infracost = INFRACOST_CONFIG.read_bytes()
        self.assertNotIn(
            b"\r\n",
            raw_infracost,
            "ops/multicloud/infra/infracost.yml não pode conter terminadores CRLF",
        )
        cfg = yaml.safe_load(raw_infracost.decode("utf-8"))
        jsonschema.validate(instance=cfg, schema=INFRACOST_BUDGET_SCHEMA)

        # Validação negativa fail-closed no schema de orçamento
        with self.assertRaises(jsonschema.ValidationError):
            invalid_budget = json.loads(json.dumps(cfg))
            invalid_budget["projects"][0]["finops"]["monthly_budget_usd"] = 0
            jsonschema.validate(instance=invalid_budget, schema=INFRACOST_BUDGET_SCHEMA)
        with self.assertRaises(jsonschema.ValidationError):
            missing_limits = json.loads(json.dumps(cfg))
            del missing_limits["finops_limits"]
            jsonschema.validate(instance=missing_limits, schema=INFRACOST_BUDGET_SCHEMA)

        # 2. Cobertura exata de todos os roots Terraform em ops/multicloud/infra/environments/
        discovered_roots = sorted(
            p.name
            for p in INFRA_ENVIRONMENTS_DIR.iterdir()
            if p.is_dir() and (p / "main.tf").is_file()
        )
        self.assertTrue(
            {"dev", "routing"}.issubset(set(discovered_roots)),
            f"Roots Terraform esperados (dev, routing) ausentes: {discovered_roots}",
        )

        projects = cfg["projects"]
        declared_paths = [p["path"] for p in projects]
        declared_names = [p["name"] for p in projects]
        self.assertEqual(
            len(declared_paths),
            len(set(declared_paths)),
            f"Paths duplicados em infracost.yml: {declared_paths}",
        )
        self.assertEqual(
            len(declared_names),
            len(set(declared_names)),
            f"Nomes de projeto duplicados em infracost.yml: {declared_names}",
        )

        expected_paths = {f"environments/{env}" for env in discovered_roots}
        self.assertEqual(
            set(declared_paths),
            expected_paths,
            f"infracost.yml deve cobrir todos os roots Terraform ({expected_paths}); obtido: {set(declared_paths)}",
        )

        for proj in projects:
            env_dir = INFRACOST_CONFIG.parent / proj["path"]
            env_main_tf = env_dir / "main.tf"
            self.assertTrue(
                env_main_tf.is_file(),
                f"Root Terraform declarado em infracost.yml não existe: {proj['path']}",
            )
            _validate_infracost_project_required_vars(proj, env_main_tf.read_text(encoding="utf-8"))
            finops = proj["finops"]
            self.assertEqual(
                f"environments/{finops['environment']}",
                proj["path"],
                f"finops.environment ({finops['environment']}) deve corresponder ao path ({proj['path']})",
            )
            thresholds = finops["alert_thresholds_percent"]
            self.assertEqual(
                thresholds,
                sorted(thresholds),
                f"alert_thresholds_percent deve estar em ordem crescente para {proj['name']}",
            )

        # Validação negativa/adversarial fail-closed para paridade de variáveis obrigatórias
        dev_proj = next(p for p in projects if p["path"] == "environments/dev")
        dev_tf_text = DEV_ENV_TF.read_text(encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "azure_flow_logs_storage_account_id"):
            omitted_var_proj = json.loads(json.dumps(dev_proj))
            omitted_var_proj["terraform_vars"].pop("azure_flow_logs_storage_account_id", None)
            _validate_infracost_project_required_vars(omitted_var_proj, dev_tf_text)
        with self.assertRaisesRegex(ValueError, "placeholder"):
            placeholder_proj = json.loads(json.dumps(dev_proj))
            placeholder_proj["terraform_vars"]["azure_flow_logs_storage_account_id"] = (
                "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/"
                "placeholder-rg/providers/Microsoft.Storage/storageAccounts/arkhedevflowlogs01"
            )
            _validate_infracost_project_required_vars(placeholder_proj, dev_tf_text)
        with self.assertRaisesRegex(ValueError, "ARM Resource ID"):
            invalid_arm_proj = json.loads(json.dumps(dev_proj))
            invalid_arm_proj["terraform_vars"]["azure_flow_logs_storage_account_id"] = (
                "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/"
                "arkhe-dev-rg/providers/Microsoft.Storage/storageAccounts/INVALID-NAME!"
            )
            _validate_infracost_project_required_vars(invalid_arm_proj, dev_tf_text)

        # 3. Guardrails estáticos de FinOps contra módulos Terraform (EKS, AKS e retenções de storage)
        limits = cfg["finops_limits"]

        # 3a. EKS node pool (min_size <= desired_size <= max_size <= max_size_ceiling)
        eks_tf = AWS_EKS_TF.read_text(encoding="utf-8")
        eks_ng_match = re.search(
            r"eks_managed_node_groups\s*=\s*\{(?P<body>.*?)\n\s*\}",
            eks_tf,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            eks_ng_match, "Bloco eks_managed_node_groups ausente em aws-eks/main.tf"
        )
        eks_ng_body = eks_ng_match.group("body")
        eks_min = int(re.search(r"min_size\s*=\s*(\d+)", eks_ng_body).group(1))
        eks_max = int(re.search(r"max_size\s*=\s*(\d+)", eks_ng_body).group(1))
        eks_desired = int(re.search(r"desired_size\s*=\s*(\d+)", eks_ng_body).group(1))
        eks_floor = limits["eks_node_pool"]["min_size_floor"]
        eks_ceiling = limits["eks_node_pool"]["max_size_ceiling"]
        self.assertGreaterEqual(eks_min, eks_floor)
        self.assertLessEqual(eks_min, eks_desired)
        self.assertLessEqual(eks_desired, eks_max)
        self.assertLessEqual(
            eks_max,
            eks_ceiling,
            f"EKS max_size ({eks_max}) excede limite FinOps declarado ({eks_ceiling})",
        )

        # 3b. AKS default_node_pool (min_count <= node_count <= max_count <= max_count_ceiling)
        aks_tf = AZURE_AKS_TF.read_text(encoding="utf-8")
        aks_np_match = re.search(
            r"default_node_pool\s*\{(?P<body>.*?)\n\s*\}",
            aks_tf,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(aks_np_match, "Bloco default_node_pool ausente em azure-aks/main.tf")
        aks_np_body = aks_np_match.group("body")
        aks_min = int(re.search(r"min_count\s*=\s*(\d+)", aks_np_body).group(1))
        aks_max = int(re.search(r"max_count\s*=\s*(\d+)", aks_np_body).group(1))
        aks_desired = int(re.search(r"node_count\s*=\s*(\d+)", aks_np_body).group(1))
        aks_floor = limits["aks_node_pool"]["min_count_floor"]
        aks_ceiling = limits["aks_node_pool"]["max_count_ceiling"]
        self.assertGreaterEqual(aks_min, aks_floor)
        self.assertLessEqual(aks_min, aks_desired)
        self.assertLessEqual(aks_desired, aks_max)
        self.assertLessEqual(
            aks_max,
            aks_ceiling,
            f"AKS max_count ({aks_max}) excede limite FinOps declarado ({aks_ceiling})",
        )

        # 3c. Retenções de storage (evidence-storage e Flow Logs AWS/Azure)
        storage_limits = limits["storage_retention_days"]
        evidence_tf = EVIDENCE_STORAGE_TF.read_text(encoding="utf-8")
        retention_var_match = re.search(
            r'variable\s+"retention_days"\s*\{(?P<body>.*?)\n\}',
            evidence_tf,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            retention_var_match, 'Variável "retention_days" ausente em evidence-storage/main.tf'
        )
        retention_body = retention_var_match.group("body")
        evidence_default = int(re.search(r"default\s*=\s*(\d+)", retention_body).group(1))
        evidence_val_max = int(
            re.search(r"var\.retention_days\s*<=\s*(\d+)", retention_body).group(1)
        )
        self.assertGreaterEqual(evidence_default, 1)
        self.assertLessEqual(
            evidence_default,
            storage_limits["evidence_default_max_days"],
            f"retention_days padrão ({evidence_default}) excede teto FinOps ({storage_limits['evidence_default_max_days']})",
        )
        self.assertLessEqual(
            evidence_val_max,
            storage_limits["evidence_validation_max_days"],
            f"Teto de validação de retention_days ({evidence_val_max}) excede limite FinOps ({storage_limits['evidence_validation_max_days']})",
        )

        aws_flow_match = re.search(
            r'resource\s+"aws_cloudwatch_log_group"\s+"vpc_flow_logs"\s*\{(?P<body>.*?)\n\}',
            eks_tf,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            aws_flow_match,
            "Bloco aws_cloudwatch_log_group.vpc_flow_logs ausente em aws-eks/main.tf",
        )
        aws_flow_retention = int(
            re.search(r"retention_in_days\s*=\s*(\d+)", aws_flow_match.group("body")).group(1)
        )
        self.assertGreaterEqual(aws_flow_retention, 1)
        self.assertLessEqual(
            aws_flow_retention,
            storage_limits["flow_logs_max_days"],
            f"Retenção CloudWatch VPC Flow Logs ({aws_flow_retention}d) excede teto FinOps ({storage_limits['flow_logs_max_days']}d)",
        )

        azure_flow_retentions = [
            int(m.group(1))
            for m in re.finditer(
                r"retention_policy\s*\{[^}]*days\s*=\s*(\d+)",
                aks_tf,
                flags=re.DOTALL,
            )
        ]
        self.assertGreaterEqual(
            len(azure_flow_retentions),
            2,
            "Esperadas políticas de retenção de Flow Logs para workload_plane e data_plane em azure-aks/main.tf",
        )
        for days in azure_flow_retentions:
            self.assertGreaterEqual(days, 1)
            self.assertLessEqual(
                days,
                storage_limits["flow_logs_max_days"],
                f"Retenção Azure Network Watcher Flow Logs ({days}d) excede teto FinOps ({storage_limits['flow_logs_max_days']}d)",
            )

        # 4. Passo de checagem FinOps conectado ao workflow multicloud-validate.yml
        multicloud_wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "ops/multicloud/infra/infracost.yml",
            multicloud_wf,
            "multicloud-validate.yml deve verificar ops/multicloud/infra/infracost.yml",
        )
        self.assertIn(
            "test_infracost_config_covers_dev_and_routing",
            multicloud_wf,
            "multicloud-validate.yml deve executar test_infracost_config_covers_dev_and_routing",
        )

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

            cost_filter = re.search(
                r"cost_filter\s*\{(?P<body>.*?)\n\s*\}",
                aws_budget_body,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(
                cost_filter,
                f"aws_budgets_budget.monthly em {aws_mod} deve declarar bloco cost_filter",
            )
            cost_filter_body = cost_filter.group("body")
            self.assertRegex(cost_filter_body, r'name\s*=\s*"TagKeyValue"')
            self.assertRegex(
                cost_filter_body,
                r'format\(\s*"user:cost_center\$%s"\s*,\s*var\.cost_center\s*\)',
                f"cost_filter em {aws_mod} deve filtrar por user:cost_center",
            )
            self.assertRegex(
                cost_filter_body,
                r'format\(\s*"user:environment\$%s"\s*,\s*var\.environment\s*\)',
                f"cost_filter em {aws_mod} deve filtrar por user:environment",
            )
            self.assertRegex(
                cost_filter_body,
                rf'(?:format\(\s*"user:module\$%s"\s*,\s*"{re.escape(aws_mod)}"\s*\)|"user:module\${re.escape(aws_mod)}")',
                f"cost_filter em {aws_mod} deve isolar o orçamento por user:module${aws_mod}",
            )

        for azure_mod in ("azure-aks", "evidence-storage"):
            start_date_var = re.search(
                r'variable\s+"budget_start_date"\s*\{(?P<body>.*?)\n\}',
                module_texts[azure_mod],
                flags=re.DOTALL,
            )
            self.assertIsNotNone(
                start_date_var,
                f'Módulo {azure_mod} deve declarar variable "budget_start_date"',
            )
            self.assertIn(
                "^[0-9]{4}-[0-9]{2}-01T00:00:00Z$",
                start_date_var.group("body"),
                f"{azure_mod}.budget_start_date deve validar formato YYYY-MM-01T00:00:00Z",
            )
            self.assertRegex(
                module_texts[azure_mod],
                r'data\s+"azurerm_resource_group"\s+"this"\s*\{[^}]*name\s*=\s*var\.resource_group_name',
                f'Módulo {azure_mod} deve declarar data "azurerm_resource_group" "this"',
            )

            azure_budget = re.search(
                r'resource\s+"azurerm_consumption_budget_resource_group"\s+"monthly"\s*\{(?P<body>.*?)\n\}',
                module_texts[azure_mod],
                flags=re.DOTALL,
            )
            self.assertIsNotNone(
                azure_budget,
                f'Módulo {azure_mod} deve declarar resource "azurerm_consumption_budget_resource_group" "monthly"',
            )
            azure_budget_body = azure_budget.group("body")
            self.assertRegex(
                azure_budget_body,
                r"resource_group_id\s*=\s*data\.azurerm_resource_group\.this\.id",
            )
            self.assertRegex(azure_budget_body, r"amount\s*=\s*var\.monthly_budget_usd")
            self.assertRegex(azure_budget_body, r'time_grain\s*=\s*"Monthly"')
            self.assertRegex(azure_budget_body, r"start_date\s*=\s*var\.budget_start_date")
            self.assertIn("var.budget_alert_thresholds_pct", azure_budget_body)
            self.assertIn(
                "azurerm_consumption_budget_resource_group.monthly.id",
                module_texts[azure_mod],
            )
            azure_filter = re.search(
                r"filter\s*\{(?P<body>.*?)\n\s{2}\}",
                azure_budget_body,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(
                azure_filter,
                f"azurerm_consumption_budget_resource_group.monthly em {azure_mod} deve declarar bloco filter",
            )
            azure_filter_body = azure_filter.group("body")
            self.assertRegex(
                azure_filter_body,
                r'tag\s*\{\s*name\s*=\s*"cost_center"\s*values\s*=\s*\[var\.cost_center\]\s*\}',
                f"filter em {azure_mod} deve filtrar por tag cost_center",
            )
            self.assertRegex(
                azure_filter_body,
                r'tag\s*\{\s*name\s*=\s*"environment"\s*values\s*=\s*\[var\.environment\]\s*\}',
                f"filter em {azure_mod} deve filtrar por tag environment",
            )
            self.assertRegex(
                azure_filter_body,
                rf'tag\s*\{{\s*name\s*=\s*"module"\s*values\s*=\s*\["{re.escape(azure_mod)}"\]\s*\}}',
                f'filter em {azure_mod} deve isolar o orçamento com tag {{ name = "module" values = ["{azure_mod}"] }}',
            )

        evidence_output = re.search(
            r'output\s+"finops_budget"\s*\{(?P<body>.*?)\n\}',
            module_texts["evidence-storage"],
            flags=re.DOTALL,
        )
        self.assertIsNotNone(evidence_output)
        evidence_output_body = evidence_output.group("body")
        self.assertRegex(
            evidence_output_body,
            r"budget_resource_id\s*=\s*aws_budgets_budget\.monthly\.id",
            'output "finops_budget" em evidence-storage deve preservar budget_resource_id para retrocompatibilidade',
        )
        self.assertRegex(
            evidence_output_body,
            r"aws_budget_resource_id\s*=\s*aws_budgets_budget\.monthly\.id",
            'output "finops_budget" em evidence-storage deve expor aws_budget_resource_id',
        )
        self.assertRegex(
            evidence_output_body,
            r"azure_budget_resource_id\s*=\s*azurerm_consumption_budget_resource_group\.monthly\.id",
            'output "finops_budget" em evidence-storage deve expor azure_budget_resource_id',
        )

        # 3b. Propagação de tags = local.finops_tags em recursos de rede/auditoria e política OPA
        expected_tagged_resources = {
            "aws-eks": (
                ("aws_security_group", "workload_plane"),
                ("aws_security_group", "data_plane"),
                ("aws_cloudwatch_log_group", "vpc_flow_logs"),
                ("aws_iam_role", "vpc_flow_logs"),
                ("aws_flow_log", "this"),
                ("aws_budgets_budget", "monthly"),
            ),
            "azure-aks": (
                ("azurerm_kubernetes_cluster", "this"),
                ("azurerm_network_security_group", "workload_plane"),
                ("azurerm_network_security_group", "data_plane"),
                ("azurerm_network_watcher_flow_log", "workload_plane"),
                ("azurerm_network_watcher_flow_log", "data_plane"),
            ),
        }
        for mod_name, resources in expected_tagged_resources.items():
            tf_text = module_texts[mod_name]
            for rtype, rname in resources:
                res_match = re.search(
                    rf'resource\s+"{re.escape(rtype)}"\s+"{re.escape(rname)}"\s*\{{(?P<body>.*?)\n\}}',
                    tf_text,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(
                    res_match,
                    f"Recurso {rtype}.{rname} ausente em {mod_name}/main.tf",
                )
                self.assertRegex(
                    res_match.group("body"),
                    r"\btags\s*=\s*local\.finops_tags\b",
                    f"{rtype}.{rname} em {mod_name}/main.tf deve propagar tags = local.finops_tags",
                )

        tf_rego = TERRAFORM_REGO.read_text(encoding="utf-8")
        tagged_types_match = re.search(
            r"finops_tagged_resource_types\s*:=\s*\{(?P<body>.*?)\}",
            tf_rego,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            tagged_types_match,
            "terraform.rego deve declarar conjunto finops_tagged_resource_types",
        )
        tagged_types_body = tagged_types_match.group("body")
        for required_rtype in (
            "aws_s3_bucket",
            "azurerm_storage_account",
            "azurerm_kubernetes_cluster",
            "aws_budgets_budget",
            "aws_flow_log",
            "aws_security_group",
            "aws_cloudwatch_log_group",
            "aws_iam_role",
            "azurerm_network_security_group",
            "azurerm_network_watcher_flow_log",
        ):
            self.assertIn(
                f'"{required_rtype}"',
                tagged_types_body,
                f"terraform.rego finops_tagged_resource_types deve auditar {required_rtype}",
            )

        locals_finops_match = re.search(
            r"locals_has_finops_tags\s+if\s*\{(?P<body>.*?)\}",
            tf_rego,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            locals_finops_match,
            "terraform.rego deve declarar regra locals_has_finops_tags",
        )
        locals_finops_body = locals_finops_match.group("body")
        for required_key in ("cost_center", "environment", "module"):
            self.assertIn(
                f'"{required_key}"',
                locals_finops_body,
                f"terraform.rego locals_has_finops_tags deve exigir chave {required_key}",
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

    def test_envoy_resilience_circuit_breakers_and_retries(self):
        expected_clusters = ("arkhe_runtime_cluster", "arkhe_mcp_cluster", "otel_collector")
        expected_retry_routes = ("/mcp", "/")

        for envoy_path in (ENVOY_CONFIG, ENVOY_MTLS_CONFIG):
            rel = str(envoy_path.relative_to(ROOT))
            with self.subTest(envoy=rel):
                raw = envoy_path.read_bytes()
                self.assertNotIn(b"\r\n", raw, f"{rel} não deve conter CRLF")
                config = yaml.safe_load(raw.decode("utf-8"))
                static_resources = config["static_resources"]

                clusters_by_name = {c["name"]: c for c in static_resources["clusters"]}
                for cluster_name in expected_clusters:
                    self.assertIn(
                        cluster_name, clusters_by_name, f"{rel} sem cluster {cluster_name}"
                    )
                    cluster = clusters_by_name[cluster_name]
                    self.assertEqual(
                        cluster.get("connect_timeout"),
                        "2s",
                        f"{rel}:{cluster_name} deve declarar connect_timeout: 2s",
                    )

                    thresholds = cluster.get("circuit_breakers", {}).get("thresholds", [])
                    self.assertIsInstance(
                        thresholds,
                        list,
                        f"{rel}:{cluster_name} deve declarar circuit_breakers.thresholds",
                    )
                    default_thresholds = [
                        t for t in thresholds if t.get("priority", "DEFAULT") == "DEFAULT"
                    ]
                    self.assertEqual(
                        len(default_thresholds),
                        1,
                        f"{rel}:{cluster_name} deve declarar exatamente 1 threshold DEFAULT em circuit_breakers",
                    )
                    cb = default_thresholds[0]
                    self.assertEqual(cb.get("max_connections"), 256)
                    self.assertEqual(cb.get("max_pending_requests"), 128)
                    self.assertEqual(cb.get("max_requests"), 512)
                    self.assertEqual(cb.get("max_retries"), 3)

                    outlier = cluster.get("outlier_detection")
                    self.assertIsInstance(
                        outlier,
                        dict,
                        f"{rel}:{cluster_name} deve declarar outlier_detection",
                    )
                    self.assertEqual(outlier.get("consecutive_5xx"), 5)
                    self.assertEqual(outlier.get("interval"), "10s")
                    self.assertEqual(outlier.get("base_ejection_time"), "30s")
                    self.assertEqual(outlier.get("max_ejection_percent"), 50)

                routes_by_prefix: dict[str, dict] = {}
                for listener in static_resources["listeners"]:
                    for chain in listener.get("filter_chains", []):
                        for flt in chain.get("filters", []):
                            typed = flt.get("typed_config", {})
                            for vhost in typed.get("route_config", {}).get("virtual_hosts", []):
                                for route in vhost.get("routes", []):
                                    prefix = route.get("match", {}).get("prefix")
                                    if prefix:
                                        routes_by_prefix[prefix] = route

                for prefix in expected_retry_routes:
                    self.assertIn(prefix, routes_by_prefix, f"{rel} sem rota {prefix}")
                    retry_policy = routes_by_prefix[prefix].get("route", {}).get("retry_policy")
                    self.assertIsInstance(
                        retry_policy,
                        dict,
                        f"{rel} rota {prefix} deve declarar retry_policy segura",
                    )
                    self.assertEqual(
                        retry_policy.get("retry_on"),
                        "connect-failure,refused-stream,reset",
                    )
                    self.assertEqual(retry_policy.get("num_retries"), 2)
                    self.assertEqual(retry_policy.get("per_try_timeout"), "5s")

    def test_global_lb_enforces_dnssec_by_default(self):
        for tf_path in (GLOBAL_LB_TF, ROUTING_ENV_TF):
            self.assertTrue(tf_path.is_file(), f"Arquivo Terraform ausente: {tf_path}")
            self.assertNotIn(
                b"\r\n",
                tf_path.read_bytes(),
                f"{tf_path.relative_to(ROOT)} não pode conter CRLF",
            )

        global_lb = GLOBAL_LB_TF.read_text(encoding="utf-8")
        routing_env = ROUTING_ENV_TF.read_text(encoding="utf-8")

        for tf_name, tf_text in (
            ("modules/global-lb/main.tf", global_lb),
            ("environments/routing/main.tf", routing_env),
        ):
            dnssec_var = re.search(
                r'variable\s+"enable_dnssec"\s*\{(?P<body>.*?)\n\}',
                tf_text,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(dnssec_var, f'Variável "enable_dnssec" não declarada em {tf_name}')
            self.assertRegex(
                dnssec_var.group("body"),
                r"\btype\s*=\s*bool\b",
                f"enable_dnssec deve ter type = bool em {tf_name}",
            )
            self.assertRegex(
                dnssec_var.group("body"),
                r"\bdefault\s*=\s*true\b",
                f"enable_dnssec deve ter default = true em {tf_name}",
            )

        dnssec_res = re.search(
            r'resource\s+"cloudflare_zone_dnssec"\s+"this"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            dnssec_res,
            'Módulo global-lb deve declarar resource "cloudflare_zone_dnssec" "this"',
        )
        dnssec_res_body = dnssec_res.group("body")
        self.assertRegex(
            dnssec_res_body,
            r"count\s*=\s*var\.enable_dnssec\s*\?\s*1\s*:\s*0",
            "cloudflare_zone_dnssec.this deve usar count = var.enable_dnssec ? 1 : 0",
        )
        self.assertRegex(
            dnssec_res_body,
            r"zone_id\s*=\s*var\.zone_id\b",
            "cloudflare_zone_dnssec.this deve apontar para var.zone_id",
        )

        self.assertRegex(
            routing_env,
            r"enable_dnssec\s*=\s*var\.enable_dnssec\b",
            "environments/routing/main.tf deve propagar enable_dnssec = var.enable_dnssec para module.routing",
        )

        global_output = re.search(
            r'output\s+"dnssec_enabled"\s*\{(?P<body>.*?)\n\}',
            global_lb,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            global_output,
            'modules/global-lb/main.tf deve expor output "dnssec_enabled"',
        )
        self.assertIn("var.enable_dnssec", global_output.group("body"))

        routing_output = re.search(
            r'output\s+"dnssec_enabled"\s*\{(?P<body>.*?)\n\}',
            routing_env,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(
            routing_output,
            'environments/routing/main.tf deve expor output "dnssec_enabled"',
        )
        self.assertRegex(
            routing_output.group("body"),
            r"value\s*=\s*module\.routing\.dnssec_enabled\b",
            'output "dnssec_enabled" em environments/routing/main.tf deve referenciar module.routing.dnssec_enabled',
        )

    def test_policy_as_code_rego_rules_and_ci_wiring(self):
        # 1. Políticas OPA/Rego presentes, sem CRLF e com pacotes distintos
        for policy_path, expected_pkg in (
            (TERRAFORM_REGO, "package terraform"),
            (KUBERNETES_REGO, "package kubernetes"),
        ):
            self.assertTrue(
                policy_path.is_file(),
                f"Política OPA/Rego ausente: {policy_path.relative_to(ROOT)}",
            )
            raw_policy = policy_path.read_bytes()
            self.assertNotIn(
                b"\r\n",
                raw_policy,
                f"Política OPA/Rego contém CRLF: {policy_path.relative_to(ROOT)}",
            )
            policy_text = raw_policy.decode("utf-8")
            self.assertIn(
                expected_pkg,
                policy_text,
                f"{policy_path.relative_to(ROOT)} deve declarar {expected_pkg}",
            )
            self.assertRegex(
                policy_text,
                r"\bdeny\s+contains\s+\w+\s+if\s*\{",
                f"{policy_path.relative_to(ROOT)} deve declarar regras explícitas 'deny contains ... if'",
            )

        tf_rego = TERRAFORM_REGO.read_text(encoding="utf-8")
        for required_tf_token in (
            "object_lock_enabled",
            "aws_s3_bucket_server_side_encryption_configuration",
            "aws_s3_bucket_object_lock_configuration",
            "azurerm_storage_container_immutability_policy",
            "min_tls_version",
            "0.0.0.0/0",
            "aws_security_group",
            "azurerm_network_security_group",
            "cost_center",
            "environment",
        ):
            self.assertIn(
                required_tf_token,
                tf_rego,
                f"ops/multicloud/policies/terraform.rego deve validar {required_tf_token}",
            )

        k8s_rego = KUBERNETES_REGO.read_text(encoding="utf-8")
        for required_k8s_token in (
            "RayCluster",
            "headGroupSpec",
            "workerGroupSpecs",
            "postgresql.cnpg.io/",
            "Cluster",
            "imageName",
            "barmanObjectStore",
            "destinationPath",
            "s3://",
            "AES256",
            "aws:kms",
            "Pooler",
            "runAsNonRoot",
            "readOnlyRootFilesystem",
            "allowPrivilegeEscalation",
            "capabilities",
            "seccompProfile",
            "RuntimeDefault",
            "Localhost",
            "@sha256:",
            "emptyDir",
            "sizeLimit",
            "terminationGracePeriodSeconds",
            "lifecycle",
            "preStop",
            "HorizontalPodAutoscaler",
            "scaleDown",
            "stabilizationWindowSeconds",
        ):
            self.assertIn(
                required_k8s_token,
                k8s_rego,
                f"ops/multicloud/policies/kubernetes.rego deve validar {required_k8s_token}",
            )
        self.assertRegex(
            k8s_rego,
            r"deny\s+contains\s+\w+\s+if\s*\{[^}]*seccomp",
            "ops/multicloud/policies/kubernetes.rego deve declarar regra 'deny' fail-closed para seccompProfile",
        )
        self.assertRegex(
            k8s_rego,
            r"deny\s+contains\s+\w+\s+if\s*\{[^}]*terminationGracePeriodSeconds",
            "ops/multicloud/policies/kubernetes.rego deve declarar regra 'deny' fail-closed para terminationGracePeriodSeconds",
        )
        self.assertRegex(
            k8s_rego,
            r"deny\s+contains\s+\w+\s+if\s*\{[^}]*preStop",
            "ops/multicloud/policies/kubernetes.rego deve declarar regra 'deny' fail-closed para lifecycle.preStop",
        )
        self.assertRegex(
            k8s_rego,
            re.compile(
                r"deny\s+contains\s+\w+\s+if\s*\{.*?\n\tis_hpa\n\tnot\s+hpa_has_valid_scaledown_stabilization\(.*?\n\}",
                re.DOTALL,
            ),
            "ops/multicloud/policies/kubernetes.rego deve declarar regra 'deny' fail-closed para HorizontalPodAutoscaler sem stabilizationWindowSeconds >= 60",
        )
        self.assertRegex(
            k8s_rego,
            re.compile(
                r"deny\s+contains\s+\w+\s+if\s*\{.*?\n\tnot\s+cnpg_s3_wal_encrypted\(barman\).*?wal\.encryption.*?\n\}",
                re.DOTALL,
            ),
            "ops/multicloud/policies/kubernetes.rego deve declarar regra 'deny' fail-closed para barmanObjectStore.wal.encryption em S3",
        )
        self.assertRegex(
            k8s_rego,
            re.compile(
                r"deny\s+contains\s+\w+\s+if\s*\{.*?\n\tnot\s+cnpg_s3_data_encrypted\(barman\).*?data\.encryption.*?\n\}",
                re.DOTALL,
            ),
            "ops/multicloud/policies/kubernetes.rego deve declarar regra 'deny' fail-closed para barmanObjectStore.data.encryption em S3",
        )

        # 1b. Contrato emptyDir.sizeLimit no template workload.yaml e schema de arkhe-service
        workload_tpl = (
            ROOT / "ops/multicloud/charts/arkhe-service/templates/workload.yaml"
        ).read_text(encoding="utf-8")
        self.assertNotIn(
            "emptyDir: {}",
            workload_tpl,
            "arkhe-service/templates/workload.yaml não pode declarar emptyDir: {} sem sizeLimit",
        )
        self.assertIn(
            "sizeLimit:",
            workload_tpl,
            "arkhe-service/templates/workload.yaml deve configurar emptyDir.sizeLimit",
        )
        arkhe_service_values = yaml.safe_load(
            (ROOT / "ops/multicloud/charts/arkhe-service/values.yaml").read_text(encoding="utf-8")
        )
        arkhe_service_schema = json.loads(ARKHE_SERVICE_SCHEMA.read_text(encoding="utf-8"))
        self.assertIn("tmpSizeLimit", arkhe_service_values)
        self.assertIn("sharedRunSizeLimit", arkhe_service_values["healthSidecar"])
        self.assertIn("tmpSizeLimit", arkhe_service_schema["properties"])
        self.assertIn("healthSidecar", arkhe_service_schema["properties"])
        jsonschema.validate(
            instance=arkhe_service_values["tmpSizeLimit"],
            schema=arkhe_service_schema["properties"]["tmpSizeLimit"],
        )
        jsonschema.validate(
            instance=arkhe_service_values["healthSidecar"],
            schema=arkhe_service_schema["properties"]["healthSidecar"],
        )
        for bad_limit in ("", "0", "0Mi", "-1Gi", "invalid"):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(
                    instance=bad_limit,
                    schema=arkhe_service_schema["properties"]["tmpSizeLimit"],
                )
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(
                    instance=bad_limit,
                    schema=arkhe_service_schema["properties"]["healthSidecar"]["properties"][
                        "sharedRunSizeLimit"
                    ],
                )

        # 1c. Contrato de drenagem graciosa (lifecycle.terminationGracePeriodSeconds + lifecycle.preStopSleepSeconds) em arkhe-service
        self.assertIn(
            "terminationGracePeriodSeconds:",
            workload_tpl,
            "arkhe-service/templates/workload.yaml deve configurar terminationGracePeriodSeconds",
        )
        self.assertIn(
            "preStopSleepSeconds",
            workload_tpl,
            "arkhe-service/templates/workload.yaml deve configurar lifecycle.preStop.sleep no container de serviço",
        )
        self.assertIn("lifecycle", arkhe_service_values)
        self.assertIn("lifecycle", arkhe_service_schema["properties"])
        lifecycle_values = arkhe_service_values["lifecycle"]
        lifecycle_schema = arkhe_service_schema["properties"]["lifecycle"]
        self.assertIn("terminationGracePeriodSeconds", lifecycle_values)
        self.assertIn("preStopSleepSeconds", lifecycle_values)
        self.assertIn("terminationGracePeriodSeconds", lifecycle_schema["properties"])
        self.assertIn("preStopSleepSeconds", lifecycle_schema["properties"])
        jsonschema.validate(
            instance=lifecycle_values,
            schema=lifecycle_schema,
        )
        self.assertLess(
            lifecycle_values["preStopSleepSeconds"],
            lifecycle_values["terminationGracePeriodSeconds"],
            "lifecycle.preStopSleepSeconds em values.yaml deve ser menor que lifecycle.terminationGracePeriodSeconds",
        )
        for bad_grace in (0, 14, -5, "30"):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(
                    instance=bad_grace,
                    schema=lifecycle_schema["properties"]["terminationGracePeriodSeconds"],
                )
        for bad_prestop in (0, -1, "5"):
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(
                    instance=bad_prestop,
                    schema=lifecycle_schema["properties"]["preStopSleepSeconds"],
                )

        # 2. Wiring fail-closed no workflow multicloud-validate.yml
        multicloud_wf = MULTICLOUD_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "conftest test",
            multicloud_wf,
            "multicloud-validate.yml deve executar 'conftest test' em modo fail-closed",
        )
        self.assertIn(
            "ops/multicloud/policies",
            multicloud_wf,
            "multicloud-validate.yml deve apontar para ops/multicloud/policies",
        )
        self.assertIn(
            "--namespace terraform",
            multicloud_wf,
            "multicloud-validate.yml deve validar módulos/ambientes Terraform com --namespace terraform",
        )
        self.assertIn(
            "--namespace kubernetes",
            multicloud_wf,
            "multicloud-validate.yml deve validar templates Helm renderizados com --namespace kubernetes",
        )
        k8s_conftest_match = re.search(
            r"conftest test -p ops/multicloud/policies --namespace kubernetes(?P<args>(?:[^\n]*\\\n)*[^\n]*)",
            multicloud_wf,
        )
        self.assertIsNotNone(
            k8s_conftest_match,
            "multicloud-validate.yml deve declarar comando 'conftest test -p ops/multicloud/policies --namespace kubernetes'",
        )
        k8s_conftest_args = k8s_conftest_match.group("args")
        for required_k8s_target in (
            "/tmp/arkhe-ray-cpu.yaml",
            "/tmp/arkhe-ray-gpu.yaml",
            "ops/multicloud/gitops/cnpg/cluster-and-pooler.yaml",
            "packaging/core/deploy/cloud/deployment.yaml",
            "packaging/core/deploy/cloud/nats-jetstream.yaml",
            "packaging/core/deploy/cloud/postgres-ha.yaml",
        ):
            self.assertIn(
                required_k8s_target,
                k8s_conftest_args,
                f"multicloud-validate.yml deve incluir {required_k8s_target} no comando 'conftest test --namespace kubernetes'",
            )
        self.assertIn(
            "sha256sum -c",
            multicloud_wf,
            "multicloud-validate.yml deve verificar o digest SHA-256 da instalação do Conftest",
        )
        for line in multicloud_wf.splitlines():
            if "conftest test" in line:
                self.assertNotIn(
                    "|| true",
                    line,
                    "Execução de 'conftest test' no CI não pode mascarar falhas com '|| true'",
                )

        # 3. Execução real de conftest test quando o binário estiver disponível localmente
        conftest_bin = shutil.which("conftest")
        if not conftest_bin:
            return

        tf_targets = sorted(
            [
                str(p)
                for p in (
                    *INFRA_MODULES_DIR.glob("*/main.tf"),
                    *INFRA_ENVIRONMENTS_DIR.glob("*/main.tf"),
                )
            ]
        )
        self.assertGreater(
            len(tf_targets), 0, "Nenhum arquivo main.tf encontrado em ops/multicloud/infra"
        )
        tf_res = subprocess.run(
            [
                conftest_bin,
                "test",
                "-p",
                str(MULTICLOUD_POLICIES_DIR),
                "--namespace",
                "terraform",
                *tf_targets,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            tf_res.returncode,
            0,
            f"conftest test (terraform) falhou nos módulos válidos:\n{tf_res.stdout}\n{tf_res.stderr}",
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)

            # Caso positivo Kubernetes (Deployment conforme)
            valid_k8s = tmp_path / "valid-deployment.yaml"
            valid_k8s.write_text(
                "\n".join(
                    [
                        "apiVersion: apps/v1",
                        "kind: Deployment",
                        "metadata:",
                        "  name: arkhe-ask",
                        "spec:",
                        "  template:",
                        "    spec:",
                        "      terminationGracePeriodSeconds: 30",
                        "      securityContext:",
                        "        runAsNonRoot: true",
                        "        seccompProfile:",
                        "          type: RuntimeDefault",
                        "      containers:",
                        "        - name: service",
                        "          image: ghcr.io/rafael-arkhe/arkhe-ask@sha256:" + "a" * 64,
                        "          lifecycle:",
                        "            preStop:",
                        "              sleep:",
                        "                seconds: 5",
                        "          securityContext:",
                        "            allowPrivilegeEscalation: false",
                        "            readOnlyRootFilesystem: true",
                        "            capabilities:",
                        "              drop:",
                        "                - ALL",
                        "      volumes:",
                        "        - name: tmp",
                        "          emptyDir:",
                        "            sizeLimit: 128Mi",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            k8s_ok = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(valid_k8s),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                k8s_ok.returncode,
                0,
                f"conftest test (kubernetes) rejeitou Deployment conforme:\n{k8s_ok.stdout}\n{k8s_ok.stderr}",
            )

            # Caso positivo Kubernetes (Rollout conforme com drenagem graciosa)
            valid_rollout = tmp_path / "valid-rollout.yaml"
            valid_rollout.write_text(
                "\n".join(
                    [
                        "apiVersion: argoproj.io/v1alpha1",
                        "kind: Rollout",
                        "metadata:",
                        "  name: arkhe-ask-rollout",
                        "spec:",
                        "  template:",
                        "    spec:",
                        "      terminationGracePeriodSeconds: 30",
                        "      securityContext:",
                        "        runAsNonRoot: true",
                        "        seccompProfile:",
                        "          type: RuntimeDefault",
                        "      containers:",
                        "        - name: service",
                        "          image: ghcr.io/rafael-arkhe/arkhe-ask@sha256:" + "a" * 64,
                        "          lifecycle:",
                        "            preStop:",
                        "              sleep:",
                        "                seconds: 5",
                        "          securityContext:",
                        "            allowPrivilegeEscalation: false",
                        "            readOnlyRootFilesystem: true",
                        "            capabilities:",
                        "              drop:",
                        "                - ALL",
                        "      volumes:",
                        "        - name: tmp",
                        "          emptyDir:",
                        "            sizeLimit: 128Mi",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            rollout_ok = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(valid_rollout),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                rollout_ok.returncode,
                0,
                f"conftest test (kubernetes) rejeitou Rollout conforme:\n{rollout_ok.stdout}\n{rollout_ok.stderr}",
            )

            # Caso negativo OPA (regra 8): Deployment sem terminationGracePeriodSeconds e sem lifecycle.preStop
            bad_drain_deploy = tmp_path / "bad-drain-deployment.yaml"
            bad_drain_deploy.write_text(
                "\n".join(
                    [
                        "apiVersion: apps/v1",
                        "kind: Deployment",
                        "metadata:",
                        "  name: arkhe-no-drain",
                        "spec:",
                        "  template:",
                        "    spec:",
                        "      securityContext:",
                        "        runAsNonRoot: true",
                        "        seccompProfile:",
                        "          type: RuntimeDefault",
                        "      containers:",
                        "        - name: service",
                        "          image: ghcr.io/rafael-arkhe/arkhe-ask@sha256:" + "a" * 64,
                        "          securityContext:",
                        "            allowPrivilegeEscalation: false",
                        "            readOnlyRootFilesystem: true",
                        "            capabilities:",
                        "              drop:",
                        "                - ALL",
                        "      volumes:",
                        "        - name: tmp",
                        "          emptyDir:",
                        "            sizeLimit: 128Mi",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            k8s_bad_drain = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(bad_drain_deploy),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                k8s_bad_drain.returncode,
                0,
                "conftest test (kubernetes) deve rejeitar Deployment sem terminationGracePeriodSeconds e lifecycle.preStop",
            )
            bad_drain_out = k8s_bad_drain.stdout + k8s_bad_drain.stderr
            self.assertIn(
                "terminationGracePeriodSeconds",
                bad_drain_out,
                f"conftest deve reportar violação de terminationGracePeriodSeconds:\n{bad_drain_out}",
            )
            self.assertIn(
                "preStop",
                bad_drain_out,
                f"conftest deve reportar violação de lifecycle.preStop:\n{bad_drain_out}",
            )

            # Caso negativo OPA (regra 8): Rollout com terminationGracePeriodSeconds < 15 e preStop vazio
            bad_drain_rollout = tmp_path / "bad-drain-rollout.yaml"
            bad_drain_rollout.write_text(
                "\n".join(
                    [
                        "apiVersion: argoproj.io/v1alpha1",
                        "kind: Rollout",
                        "metadata:",
                        "  name: arkhe-rollout-bad-drain",
                        "spec:",
                        "  template:",
                        "    spec:",
                        "      terminationGracePeriodSeconds: 10",
                        "      securityContext:",
                        "        runAsNonRoot: true",
                        "        seccompProfile:",
                        "          type: RuntimeDefault",
                        "      containers:",
                        "        - name: service",
                        "          image: ghcr.io/rafael-arkhe/arkhe-ask@sha256:" + "a" * 64,
                        "          lifecycle:",
                        "            preStop: {}",
                        "          securityContext:",
                        "            allowPrivilegeEscalation: false",
                        "            readOnlyRootFilesystem: true",
                        "            capabilities:",
                        "              drop:",
                        "                - ALL",
                        "      volumes:",
                        "        - name: tmp",
                        "          emptyDir:",
                        "            sizeLimit: 128Mi",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            rollout_bad_drain = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(bad_drain_rollout),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                rollout_bad_drain.returncode,
                0,
                "conftest test (kubernetes) deve rejeitar Rollout com terminationGracePeriodSeconds < 15 e preStop vazio",
            )
            rollout_bad_out = rollout_bad_drain.stdout + rollout_bad_drain.stderr
            self.assertIn(
                "terminationGracePeriodSeconds",
                rollout_bad_out,
                f"conftest deve reportar violação de terminationGracePeriodSeconds no Rollout:\n{rollout_bad_out}",
            )
            self.assertIn(
                "preStop",
                rollout_bad_out,
                f"conftest deve reportar violação de lifecycle.preStop no Rollout:\n{rollout_bad_out}",
            )

            # Caso negativo Kubernetes: emptyDir sem sizeLimit
            bad_emptydir = tmp_path / "bad-emptydir.yaml"
            bad_emptydir.write_text(
                "\n".join(
                    [
                        "apiVersion: apps/v1",
                        "kind: Deployment",
                        "metadata:",
                        "  name: arkhe-unbounded-emptydir",
                        "spec:",
                        "  template:",
                        "    spec:",
                        "      securityContext:",
                        "        runAsNonRoot: true",
                        "      containers:",
                        "        - name: service",
                        "          image: ghcr.io/rafael-arkhe/arkhe-ask@sha256:" + "a" * 64,
                        "          securityContext:",
                        "            allowPrivilegeEscalation: false",
                        "            readOnlyRootFilesystem: true",
                        "            capabilities:",
                        "              drop:",
                        "                - ALL",
                        "      volumes:",
                        "        - name: tmp",
                        "          emptyDir: {}",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            k8s_bad_emptydir = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(bad_emptydir),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                k8s_bad_emptydir.returncode,
                0,
                "conftest test (kubernetes) deve rejeitar Deployment com emptyDir sem sizeLimit",
            )
            self.assertIn(
                "sizeLimit",
                k8s_bad_emptydir.stdout + k8s_bad_emptydir.stderr,
                "conftest deve reportar violação de emptyDir.sizeLimit",
            )

            # Caso negativo Terraform: ingress 0.0.0.0/0, S3 sem WORM/SSE e sem tags FinOps
            bad_tf = tmp_path / "bad.tf"
            bad_tf.write_text(
                "\n".join(
                    [
                        'resource "aws_s3_bucket" "insecure" {',
                        '  bucket = "arkhe-insecure"',
                        "}",
                        'resource "aws_security_group" "data_plane" {',
                        '  name = "bad-data-sg"',
                        "  ingress {",
                        "    from_port   = 5432",
                        "    to_port     = 5432",
                        '    protocol    = "tcp"',
                        '    cidr_blocks = ["0.0.0.0/0"]',
                        "  }",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            tf_bad = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "terraform",
                    str(bad_tf),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                tf_bad.returncode,
                0,
                "conftest test (terraform) deve rejeitar S3 sem WORM/criptografia/tags e ingress 0.0.0.0/0",
            )

            # Caso negativo Kubernetes: sem runAsNonRoot, sem readOnlyRootFilesystem e imagem sem @sha256:
            bad_k8s = tmp_path / "bad-deployment.yaml"
            bad_k8s.write_text(
                "\n".join(
                    [
                        "apiVersion: apps/v1",
                        "kind: Deployment",
                        "metadata:",
                        "  name: arkhe-insecure",
                        "spec:",
                        "  template:",
                        "    spec:",
                        "      containers:",
                        "        - name: service",
                        "          image: ghcr.io/rafael-arkhe/arkhe-ask:latest",
                        "          securityContext:",
                        "            readOnlyRootFilesystem: false",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            k8s_bad = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(bad_k8s),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                k8s_bad.returncode,
                0,
                "conftest test (kubernetes) deve rejeitar Deployment sem runAsNonRoot, readOnlyRootFilesystem, seccompProfile ou digest @sha256:",
            )
            self.assertIn(
                "seccompProfile",
                k8s_bad.stdout + k8s_bad.stderr,
                "conftest deve reportar violação de seccompProfile em Deployment inseguro",
            )

            # Caso positivo RayCluster (head e worker conformes)
            valid_ray = tmp_path / "valid-raycluster.yaml"
            valid_ray.write_text(
                "\n".join(
                    [
                        "apiVersion: ray.io/v1",
                        "kind: RayCluster",
                        "metadata:",
                        "  name: arkhe-ray-cluster",
                        "spec:",
                        "  headGroupSpec:",
                        "    template:",
                        "      spec:",
                        "        securityContext:",
                        "          runAsNonRoot: true",
                        "          seccompProfile:",
                        "            type: RuntimeDefault",
                        "        containers:",
                        "          - name: ray-head",
                        "            image: rayproject/ray@sha256:" + "a" * 64,
                        "            securityContext:",
                        "              allowPrivilegeEscalation: false",
                        "              readOnlyRootFilesystem: true",
                        "              capabilities:",
                        "                drop:",
                        "                  - ALL",
                        "  workerGroupSpecs:",
                        "    - groupName: gpu-workers",
                        "      template:",
                        "        spec:",
                        "          securityContext:",
                        "            runAsNonRoot: true",
                        "            seccompProfile:",
                        "              type: RuntimeDefault",
                        "          containers:",
                        "            - name: ray-worker",
                        "              image: rayproject/ray@sha256:" + "a" * 64,
                        "              securityContext:",
                        "                allowPrivilegeEscalation: false",
                        "                readOnlyRootFilesystem: true",
                        "                capabilities:",
                        "                  drop:",
                        "                    - ALL",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            ray_ok = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(valid_ray),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                ray_ok.returncode,
                0,
                f"conftest test (kubernetes) rejeitou RayCluster conforme:\n{ray_ok.stdout}\n{ray_ok.stderr}",
            )

            # Caso negativo RayCluster: head conforme, mas worker sem runAsNonRoot e com tag mutável
            bad_ray = tmp_path / "bad-raycluster.yaml"
            bad_ray.write_text(
                "\n".join(
                    [
                        "apiVersion: ray.io/v1",
                        "kind: RayCluster",
                        "metadata:",
                        "  name: arkhe-ray-insecure",
                        "spec:",
                        "  headGroupSpec:",
                        "    template:",
                        "      spec:",
                        "        securityContext:",
                        "          runAsNonRoot: true",
                        "        containers:",
                        "          - name: ray-head",
                        "            image: rayproject/ray@sha256:" + "a" * 64,
                        "            securityContext:",
                        "              allowPrivilegeEscalation: false",
                        "              readOnlyRootFilesystem: true",
                        "              capabilities:",
                        "                drop:",
                        "                  - ALL",
                        "  workerGroupSpecs:",
                        "    - groupName: gpu-workers",
                        "      template:",
                        "        spec:",
                        "          containers:",
                        "            - name: ray-worker",
                        "              image: rayproject/ray:2.40.0-py311-gpu",
                        "              securityContext:",
                        "                allowPrivilegeEscalation: false",
                        "                readOnlyRootFilesystem: true",
                        "                capabilities:",
                        "                  drop:",
                        "                    - ALL",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            ray_bad = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(bad_ray),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                ray_bad.returncode,
                0,
                "conftest test (kubernetes) deve rejeitar RayCluster com worker sem runAsNonRoot e sem digest @sha256:",
            )
            ray_bad_output = ray_bad.stdout + ray_bad.stderr
            self.assertIn(
                "runAsNonRoot",
                ray_bad_output,
                f"conftest deve reportar violação de runAsNonRoot no worker do RayCluster:\n{ray_bad_output}",
            )
            self.assertIn(
                "@sha256:",
                ray_bad_output,
                f"conftest deve reportar violação de digest @sha256: no worker do RayCluster:\n{ray_bad_output}",
            )

            # Caso positivo CloudNativePG (Cluster + Pooler)
            valid_cnpg = tmp_path / "valid-cnpg.yaml"
            valid_cnpg.write_text(
                "\n".join(
                    [
                        "apiVersion: postgresql.cnpg.io/v1",
                        "kind: Cluster",
                        "metadata:",
                        "  name: arkhe-pg-ok",
                        "spec:",
                        "  instances: 3",
                        "  imageName: ghcr.io/cloudnative-pg/postgresql:16.4@sha256:" + "a" * 64,
                        "---",
                        "apiVersion: postgresql.cnpg.io/v1",
                        "kind: Pooler",
                        "metadata:",
                        "  name: arkhe-pg-pooler-ok",
                        "spec:",
                        "  cluster:",
                        "    name: arkhe-pg-ok",
                        "  instances: 2",
                        "  type: rw",
                        "  template:",
                        "    spec:",
                        "      securityContext:",
                        "        seccompProfile:",
                        "          type: RuntimeDefault",
                        "      containers:",
                        "        - name: pgbouncer",
                        "          securityContext:",
                        "            runAsNonRoot: true",
                        "            allowPrivilegeEscalation: false",
                        "            readOnlyRootFilesystem: true",
                        "            capabilities:",
                        "              drop:",
                        "                - ALL",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            cnpg_ok = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(valid_cnpg),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                cnpg_ok.returncode,
                0,
                f"conftest test (kubernetes) rejeitou CNPG Cluster/Pooler conforme:\n{cnpg_ok.stdout}\n{cnpg_ok.stderr}",
            )

            # Manifestos reais em packaging/core/deploy/cloud/ e ops/multicloud/gitops/cnpg/ devem passar conftest em modo fail-closed
            cloud_targets = [
                str(CNPG_MANIFESTS),
                str(ROOT / "packaging/core/deploy/cloud/deployment.yaml"),
                str(ROOT / "packaging/core/deploy/cloud/hpa-pdb.yaml"),
                str(ROOT / "packaging/core/deploy/cloud/nats-jetstream.yaml"),
                str(ROOT / "packaging/core/deploy/cloud/postgres-ha.yaml"),
            ]
            cloud_ok = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    *cloud_targets,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                cloud_ok.returncode,
                0,
                f"conftest test (kubernetes) falhou nos manifestos cloud/CNPG:\n{cloud_ok.stdout}\n{cloud_ok.stderr}",
            )

            # Caso negativo CNPG: Cluster com tag mutável (sem @sha256:) e Pooler sem securityContext endurecido
            bad_cnpg = tmp_path / "bad-cnpg.yaml"
            bad_cnpg.write_text(
                "\n".join(
                    [
                        "apiVersion: postgresql.cnpg.io/v1",
                        "kind: Cluster",
                        "metadata:",
                        "  name: arkhe-pg-insecure",
                        "spec:",
                        "  instances: 3",
                        "  imageName: ghcr.io/cloudnative-pg/postgresql:16.4",
                        "---",
                        "apiVersion: postgresql.cnpg.io/v1",
                        "kind: Pooler",
                        "metadata:",
                        "  name: arkhe-pooler-insecure",
                        "spec:",
                        "  cluster:",
                        "    name: arkhe-pg-insecure",
                        "  instances: 2",
                        "  type: rw",
                        "  template:",
                        "    spec:",
                        "      containers:",
                        "        - name: pgbouncer",
                        "          resources:",
                        "            requests:",
                        "              cpu: 100m",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            cnpg_bad = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(bad_cnpg),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                cnpg_bad.returncode,
                0,
                "conftest test (kubernetes) deve rejeitar CNPG Cluster sem @sha256: e Pooler sem securityContext endurecido",
            )
            cnpg_bad_output = cnpg_bad.stdout + cnpg_bad.stderr
            for expected_msg in (
                "imageName",
                "@sha256:",
                "runAsNonRoot",
                "readOnlyRootFilesystem",
                "allowPrivilegeEscalation",
                "capabilities.drop",
                "seccompProfile",
            ):
                self.assertIn(
                    expected_msg,
                    cnpg_bad_output,
                    f"conftest deve reportar violação {expected_msg!r} nos CRDs CNPG inseguros:\n{cnpg_bad_output}",
                )

            # Caso negativo CNPG S3: remoção de barmanObjectStore.wal.encryption deve falhar
            bad_cnpg_s3_wal = tmp_path / "bad-cnpg-s3-wal.yaml"
            bad_cnpg_s3_wal.write_text(
                "\n".join(
                    [
                        "apiVersion: postgresql.cnpg.io/v1",
                        "kind: Cluster",
                        "metadata:",
                        "  name: arkhe-pg-s3-unencrypted-wal",
                        "spec:",
                        "  instances: 3",
                        "  imageName: ghcr.io/cloudnative-pg/postgresql:16.4@sha256:" + "a" * 64,
                        "  backup:",
                        "    barmanObjectStore:",
                        "      destinationPath: s3://arkhe-verify-pg-backups/prod",
                        "      wal:",
                        "        compression: gzip",
                        "        maxParallel: 4",
                        "      data:",
                        "        compression: gzip",
                        "        encryption: AES256",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            cnpg_s3_bad = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(bad_cnpg_s3_wal),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                cnpg_s3_bad.returncode,
                0,
                "conftest test (kubernetes) deve rejeitar Cluster CNPG S3 sem barmanObjectStore.wal.encryption",
            )
            cnpg_s3_bad_output = cnpg_s3_bad.stdout + cnpg_s3_bad.stderr
            self.assertIn(
                "wal.encryption",
                cnpg_s3_bad_output,
                f"conftest deve reportar violação de wal.encryption em Cluster CNPG S3:\n{cnpg_s3_bad_output}",
            )

            # Caso positivo CNPG Azure Blob: destino https://*.blob.core.windows.net/... preservado
            valid_cnpg_azure = tmp_path / "valid-cnpg-azure.yaml"
            valid_cnpg_azure.write_text(
                "\n".join(
                    [
                        "apiVersion: postgresql.cnpg.io/v1",
                        "kind: Cluster",
                        "metadata:",
                        "  name: arkhe-pg-azure-ok",
                        "spec:",
                        "  instances: 3",
                        "  imageName: ghcr.io/cloudnative-pg/postgresql:16.4@sha256:" + "a" * 64,
                        "  backup:",
                        "    barmanObjectStore:",
                        "      destinationPath: https://arkhewalpitr.blob.core.windows.net/wal-pitr/azure",
                        "      wal:",
                        "        compression: gzip",
                        "      data:",
                        "        compression: gzip",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            cnpg_azure_ok = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(valid_cnpg_azure),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                cnpg_azure_ok.returncode,
                0,
                f"conftest test (kubernetes) não deve rejeitar overlay Azure Blob:\n{cnpg_azure_ok.stdout}\n{cnpg_azure_ok.stderr}",
            )

            # Caso positivo HPA: stabilizationWindowSeconds >= 60 aceito
            valid_hpa = tmp_path / "valid-hpa.yaml"
            valid_hpa.write_text(
                "\n".join(
                    [
                        "apiVersion: autoscaling/v2",
                        "kind: HorizontalPodAutoscaler",
                        "metadata:",
                        "  name: arkhe-hpa-ok",
                        "spec:",
                        "  scaleTargetRef:",
                        "    apiVersion: apps/v1",
                        "    kind: Deployment",
                        "    name: arkhe-verify-api",
                        "  minReplicas: 3",
                        "  maxReplicas: 20",
                        "  behavior:",
                        "    scaleDown:",
                        "      stabilizationWindowSeconds: 300",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            hpa_ok = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "kubernetes",
                    str(valid_hpa),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                hpa_ok.returncode,
                0,
                f"conftest test (kubernetes) rejeitou HPA conforme:\n{hpa_ok.stdout}\n{hpa_ok.stderr}",
            )

            # Casos negativos HPA: ausência de behavior.scaleDown.stabilizationWindowSeconds ou valor < 60
            for case_name, extra_lines in (
                ("missing-window", []),
                (
                    "low-window",
                    [
                        "  behavior:",
                        "    scaleDown:",
                        "      stabilizationWindowSeconds: 30",
                    ],
                ),
            ):
                bad_hpa = tmp_path / f"bad-hpa-{case_name}.yaml"
                bad_hpa.write_text(
                    "\n".join(
                        [
                            "apiVersion: autoscaling/v2",
                            "kind: HorizontalPodAutoscaler",
                            "metadata:",
                            f"  name: arkhe-hpa-{case_name}",
                            "spec:",
                            "  scaleTargetRef:",
                            "    apiVersion: apps/v1",
                            "    kind: Deployment",
                            "    name: arkhe-verify-api",
                            "  minReplicas: 3",
                            "  maxReplicas: 20",
                            *extra_lines,
                            "",
                        ]
                    ),
                    encoding="utf-8",
                    newline="\n",
                )
                hpa_bad = subprocess.run(
                    [
                        conftest_bin,
                        "test",
                        "-p",
                        str(MULTICLOUD_POLICIES_DIR),
                        "--namespace",
                        "kubernetes",
                        str(bad_hpa),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(
                    hpa_bad.returncode,
                    0,
                    f"conftest test (kubernetes) deve rejeitar HPA inválido ({case_name})",
                )
                self.assertIn(
                    "stabilizationWindowSeconds",
                    hpa_bad.stdout + hpa_bad.stderr,
                    f"conftest deve reportar violação de stabilizationWindowSeconds ({case_name})",
                )

    def test_argocd_appproject_whitelists_all_arkhe_service_kinds(self):
        self.assertTrue(
            CNPG_APP_PROJECT.is_file(),
            f"Manifesto AppProject ausente: {CNPG_APP_PROJECT.relative_to(ROOT)}",
        )
        self.assertNotIn(
            b"\r\n",
            CNPG_APP_PROJECT.read_bytes(),
            f"Manifesto AppProject contém CRLF: {CNPG_APP_PROJECT.relative_to(ROOT)}",
        )

        app_project = yaml.safe_load(CNPG_APP_PROJECT.read_text(encoding="utf-8"))
        self.assertEqual(app_project.get("apiVersion"), "argoproj.io/v1alpha1")
        self.assertEqual(app_project.get("kind"), "AppProject")

        spec = app_project.get("spec", {})
        cluster_entries = spec.get("clusterResourceWhitelist", [])
        namespace_entries = spec.get("namespaceResourceWhitelist", [])
        self.assertIsInstance(cluster_entries, list)
        self.assertIsInstance(namespace_entries, list)

        # Fail-closed: nenhum curinga '*' permitido nas whitelists do AppProject.
        for list_name, entries in (
            ("spec.clusterResourceWhitelist", cluster_entries),
            ("spec.namespaceResourceWhitelist", namespace_entries),
        ):
            for entry in entries:
                self.assertIsInstance(entry, dict, f"Entrada inválida em {list_name}: {entry!r}")
                group = entry.get("group")
                kind = entry.get("kind")
                self.assertIsInstance(group, str, f"group inválido em {list_name}: {entry!r}")
                self.assertIsInstance(kind, str, f"kind inválido em {list_name}: {entry!r}")
                self.assertNotIn(
                    "*",
                    group,
                    f"Curinga '*' proibido em {list_name}.group: {entry!r}",
                )
                self.assertNotIn(
                    "*",
                    kind,
                    f"Curinga '*' proibido em {list_name}.kind: {entry!r}",
                )

        cluster_whitelist = {(e["group"], e["kind"]) for e in cluster_entries}
        namespace_whitelist = {(e["group"], e["kind"]) for e in namespace_entries}

        chart_dir = ROOT / "ops/multicloud/charts/arkhe-service"
        templates_dir = chart_dir / "templates"
        template_files = sorted(templates_dir.glob("*.yaml"))
        self.assertGreater(
            len(template_files),
            0,
            "Esperados templates YAML em ops/multicloud/charts/arkhe-service/templates/",
        )

        # Perfis ativos de nuvem (AWS e Azure) usados pelo ApplicationSet data-plane.yaml.
        active_mesh_providers: set[str] = set()
        for profile_name in ("values-aws.yaml", "values-azure.yaml"):
            profile = yaml.safe_load((chart_dir / profile_name).read_text(encoding="utf-8"))
            self.assertTrue(
                profile.get("admissionPolicy", {}).get("enabled"),
                f"{profile_name} deve manter admissionPolicy.enabled=true",
            )
            mesh_cfg = profile.get("serviceMesh", {})
            if mesh_cfg.get("enabled"):
                provider = mesh_cfg.get("provider")
                self.assertIsInstance(provider, str)
                active_mesh_providers.add(provider)
        self.assertGreater(
            len(active_mesh_providers),
            0,
            "Perfis ativos AWS/Azure devem declarar ao menos um provider em serviceMesh",
        )

        resource_pair_re = re.compile(
            r"^apiVersion:\s*([^\s#]+)\s*\nkind:\s*([^\s#]+)",
            flags=re.MULTILINE,
        )
        mesh_provider_re = re.compile(r'\{\{-?\s*(?:else\s+)?if eq \$provider "([^"]+)"\s*-?\}\}')

        def _api_group(api_version: str) -> str:
            return api_version.split("/", 1)[0] if "/" in api_version else ""

        emitted_pairs: set[tuple[str, str]] = set()
        for tpl_path in template_files:
            text = tpl_path.read_text(encoding="utf-8")
            if tpl_path.name == "service-mesh-mtls.yaml":
                parts = mesh_provider_re.split(text)
                # parts = [prefix, provider_1, body_1, provider_2, body_2, ...]
                for idx in range(1, len(parts), 2):
                    provider_name = parts[idx]
                    provider_body = parts[idx + 1]
                    if provider_name in active_mesh_providers:
                        for api_version, kind in resource_pair_re.findall(provider_body):
                            emitted_pairs.add((_api_group(api_version), kind))
            else:
                for api_version, kind in resource_pair_re.findall(text):
                    emitted_pairs.add((_api_group(api_version), kind))

        cluster_scoped_kinds = {
            ("policy.sigstore.dev", "ClusterImagePolicy"),
            ("cilium.io", "CiliumClusterwideNetworkPolicy"),
        }
        expected_cluster = emitted_pairs & cluster_scoped_kinds
        expected_namespaced = emitted_pairs - cluster_scoped_kinds

        # Garante que os recursos críticos (ClusterImagePolicy, NetworkPolicy, HPA, ExternalSecret)
        # foram efetivamente extraídos dos templates.
        self.assertIn(("policy.sigstore.dev", "ClusterImagePolicy"), expected_cluster)
        for required_ns_pair in (
            ("networking.k8s.io", "NetworkPolicy"),
            ("autoscaling", "HorizontalPodAutoscaler"),
            ("external-secrets.io", "ExternalSecret"),
        ):
            self.assertIn(required_ns_pair, expected_namespaced)

        missing_cluster = sorted(expected_cluster - cluster_whitelist)
        self.assertEqual(
            missing_cluster,
            [],
            "ops/multicloud/gitops/projects/arkhe.yaml.example está faltando recursos "
            f"cluster-scoped em spec.clusterResourceWhitelist: {missing_cluster}",
        )

        missing_namespaced = sorted(expected_namespaced - namespace_whitelist)
        self.assertEqual(
            missing_namespaced,
            [],
            "ops/multicloud/gitops/projects/arkhe.yaml.example está faltando recursos "
            f"namespaced em spec.namespaceResourceWhitelist: {missing_namespaced}",
        )

        # Validação adicional via helm template quando o binário helm está disponível.
        helm = shutil.which("helm")
        if helm:
            dummy_digest = "sha256:" + ("a" * 64)
            for cloud in ("aws", "azure"):
                res = subprocess.run(
                    [
                        helm,
                        "template",
                        "arkhe-parity",
                        str(chart_dir),
                        "-f",
                        str(chart_dir / f"values-{cloud}.yaml"),
                        "--set",
                        "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
                        "--set",
                        f"image.digest={dummy_digest}",
                        "--set",
                        "configSecret=arkhe-runtime",
                        "--set",
                        "autoscaling.enabled=true",
                        "--set",
                        "externalSecrets.enabled=true",
                        "--set",
                        "externalSecrets.secretStoreRef.name=arkhe-store",
                        "--set",
                        "externalSecrets.targetSecretName=arkhe-runtime",
                        "--set",
                        "externalSecrets.data[0].secretKey=ARKHE_API_TOKEN",
                        "--set",
                        "externalSecrets.data[0].remoteRef.key=arkhe/runtime/api-token",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                for doc in yaml.safe_load_all(res.stdout):
                    if not isinstance(doc, dict) or not doc.get("kind"):
                        continue
                    pair = (_api_group(str(doc.get("apiVersion", ""))), str(doc["kind"]))
                    if pair in cluster_scoped_kinds:
                        self.assertIn(
                            pair,
                            cluster_whitelist,
                            f"Recurso renderizado ({cloud}) ausente em clusterResourceWhitelist: {pair}",
                        )
                    else:
                        self.assertIn(
                            pair,
                            namespace_whitelist,
                            f"Recurso renderizado ({cloud}) ausente em namespaceResourceWhitelist: {pair}",
                        )

    def test_cnpg_pgbouncer_pitr_and_zero_downtime_contract(self):
        cloud_dir = ROOT / "packaging/core/deploy/cloud"
        pg_ha_path = cloud_dir / "postgres-ha.yaml"
        deploy_path = cloud_dir / "deployment.yaml"
        netpol_path = cloud_dir / "networkpolicy.yaml"
        validator_path = cloud_dir / "validate_cloud_manifests.py"
        events_outbox_path = ROOT / "apps/arkhe-ask/src/events_outbox.rs"

        for path in (pg_ha_path, deploy_path, netpol_path, validator_path, events_outbox_path):
            self.assertTrue(
                path.is_file(), f"Arquivo obrigatório ausente: {path.relative_to(ROOT)}"
            )
            self.assertNotIn(
                b"\r\n",
                path.read_bytes(),
                f"Arquivo contém terminadores CRLF: {path.relative_to(ROOT)}",
            )

        # 1. CNPG Cluster + ScheduledBackup + Pooler + NetworkPolicies em packaging/core/deploy/cloud/postgres-ha.yaml
        docs = [
            doc
            for doc in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict)
        ]
        by_kind = {doc.get("kind"): doc for doc in docs}
        self.assertEqual(
            set(by_kind.keys()),
            {"Cluster", "ScheduledBackup", "Pooler", "NetworkPolicy"},
            "packaging/core/deploy/cloud/postgres-ha.yaml deve declarar Cluster, ScheduledBackup, Pooler e NetworkPolicy",
        )
        pg_netpols_by_name = {
            doc.get("metadata", {}).get("name"): doc
            for doc in docs
            if doc.get("kind") == "NetworkPolicy"
        }
        self.assertEqual(
            set(pg_netpols_by_name.keys()),
            {
                "arkhe-postgres-pooler-netpol",
                "arkhe-postgres-pooler-ro-netpol",
                "arkhe-postgres-cluster-netpol",
            },
            "packaging/core/deploy/cloud/postgres-ha.yaml deve declarar NetworkPolicies arkhe-postgres-pooler-netpol, arkhe-postgres-pooler-ro-netpol e arkhe-postgres-cluster-netpol",
        )

        pitr_profile = yaml.safe_load(PITR_WAL_PROFILE.read_text(encoding="utf-8"))
        expected_archive_timeout = pitr_profile["spec"]["postgresql"]["archive_timeout"]
        self.assertEqual(expected_archive_timeout, "60s")

        cluster = by_kind["Cluster"]
        cluster_spec = cluster.get("spec", {})
        pg_params = cluster_spec.get("postgresql", {}).get("parameters", {})
        self.assertEqual(
            pg_params.get("archive_timeout"),
            expected_archive_timeout,
            "postgres-ha.yaml deve alinhar archive_timeout=60s com pitr-wal-profile.yaml",
        )
        self.assertEqual(
            pg_params.get("wal_level"),
            "replica",
            "postgres-ha.yaml deve declarar wal_level: replica",
        )
        barman = cluster_spec.get("backup", {}).get("barmanObjectStore", {})
        self.assertTrue(
            barman.get("s3Credentials", {}).get("inheritFromIAMRole") is True,
            "postgres-ha.yaml deve configurar s3Credentials.inheritFromIAMRole: true",
        )
        self.assertEqual(
            barman.get("wal", {}).get("encryption"),
            "AES256",
            "postgres-ha.yaml deve criptografar WAL com barmanObjectStore.wal.encryption=AES256",
        )
        self.assertEqual(
            barman.get("data", {}).get("encryption"),
            "AES256",
            "postgres-ha.yaml deve criptografar backups com barmanObjectStore.data.encryption=AES256",
        )

        sched = by_kind["ScheduledBackup"]
        self.assertEqual(
            sched.get("spec", {}).get("method"),
            "barmanObjectStore",
            "ScheduledBackup arkhe-postgres-daily-backup deve declarar method: barmanObjectStore",
        )
        self.assertEqual(
            sched.get("spec", {}).get("cluster", {}).get("name"),
            cluster.get("metadata", {}).get("name"),
        )

        poolers_by_name = self._assert_cnpg_poolers_hardened(
            pg_ha_path,
            "arkhe-verify-cloud",
            "arkhe-postgres",
        )
        for pooler_name in ("arkhe-postgres-pooler-rw", "arkhe-postgres-pooler-ro"):
            pgb_params = (
                poolers_by_name[pooler_name]
                .get("spec", {})
                .get("pgbouncer", {})
                .get("parameters", {})
            )
            self.assertEqual(str(pgb_params.get("max_client_conn")), "1000")
            self.assertEqual(str(pgb_params.get("default_pool_size")), "25")

        # 2. deployment.yaml conecta ao Pooler na porta 6432 com ARKHE_PG_TRANSACTION_POOLING=true
        deploy = yaml.safe_load(deploy_path.read_text(encoding="utf-8"))
        containers = deploy["spec"]["template"]["spec"]["containers"]
        verify_container = next(c for c in containers if c.get("name") == "verify")
        env_by_name = {entry["name"]: entry for entry in verify_container.get("env", [])}
        db_url = str(env_by_name.get("DATABASE_URL", {}).get("value", ""))
        self.assertIn(
            "arkhe-postgres-pooler-rw",
            db_url,
            "deployment.yaml deve conectar DATABASE_URL ao serviço arkhe-postgres-pooler-rw",
        )
        self.assertIn(
            ":6432",
            db_url,
            "deployment.yaml deve conectar DATABASE_URL na porta 6432 do Pooler",
        )
        self.assertEqual(
            str(env_by_name.get("ARKHE_PG_TRANSACTION_POOLING", {}).get("value", "")).lower(),
            "true",
            "deployment.yaml deve manter ARKHE_PG_TRANSACTION_POOLING='true'",
        )
        deploy_pod_spec = deploy["spec"]["template"]["spec"]
        grace_period = deploy_pod_spec.get("terminationGracePeriodSeconds")
        self.assertIsInstance(
            grace_period,
            int,
            "deployment.yaml deve declarar spec.template.spec.terminationGracePeriodSeconds inteiro",
        )
        self.assertGreaterEqual(
            grace_period,
            15,
            "deployment.yaml deve declarar terminationGracePeriodSeconds >= 15 para drenagem graciosa",
        )
        prestop_sleep_secs = (
            verify_container.get("lifecycle", {}).get("preStop", {}).get("sleep", {}).get("seconds")
        )
        self.assertIsInstance(
            prestop_sleep_secs,
            int,
            "deployment.yaml container 'verify' deve declarar lifecycle.preStop.sleep.seconds",
        )
        self.assertGreaterEqual(
            prestop_sleep_secs,
            1,
            "deployment.yaml container 'verify' deve declarar lifecycle.preStop.sleep.seconds >= 1",
        )
        self.assertLess(
            prestop_sleep_secs,
            grace_period,
            "deployment.yaml lifecycle.preStop.sleep.seconds deve ser menor que terminationGracePeriodSeconds",
        )

        # 3. networkpolicy.yaml declara default-deny namespace-wide e restringe egress da API ao Pooler (TCP 6432) sem porta 5432
        netpol_docs = [
            doc
            for doc in yaml.safe_load_all(netpol_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("kind") == "NetworkPolicy"
        ]
        netpols_by_name = {doc.get("metadata", {}).get("name"): doc for doc in netpol_docs}
        self.assertIn(
            "arkhe-verify-cloud-default-deny",
            netpols_by_name,
            "networkpolicy.yaml deve declarar NetworkPolicy/arkhe-verify-cloud-default-deny",
        )
        self.assertIn(
            "arkhe-verify-api-netpol",
            netpols_by_name,
            "networkpolicy.yaml deve declarar NetworkPolicy/arkhe-verify-api-netpol",
        )
        default_deny = netpols_by_name["arkhe-verify-cloud-default-deny"]
        self.assertEqual(default_deny.get("metadata", {}).get("namespace"), "arkhe-verify-cloud")
        self.assertEqual(default_deny.get("spec", {}).get("podSelector"), {})
        self.assertEqual(
            set(default_deny.get("spec", {}).get("policyTypes", [])),
            {"Ingress", "Egress"},
        )
        self.assertEqual(default_deny.get("spec", {}).get("ingress"), [])
        self.assertEqual(default_deny.get("spec", {}).get("egress"), [])

        api_netpol = netpols_by_name["arkhe-verify-api-netpol"]
        egress_rules = api_netpol.get("spec", {}).get("egress", [])
        pooler_rw_egress_ok = False
        pooler_ro_egress_ok = False
        for rule in egress_rules:
            ports = [p.get("port") for p in rule.get("ports", [])]
            self.assertNotIn(
                5432,
                ports,
                "networkpolicy.yaml não deve permitir egress direto na porta 5432",
            )
            for peer in rule.get("to", []):
                labels = peer.get("podSelector", {}).get("matchLabels", {})
                if labels.get("cnpg.io/poolerName") == "arkhe-postgres-pooler-rw" and 6432 in ports:
                    pooler_rw_egress_ok = True
                if labels.get("cnpg.io/poolerName") == "arkhe-postgres-pooler-ro" and 6432 in ports:
                    pooler_ro_egress_ok = True
        self.assertTrue(
            pooler_rw_egress_ok,
            "networkpolicy.yaml deve restringir egress de DB ao Pooler rw (cnpg.io/poolerName: arkhe-postgres-pooler-rw, TCP 6432)",
        )
        self.assertTrue(
            pooler_ro_egress_ok,
            "networkpolicy.yaml deve permitir egress de DB ao Pooler ro (cnpg.io/poolerName: arkhe-postgres-pooler-ro, TCP 6432)",
        )

        # 4. NATS JetStream HA (3 réplicas, headless DNS, porta 6222, PDB minAvailable: 2,
        # spread zonal, sem arkhe-billing-api) e ausência de conflito spec.replicas vs HPA
        nats_path = cloud_dir / "nats-jetstream.yaml"
        hpa_pdb_path = cloud_dir / "hpa-pdb.yaml"
        for path in (nats_path, hpa_pdb_path):
            self.assertTrue(
                path.is_file(), f"Arquivo obrigatório ausente: {path.relative_to(ROOT)}"
            )
            self.assertNotIn(
                b"\r\n",
                path.read_bytes(),
                f"Arquivo contém terminadores CRLF: {path.relative_to(ROOT)}",
            )

        self.assertNotIn(
            "replicas",
            deploy.get("spec", {}),
            "deployment.yaml não deve fixar spec.replicas quando hpa-pdb.yaml define HPA para arkhe-verify-api",
        )
        hpa_docs = [
            doc
            for doc in yaml.safe_load_all(hpa_pdb_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict)
        ]
        hpa = next((d for d in hpa_docs if d.get("kind") == "HorizontalPodAutoscaler"), None)
        self.assertIsNotNone(hpa, "hpa-pdb.yaml deve declarar HorizontalPodAutoscaler")
        self.assertEqual(
            hpa.get("spec", {}).get("scaleTargetRef", {}).get("name"),
            "arkhe-verify-api",
        )

        val_spec = importlib.util.spec_from_file_location(
            "validate_cloud_manifests_contract", validator_path
        )
        self.assertIsNotNone(val_spec)
        self.assertIsNotNone(val_spec.loader)
        val_mod = importlib.util.module_from_spec(val_spec)
        sys.modules[val_spec.name] = val_mod
        try:
            val_spec.loader.exec_module(val_mod)
        finally:
            sys.modules.pop(val_spec.name, None)

        self.assertEqual(
            val_mod.check_postgres_ha_multi_az_parity(pg_ha_path),
            [],
            "postgres-ha.yaml deve atender ao contrato HA multi-AZ, seccompProfile e NetworkPolicies CNPG",
        )
        # Cobertura explícita de Ingress/Egress para todos os workloads do namespace sob default-deny
        nats_docs = [
            d
            for d in yaml.safe_load_all(nats_path.read_text(encoding="utf-8"))
            if isinstance(d, dict) and d.get("kind") == "NetworkPolicy"
        ]
        all_workload_netpols = {
            d.get("metadata", {}).get("name"): d
            for d in [*netpol_docs, *nats_docs, *pg_netpols_by_name.values()]
        }
        expected_workload_selectors = {
            "arkhe-verify-api-netpol": {"app": "arkhe-verify-api"},
            "arkhe-nats-netpol": {"app": "arkhe-nats"},
            "arkhe-postgres-pooler-netpol": {"cnpg.io/poolerName": "arkhe-postgres-pooler-rw"},
            "arkhe-postgres-pooler-ro-netpol": {"cnpg.io/poolerName": "arkhe-postgres-pooler-ro"},
            "arkhe-postgres-cluster-netpol": {"cnpg.io/cluster": "arkhe-postgres"},
        }
        for np_name, expected_labels in expected_workload_selectors.items():
            self.assertIn(np_name, all_workload_netpols)
            np_spec = all_workload_netpols[np_name].get("spec", {})
            self.assertEqual(
                np_spec.get("podSelector", {}).get("matchLabels"),
                expected_labels,
                f"NetworkPolicy/{np_name} deve cobrir o seletor {expected_labels}",
            )
            self.assertEqual(set(np_spec.get("policyTypes", [])), {"Ingress", "Egress"})
            self.assertTrue(
                np_spec.get("ingress"), f"NetworkPolicy/{np_name} deve declarar ingress"
            )
            self.assertTrue(np_spec.get("egress"), f"NetworkPolicy/{np_name} deve declarar egress")
        self.assertEqual(
            val_mod.check_nats_jetstream_ha(nats_path),
            [],
            "nats-jetstream.yaml deve atender ao contrato HA de 3 nós",
        )
        self.assertEqual(
            val_mod.check_deployment_hpa_replicas_conflict(deploy_path, hpa_pdb_path),
            [],
            "deployment.yaml não deve conflitar com HorizontalPodAutoscaler em hpa-pdb.yaml",
        )
        self.assertEqual(
            val_mod.check_deployment_graceful_drain(deploy_path),
            [],
            "deployment.yaml deve atender ao contrato de drenagem graciosa (terminationGracePeriodSeconds + lifecycle.preStop)",
        )
        self.assertEqual(
            val_mod.check_hpa_scale_down_stability(hpa_pdb_path),
            [],
            "hpa-pdb.yaml deve declarar spec.behavior.scaleDown.stabilizationWindowSeconds >= 60",
        )
        hpa_window = (
            hpa.get("spec", {})
            .get("behavior", {})
            .get("scaleDown", {})
            .get("stabilizationWindowSeconds")
        )
        self.assertIsInstance(hpa_window, int)
        self.assertEqual(hpa_window, 300)
        self.assertEqual(
            val_mod.check_deployment_graceful_shutdown(deploy_path),
            [],
            "deployment.yaml deve atender ao contrato fail-closed de encerramento gracioso (terminationGracePeriodSeconds e preStop.sleep)",
        )
        deploy_pod_spec = deploy["spec"]["template"]["spec"]
        term_grace = deploy_pod_spec.get("terminationGracePeriodSeconds")
        self.assertIsInstance(term_grace, int)
        self.assertGreaterEqual(term_grace, 15)
        prestop_sleep = (
            verify_container.get("lifecycle", {}).get("preStop", {}).get("sleep", {}).get("seconds")
        )
        self.assertIsInstance(prestop_sleep, int)
        self.assertGreaterEqual(prestop_sleep, 1)
        self.assertLess(prestop_sleep, term_grace)

        # Testes negativos/consumidor (fail-closed) para regressões de HA e HPA
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            base_nats_docs = [
                doc
                for doc in yaml.safe_load_all(nats_path.read_text(encoding="utf-8"))
                if isinstance(doc, dict)
            ]

            def _write_yaml_docs(target: Path, docs_list: list[dict]) -> Path:
                target.write_text(
                    yaml.safe_dump_all(docs_list, sort_keys=False),
                    encoding="utf-8",
                )
                return target

            with self.subTest("nats_replicas_lt_3_fails"):
                mutated = yaml.safe_load_all(nats_path.read_text(encoding="utf-8"))
                mutated_docs = [d for d in mutated if isinstance(d, dict)]
                for d in mutated_docs:
                    if d.get("kind") == "StatefulSet":
                        d["spec"]["replicas"] = 1
                errs = val_mod.check_nats_jetstream_ha(
                    _write_yaml_docs(tmp / "nats-low-replicas.yaml", mutated_docs)
                )
                self.assertTrue(
                    any("replicas" in e for e in errs),
                    f"Esperado erro para replicas < 3, obtido: {errs}",
                )

            with self.subTest("nats_missing_pdb_fails"):
                no_pdb = [d for d in base_nats_docs if d.get("kind") != "PodDisruptionBudget"]
                errs = val_mod.check_nats_jetstream_ha(
                    _write_yaml_docs(tmp / "nats-no-pdb.yaml", no_pdb)
                )
                self.assertTrue(
                    any("PodDisruptionBudget" in e for e in errs),
                    f"Esperado erro sem PodDisruptionBudget, obtido: {errs}",
                )

            with self.subTest("nats_missing_zone_spread_fails"):
                mutated_docs = [
                    d
                    for d in yaml.safe_load_all(nats_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_docs:
                    if d.get("kind") == "StatefulSet":
                        d["spec"]["template"]["spec"].pop("topologySpreadConstraints", None)
                errs = val_mod.check_nats_jetstream_ha(
                    _write_yaml_docs(tmp / "nats-no-spread.yaml", mutated_docs)
                )
                self.assertTrue(
                    any("topologySpreadConstraints" in e for e in errs),
                    f"Esperado erro sem topologySpreadConstraints zonal, obtido: {errs}",
                )

            with self.subTest("nats_retired_billing_api_fails"):
                mutated_text = nats_path.read_text(encoding="utf-8") + "\n# arkhe-billing-api\n"
                retired_path = tmp / "nats-billing.yaml"
                retired_path.write_text(mutated_text, encoding="utf-8")
                errs = val_mod.check_nats_jetstream_ha(retired_path)
                self.assertTrue(
                    any("arkhe-billing-api" in e for e in errs),
                    f"Esperado erro ao referenciar arkhe-billing-api, obtido: {errs}",
                )

            with self.subTest("deployment_reintroducing_replicas_with_hpa_fails"):
                mutated_deploy = yaml.safe_load(deploy_path.read_text(encoding="utf-8"))
                mutated_deploy["spec"]["replicas"] = 3
                conflict_deploy_path = tmp / "deployment-conflict.yaml"
                conflict_deploy_path.write_text(
                    yaml.safe_dump(mutated_deploy, sort_keys=False),
                    encoding="utf-8",
                )
                errs = val_mod.check_deployment_hpa_replicas_conflict(
                    conflict_deploy_path, hpa_pdb_path
                )
                self.assertTrue(
                    any("spec.replicas" in e for e in errs),
                    f"Esperado erro ao reintroduzir spec.replicas com HPA ativo, obtido: {errs}",
                )

            with self.subTest("hpa_missing_scaledown_stabilization_window_fails"):
                mutated_hpa_docs = [
                    d
                    for d in yaml.safe_load_all(hpa_pdb_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_hpa_docs:
                    if d.get("kind") == "HorizontalPodAutoscaler":
                        d.get("spec", {}).pop("behavior", None)
                errs = val_mod.check_hpa_scale_down_stability(
                    _write_yaml_docs(tmp / "hpa-no-behavior.yaml", mutated_hpa_docs)
                )
                self.assertTrue(
                    any("stabilizationWindowSeconds" in e for e in errs),
                    f"Esperado erro ao omitir behavior.scaleDown.stabilizationWindowSeconds, obtido: {errs}",
                )

            with self.subTest("hpa_scaledown_stabilization_window_below_60_or_bool_fails"):
                for invalid_val in (0, 30, 59, True, "300"):
                    mutated_hpa_docs = [
                        d
                        for d in yaml.safe_load_all(hpa_pdb_path.read_text(encoding="utf-8"))
                        if isinstance(d, dict)
                    ]
                    for d in mutated_hpa_docs:
                        if d.get("kind") == "HorizontalPodAutoscaler":
                            d["spec"]["behavior"] = {
                                "scaleDown": {"stabilizationWindowSeconds": invalid_val}
                            }
                    errs = val_mod.check_hpa_scale_down_stability(
                        _write_yaml_docs(
                            tmp
                            / f"hpa-invalid-window-{type(invalid_val).__name__}-{invalid_val}.yaml",
                            mutated_hpa_docs,
                        )
                    )
                    self.assertTrue(
                        any("stabilizationWindowSeconds" in e for e in errs),
                        f"Esperado erro para stabilizationWindowSeconds={invalid_val!r}, obtido: {errs}",
                    )

            with self.subTest("hpa_scaledown_stabilization_window_60_boundary_passes"):
                mutated_hpa_docs = [
                    d
                    for d in yaml.safe_load_all(hpa_pdb_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_hpa_docs:
                    if d.get("kind") == "HorizontalPodAutoscaler":
                        d["spec"]["behavior"] = {"scaleDown": {"stabilizationWindowSeconds": 60}}
                errs = val_mod.check_hpa_scale_down_stability(
                    _write_yaml_docs(tmp / "hpa-boundary-60.yaml", mutated_hpa_docs)
                )
                self.assertEqual(
                    errs,
                    [],
                    f"Esperado sucesso no limite stabilizationWindowSeconds=60, obtido: {errs}",
                )

            with self.subTest("deployment_missing_termination_grace_period_fails"):
                mutated_deploy = yaml.safe_load(deploy_path.read_text(encoding="utf-8"))
                mutated_deploy["spec"]["template"]["spec"].pop(
                    "terminationGracePeriodSeconds", None
                )
                no_grace_path = tmp / "deployment-no-grace.yaml"
                no_grace_path.write_text(
                    yaml.safe_dump(mutated_deploy, sort_keys=False),
                    encoding="utf-8",
                )
                errs = val_mod.check_deployment_graceful_shutdown(no_grace_path)
                self.assertTrue(
                    any("terminationGracePeriodSeconds" in e for e in errs),
                    f"Esperado erro ao omitir terminationGracePeriodSeconds, obtido: {errs}",
                )

            with self.subTest("deployment_missing_prestop_sleep_fails"):
                mutated_deploy = yaml.safe_load(deploy_path.read_text(encoding="utf-8"))
                for container in mutated_deploy["spec"]["template"]["spec"]["containers"]:
                    if container.get("name") == "verify":
                        container.pop("lifecycle", None)
                no_prestop_path = tmp / "deployment-no-prestop.yaml"
                no_prestop_path.write_text(
                    yaml.safe_dump(mutated_deploy, sort_keys=False),
                    encoding="utf-8",
                )
                errs = val_mod.check_deployment_graceful_shutdown(no_prestop_path)
                self.assertTrue(
                    any("preStop" in e for e in errs),
                    f"Esperado erro ao omitir lifecycle.preStop.sleep, obtido: {errs}",
                )

            with self.subTest("deployment_prestop_ge_termination_grace_fails"):
                mutated_deploy = yaml.safe_load(deploy_path.read_text(encoding="utf-8"))
                mutated_deploy["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] = 15
                for container in mutated_deploy["spec"]["template"]["spec"]["containers"]:
                    if container.get("name") == "verify":
                        container["lifecycle"] = {"preStop": {"sleep": {"seconds": 15}}}
                bad_window_path = tmp / "deployment-bad-grace-window.yaml"
                bad_window_path.write_text(
                    yaml.safe_dump(mutated_deploy, sort_keys=False),
                    encoding="utf-8",
                )
                errs = val_mod.check_deployment_graceful_shutdown(bad_window_path)
                self.assertTrue(
                    any("strictly less than" in e for e in errs),
                    f"Esperado erro quando preStop.sleep.seconds >= terminationGracePeriodSeconds, obtido: {errs}",
                )

            with self.subTest("pooler_missing_seccomp_profile_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_pg_docs:
                    if d.get("kind") == "Pooler":
                        pod_spec = d["spec"]["template"]["spec"]
                        pod_spec.get("securityContext", {}).pop("seccompProfile", None)
                        for container in pod_spec.get("containers", []):
                            container.get("securityContext", {}).pop("seccompProfile", None)
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-no-seccomp.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("seccompProfile" in e for e in errs),
                    f"Esperado erro ao omitir seccompProfile do Pooler, obtido: {errs}",
                )

            with self.subTest("postgres_missing_ro_pooler_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                    and not (
                        d.get("kind") == "Pooler"
                        and d.get("metadata", {}).get("name") == "arkhe-postgres-pooler-ro"
                    )
                ]
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-no-ro-pooler.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("arkhe-postgres-pooler-ro" in e for e in errs),
                    f"Esperado erro ao remover Pooler/arkhe-postgres-pooler-ro, obtido: {errs}",
                )

            with self.subTest("postgres_ro_pooler_wrong_type_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_pg_docs:
                    if (
                        d.get("kind") == "Pooler"
                        and d.get("metadata", {}).get("name") == "arkhe-postgres-pooler-ro"
                    ):
                        d["spec"]["type"] = "rw"
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-ro-wrong-type.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("arkhe-postgres-pooler-ro" in e and "spec.type" in e for e in errs),
                    f"Esperado erro ao alterar spec.type de arkhe-postgres-pooler-ro para rw, obtido: {errs}",
                )

            with self.subTest("postgres_ro_pooler_wrong_spread_selector_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_pg_docs:
                    if (
                        d.get("kind") == "Pooler"
                        and d.get("metadata", {}).get("name") == "arkhe-postgres-pooler-ro"
                    ):
                        d["spec"]["template"]["spec"]["topologySpreadConstraints"][0][
                            "labelSelector"
                        ]["matchLabels"]["cnpg.io/poolerName"] = "arkhe-postgres-pooler-rw"
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-ro-wrong-spread.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any(
                        "arkhe-postgres-pooler-ro" in e and "topologySpreadConstraints" in e
                        for e in errs
                    ),
                    f"Esperado erro ao apontar topologySpreadConstraints de ro para rw, obtido: {errs}",
                )

            with self.subTest("cluster_s3_missing_wal_encryption_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_pg_docs:
                    if d.get("kind") == "Cluster":
                        d["spec"]["backup"]["barmanObjectStore"]["wal"].pop("encryption", None)
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-no-wal-enc.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("wal.encryption" in e for e in errs),
                    f"Esperado erro ao omitir barmanObjectStore.wal.encryption em destino S3, obtido: {errs}",
                )

            with self.subTest("cluster_s3_missing_data_encryption_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_pg_docs:
                    if d.get("kind") == "Cluster":
                        d["spec"]["backup"]["barmanObjectStore"]["data"].pop("encryption", None)
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-no-data-enc.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("data.encryption" in e for e in errs),
                    f"Esperado erro ao omitir barmanObjectStore.data.encryption em destino S3, obtido: {errs}",
                )

            with self.subTest("cluster_azure_blob_without_s3_encryption_passes"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_pg_docs:
                    if d.get("kind") == "Cluster":
                        barman_cfg = d["spec"]["backup"]["barmanObjectStore"]
                        barman_cfg["destinationPath"] = (
                            "https://arkhewalpitr.blob.core.windows.net/wal-pitr/azure"
                        )
                        barman_cfg["wal"].pop("encryption", None)
                        barman_cfg["data"].pop("encryption", None)
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-azure.yaml", mutated_pg_docs)
                )
                self.assertEqual(
                    errs,
                    [],
                    f"Overlay Azure Blob sem encryption S3 deve ser preservado, obtido: {errs}",
                )

            with self.subTest("postgres_missing_cluster_netpol_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                    and not (
                        d.get("kind") == "NetworkPolicy"
                        and d.get("metadata", {}).get("name") == "arkhe-postgres-cluster-netpol"
                    )
                ]
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-no-cluster-netpol.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("arkhe-postgres-cluster-netpol" in e for e in errs),
                    f"Esperado erro ao remover arkhe-postgres-cluster-netpol, obtido: {errs}",
                )

            with self.subTest("postgres_missing_pooler_netpol_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                    and not (
                        d.get("kind") == "NetworkPolicy"
                        and d.get("metadata", {}).get("name") == "arkhe-postgres-pooler-netpol"
                    )
                ]
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-no-pooler-netpol.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("arkhe-postgres-pooler-netpol" in e for e in errs),
                    f"Esperado erro ao remover arkhe-postgres-pooler-netpol, obtido: {errs}",
                )

            with self.subTest("postgres_missing_pooler_ro_netpol_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                    and not (
                        d.get("kind") == "NetworkPolicy"
                        and d.get("metadata", {}).get("name") == "arkhe-postgres-pooler-ro-netpol"
                    )
                ]
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-no-pooler-ro-netpol.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("arkhe-postgres-pooler-ro-netpol" in e for e in errs),
                    f"Esperado erro ao remover arkhe-postgres-pooler-ro-netpol, obtido: {errs}",
                )

            with self.subTest("postgres_cluster_exposing_5432_to_verify_api_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_pg_docs:
                    if (
                        d.get("kind") == "NetworkPolicy"
                        and d.get("metadata", {}).get("name") == "arkhe-postgres-cluster-netpol"
                    ):
                        d["spec"]["ingress"].append(
                            {
                                "from": [
                                    {"podSelector": {"matchLabels": {"app": "arkhe-verify-api"}}}
                                ],
                                "ports": [{"protocol": "TCP", "port": 5432}],
                            }
                        )
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-verify-5432.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("arkhe-verify-api" in e and "5432" in e for e in errs),
                    f"Esperado erro ao expor TCP 5432 para app: arkhe-verify-api, obtido: {errs}",
                )

            with self.subTest("postgres_cluster_barman_egress_missing_imds_except_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_pg_docs:
                    if (
                        d.get("kind") == "NetworkPolicy"
                        and d.get("metadata", {}).get("name") == "arkhe-postgres-cluster-netpol"
                    ):
                        for rule in d["spec"].get("egress", []):
                            for peer in rule.get("to", []):
                                ip_block = peer.get("ipBlock")
                                if isinstance(ip_block, dict) and isinstance(
                                    ip_block.get("except"), list
                                ):
                                    ip_block["except"] = [
                                        c for c in ip_block["except"] if c != "169.254.0.0/16"
                                    ]
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-no-imds-except.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("169.254.0.0/16" in e for e in errs),
                    f"Esperado erro ao remover 169.254.0.0/16 de except no egress 443, obtido: {errs}",
                )

            with self.subTest("postgres_cluster_barman_egress_missing_rfc1918_except_fails"):
                mutated_pg_docs = [
                    d
                    for d in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
                    if isinstance(d, dict)
                ]
                for d in mutated_pg_docs:
                    if (
                        d.get("kind") == "NetworkPolicy"
                        and d.get("metadata", {}).get("name") == "arkhe-postgres-cluster-netpol"
                    ):
                        for rule in d["spec"].get("egress", []):
                            for peer in rule.get("to", []):
                                ip_block = peer.get("ipBlock")
                                if isinstance(ip_block, dict) and isinstance(
                                    ip_block.get("except"), list
                                ):
                                    ip_block["except"] = [
                                        c for c in ip_block["except"] if c != "10.0.0.0/8"
                                    ]
                errs = val_mod.check_postgres_ha_multi_az_parity(
                    _write_yaml_docs(tmp / "postgres-ha-no-rfc1918-except.yaml", mutated_pg_docs)
                )
                self.assertTrue(
                    any("10.0.0.0/8" in e for e in errs),
                    f"Esperado erro ao remover 10.0.0.0/8 de except no egress 443, obtido: {errs}",
                )

            with self.subTest("deployment_graceful_drain_missing_termination_grace_period_fails"):
                mutated_deploy = yaml.safe_load(deploy_path.read_text(encoding="utf-8"))
                mutated_deploy["spec"]["template"]["spec"].pop(
                    "terminationGracePeriodSeconds", None
                )
                no_grace_path = tmp / "deployment-no-grace.yaml"
                no_grace_path.write_text(
                    yaml.safe_dump(mutated_deploy, sort_keys=False),
                    encoding="utf-8",
                )
                errs = val_mod.check_deployment_graceful_drain(no_grace_path)
                self.assertTrue(
                    any("terminationGracePeriodSeconds" in e for e in errs),
                    f"Esperado erro ao omitir terminationGracePeriodSeconds, obtido: {errs}",
                )

            with self.subTest("deployment_graceful_drain_low_termination_grace_period_fails"):
                mutated_deploy = yaml.safe_load(deploy_path.read_text(encoding="utf-8"))
                mutated_deploy["spec"]["template"]["spec"]["terminationGracePeriodSeconds"] = 10
                low_grace_path = tmp / "deployment-low-grace.yaml"
                low_grace_path.write_text(
                    yaml.safe_dump(mutated_deploy, sort_keys=False),
                    encoding="utf-8",
                )
                errs = val_mod.check_deployment_graceful_drain(low_grace_path)
                self.assertTrue(
                    any("terminationGracePeriodSeconds" in e for e in errs),
                    f"Esperado erro para terminationGracePeriodSeconds < 15, obtido: {errs}",
                )

            with self.subTest("deployment_graceful_drain_missing_prestop_fails"):
                mutated_deploy = yaml.safe_load(deploy_path.read_text(encoding="utf-8"))
                for container in mutated_deploy["spec"]["template"]["spec"].get("containers", []):
                    container.pop("lifecycle", None)
                no_prestop_path = tmp / "deployment-no-prestop.yaml"
                no_prestop_path.write_text(
                    yaml.safe_dump(mutated_deploy, sort_keys=False),
                    encoding="utf-8",
                )
                errs = val_mod.check_deployment_graceful_drain(no_prestop_path)
                self.assertTrue(
                    any("preStop" in e for e in errs),
                    f"Esperado erro ao omitir lifecycle.preStop, obtido: {errs}",
                )

        # 5. validate_cloud_manifests.py executa sem falhas
        val_res = subprocess.run(
            [sys.executable, "-B", str(validator_path)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            val_res.returncode,
            0,
            f"validate_cloud_manifests.py falhou:\nSTDOUT: {val_res.stdout}\nSTDERR: {val_res.stderr}",
        )

        # 5. Paridade entre DEFAULT_MIGRATION_DIRS e .github/workflows/multicloud-validate.yml (pull_request.paths)
        mig_script_path = ROOT / "scripts/check_sql_migrations_zero_downtime.py"
        spec = importlib.util.spec_from_file_location(
            "check_sql_migrations_zero_downtime", mig_script_path
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        mig_mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mig_mod
        try:
            spec.loader.exec_module(mig_mod)
        finally:
            sys.modules.pop(spec.name, None)
        default_migration_dirs = tuple(mig_mod.DEFAULT_MIGRATION_DIRS)
        self.assertGreaterEqual(len(default_migration_dirs), 5)

        multicloud_wf = yaml.safe_load(MULTICLOUD_WORKFLOW.read_text(encoding="utf-8"))
        on_section = multicloud_wf.get("on") or multicloud_wf.get(True) or {}
        pr_paths = set(on_section.get("pull_request", {}).get("paths", []))
        missing_migration_paths = [
            f"{mig_dir}/**" for mig_dir in default_migration_dirs if f"{mig_dir}/**" not in pr_paths
        ]
        self.assertEqual(
            missing_migration_paths,
            [],
            f"multicloud-validate.yml pull_request.paths omite diretórios de DEFAULT_MIGRATION_DIRS: {missing_migration_paths}",
        )

        # 6. SplitPgPoolsConfig em events_outbox.rs usa parse_pg_connect_options + connect_with (sem .connect direto)
        events_outbox_src = events_outbox_path.read_text(encoding="utf-8")
        self.assertIn(
            "parse_pg_connect_options",
            events_outbox_src,
            "events_outbox.rs deve construir PgConnectOptions via parse_pg_connect_options",
        )
        self.assertIn(
            "default_statement_cache_capacity",
            events_outbox_src,
            "events_outbox.rs deve aplicar default_statement_cache_capacity()",
        )
        self.assertIn(
            ".connect_with(",
            events_outbox_src,
            "SplitPgPoolsConfig::connect deve usar .connect_with(...) em vez de .connect(database_url)",
        )
        self.assertNotIn(
            ".connect(database_url)",
            events_outbox_src,
            "SplitPgPoolsConfig::connect não deve chamar .connect(database_url) direto sem statement_cache_capacity(0)",
        )

    def test_pg_dr_rehearsal_and_runbook_fail_closed_contract(self):
        cloud_dir = ROOT / "packaging/core/deploy/cloud"
        validator_path = cloud_dir / "validate_cloud_manifests.py"
        rehearsal_path = cloud_dir / "scripts/pg_dr_rehearsal.sh"
        runbook_path = cloud_dir / "RUNBOOK-SRE.md"

        val_spec = importlib.util.spec_from_file_location(
            "validate_cloud_manifests_dr_contract", validator_path
        )
        self.assertIsNotNone(val_spec)
        self.assertIsNotNone(val_spec.loader)
        val_mod = importlib.util.module_from_spec(val_spec)
        sys.modules[val_spec.name] = val_mod
        try:
            val_spec.loader.exec_module(val_mod)
        finally:
            sys.modules.pop(val_spec.name, None)

        self.assertEqual(
            val_mod.check_pg_dr_rehearsal_and_runbook(rehearsal_path, runbook_path),
            [],
            "pg_dr_rehearsal.sh e RUNBOOK-SRE.md devem atender ao contrato fail-closed de DR/RLS",
        )

        rehearsal_text = rehearsal_path.read_text(encoding="utf-8")
        runbook_text = runbook_path.read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            valid_rehearsal = tmp / "pg_dr_rehearsal.sh"
            valid_runbook = tmp / "RUNBOOK-SRE.md"
            valid_rehearsal.write_text(rehearsal_text, encoding="utf-8", newline="\n")
            valid_runbook.write_text(runbook_text, encoding="utf-8", newline="\n")

            with self.subTest("rehearsal_pg_restore_list_without_real_restore_fails"):
                bad_script = tmp / "rehearsal-list-only.sh"
                mutated = (
                    rehearsal_text.replace("CREATE DATABASE", "# removed create db")
                    .replace("pg_restore --dbname=", "pg_restore --list ")
                    .replace("--exit-on-error", "")
                )
                bad_script.write_text(mutated, encoding="utf-8", newline="\n")
                errs = val_mod.check_pg_dr_rehearsal_and_runbook(bad_script, valid_runbook)
                self.assertTrue(
                    any("pg_restore --list" in e for e in errs),
                    f"Esperado erro para pg_restore --list superficial, obtido: {errs}",
                )
                self.assertTrue(
                    any("CREATE DATABASE" in e for e in errs),
                    f"Esperado erro sem CREATE DATABASE, obtido: {errs}",
                )
                self.assertTrue(
                    any("--exit-on-error" in e for e in errs),
                    f"Esperado erro sem --exit-on-error, obtido: {errs}",
                )

            with self.subTest("rehearsal_missing_api_keys_rls_fails"):
                bad_script = tmp / "rehearsal-no-api-keys.sh"
                bad_script.write_text(
                    rehearsal_text.replace("'api_keys'", "'other_table'"),
                    encoding="utf-8",
                    newline="\n",
                )
                errs = val_mod.check_pg_dr_rehearsal_and_runbook(bad_script, valid_runbook)
                self.assertTrue(
                    any("api_keys" in e for e in errs),
                    f"Esperado erro ao omitir api_keys da asserção FORCE RLS, obtido: {errs}",
                )

            with self.subTest("rehearsal_missing_raise_exception_fails"):
                bad_script = tmp / "rehearsal-no-raise.sh"
                bad_script.write_text(
                    rehearsal_text.replace("RAISE EXCEPTION", "RAISE NOTICE"),
                    encoding="utf-8",
                    newline="\n",
                )
                errs = val_mod.check_pg_dr_rehearsal_and_runbook(bad_script, valid_runbook)
                self.assertTrue(
                    any("RAISE EXCEPTION" in e for e in errs),
                    f"Esperado erro sem RAISE EXCEPTION fail-closed, obtido: {errs}",
                )

            with self.subTest("rehearsal_missing_trap_cleanup_fails"):
                bad_script = tmp / "rehearsal-no-trap.sh"
                bad_script.write_text(
                    rehearsal_text.replace("trap cleanup EXIT", "# no cleanup trap"),
                    encoding="utf-8",
                    newline="\n",
                )
                errs = val_mod.check_pg_dr_rehearsal_and_runbook(bad_script, valid_runbook)
                self.assertTrue(
                    any("trap cleanup EXIT" in e for e in errs),
                    f"Esperado erro sem trap cleanup EXIT, obtido: {errs}",
                )

            with self.subTest("rehearsal_missing_evidence_schema_fails"):
                bad_script = tmp / "rehearsal-no-evidence.sh"
                bad_script.write_text(
                    rehearsal_text.replace("arkhe-cloud-pg-dr-rehearsal/v1", "legacy/v0"),
                    encoding="utf-8",
                    newline="\n",
                )
                errs = val_mod.check_pg_dr_rehearsal_and_runbook(bad_script, valid_runbook)
                self.assertTrue(
                    any("arkhe-cloud-pg-dr-rehearsal/v1" in e for e in errs),
                    f"Esperado erro sem schema arkhe-cloud-pg-dr-rehearsal/v1, obtido: {errs}",
                )

            with self.subTest("runbook_retired_billing_api_fails"):
                bad_runbook = tmp / "runbook-billing-api.md"
                bad_runbook.write_text(
                    runbook_text + "\n- Referência aposentada: `arkhe-billing-api`\n",
                    encoding="utf-8",
                    newline="\n",
                )
                errs = val_mod.check_pg_dr_rehearsal_and_runbook(valid_rehearsal, bad_runbook)
                self.assertTrue(
                    any("arkhe-billing-api" in e for e in errs),
                    f"Esperado erro ao citar arkhe-billing-api no runbook, obtido: {errs}",
                )

            with self.subTest("runbook_retired_001_migration_fails"):
                bad_runbook = tmp / "runbook-001-migration.md"
                bad_runbook.write_text(
                    runbook_text
                    + "\n- Referência aposentada: `migrations/001_cloud_billing_rls.sql`\n",
                    encoding="utf-8",
                    newline="\n",
                )
                errs = val_mod.check_pg_dr_rehearsal_and_runbook(valid_rehearsal, bad_runbook)
                self.assertTrue(
                    any("001_cloud_billing_rls.sql" in e for e in errs),
                    f"Esperado erro ao citar 001_cloud_billing_rls.sql no runbook, obtido: {errs}",
                )

    def test_cloud_networkpolicy_egress_ipblock_and_ingress_readyz_contract(self):
        cloud_dir = ROOT / "packaging/core/deploy/cloud"
        netpol_path = cloud_dir / "networkpolicy.yaml"
        ingress_path = cloud_dir / "ingress-tls-waf.yaml"
        validator_path = cloud_dir / "validate_cloud_manifests.py"

        for path in (netpol_path, ingress_path, validator_path):
            self.assertTrue(
                path.is_file(), f"Arquivo obrigatório ausente: {path.relative_to(ROOT)}"
            )
            self.assertNotIn(
                b"\r\n",
                path.read_bytes(),
                f"Arquivo contém terminadores CRLF: {path.relative_to(ROOT)}",
            )

        val_spec = importlib.util.spec_from_file_location(
            "validate_cloud_manifests_egress_readyz", validator_path
        )
        self.assertIsNotNone(val_spec)
        self.assertIsNotNone(val_spec.loader)
        val_mod = importlib.util.module_from_spec(val_spec)
        sys.modules[val_spec.name] = val_mod
        try:
            val_spec.loader.exec_module(val_mod)
        finally:
            sys.modules.pop(val_spec.name, None)

        required_except = {
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        }

        # 1. Manifestos reais atendem ao contrato de egress ipBlock e rota externa /readyz
        self.assertEqual(
            val_mod.check_networkpolicy_egress(netpol_path),
            [],
            "networkpolicy.yaml deve restringir egress TCP 443 via ipBlock com exceções RFC1918 + IMDS",
        )
        self.assertEqual(
            val_mod.check_ingress_probe_routes(ingress_path),
            [],
            "ingress-tls-waf.yaml deve expor /readyz (Exact) e não expor /health",
        )

        netpol_docs = [
            doc
            for doc in yaml.safe_load_all(netpol_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("kind") == "NetworkPolicy"
        ]
        netpols_by_name = {doc.get("metadata", {}).get("name"): doc for doc in netpol_docs}
        self.assertIn(
            "arkhe-verify-cloud-default-deny",
            netpols_by_name,
            "networkpolicy.yaml deve declarar NetworkPolicy/arkhe-verify-cloud-default-deny",
        )
        self.assertIn(
            "arkhe-verify-api-netpol",
            netpols_by_name,
            "networkpolicy.yaml deve declarar NetworkPolicy/arkhe-verify-api-netpol",
        )
        netpol_doc = netpols_by_name["arkhe-verify-api-netpol"]
        egress_rules = netpol_doc.get("spec", {}).get("egress", [])
        self.assertTrue(egress_rules, "networkpolicy.yaml deve declarar spec.egress não-vazio")
        for idx, rule in enumerate(egress_rules):
            self.assertTrue(
                rule.get("to"),
                f"Regra de egress #{idx} em networkpolicy.yaml não pode omitir bloco 'to:'",
            )

        https_rules = [
            rule
            for rule in egress_rules
            if any(p.get("port") == 443 for p in rule.get("ports", []))
        ]
        self.assertEqual(len(https_rules), 1, "Esperada exatamente uma regra de egress TCP 443")
        https_ip_blocks = [
            peer["ipBlock"] for peer in https_rules[0].get("to", []) if "ipBlock" in peer
        ]
        self.assertTrue(
            https_ip_blocks,
            "Regra de egress TCP 443 deve definir to[].ipBlock explícito",
        )
        self.assertEqual(https_ip_blocks[0].get("cidr"), "0.0.0.0/0")
        self.assertTrue(
            required_except.issubset(set(https_ip_blocks[0].get("except", []))),
            f"ipBlock.except em TCP 443 deve excluir {sorted(required_except)}",
        )

        ingress_doc = yaml.safe_load(ingress_path.read_text(encoding="utf-8"))
        ingress_paths = {
            entry["path"]: (entry.get("pathType"), entry["backend"]["service"]["name"])
            for rule in ingress_doc.get("spec", {}).get("rules", [])
            for entry in rule.get("http", {}).get("paths", [])
        }
        self.assertNotIn(
            "/health",
            ingress_paths,
            "ingress-tls-waf.yaml não deve expor /health externamente",
        )
        self.assertEqual(
            ingress_paths.get("/readyz"),
            ("Exact", "arkhe-verify-api"),
            "ingress-tls-waf.yaml deve rotear /readyz (Exact) para arkhe-verify-api",
        )

        # 2. Testes negativos / consumidor (fail-closed) ao deletar os controles
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            def _load_netpol_docs() -> list[dict]:
                return [
                    doc
                    for doc in yaml.safe_load_all(netpol_path.read_text(encoding="utf-8"))
                    if isinstance(doc, dict)
                ]

            with self.subTest("default_deny_removed_fails"):
                mutated_docs = [
                    doc
                    for doc in _load_netpol_docs()
                    if doc.get("metadata", {}).get("name") != "arkhe-verify-cloud-default-deny"
                ]
                mutated_path = tmp / "netpol-no-default-deny.yaml"
                mutated_path.write_text(
                    yaml.safe_dump_all(mutated_docs, sort_keys=False), encoding="utf-8"
                )
                errs = val_mod.check_networkpolicy_egress(mutated_path)
                self.assertTrue(
                    any("arkhe-verify-cloud-default-deny" in e for e in errs),
                    f"Esperado erro ao remover arkhe-verify-cloud-default-deny, obtido: {errs}",
                )

            with self.subTest("api_egress_direct_5432_bypass_fails"):
                mutated_docs = _load_netpol_docs()
                for doc in mutated_docs:
                    if doc.get("metadata", {}).get("name") == "arkhe-verify-api-netpol":
                        doc["spec"]["egress"].append(
                            {
                                "to": [
                                    {
                                        "podSelector": {
                                            "matchLabels": {"cnpg.io/cluster": "arkhe-postgres"}
                                        }
                                    }
                                ],
                                "ports": [{"protocol": "TCP", "port": 5432}],
                            }
                        )
                mutated_path = tmp / "netpol-api-5432-bypass.yaml"
                mutated_path.write_text(
                    yaml.safe_dump_all(mutated_docs, sort_keys=False), encoding="utf-8"
                )
                errs = val_mod.check_networkpolicy_egress(mutated_path)
                self.assertTrue(
                    any("5432" in e for e in errs),
                    f"Esperado erro ao adicionar egress direto :5432 na API, obtido: {errs}",
                )

            with self.subTest("egress_rule_omitting_to_fails"):
                mutated_docs = _load_netpol_docs()
                for doc in mutated_docs:
                    if doc.get("metadata", {}).get("name") == "arkhe-verify-api-netpol":
                        for rule in doc["spec"]["egress"]:
                            if any(p.get("port") == 443 for p in rule.get("ports", [])):
                                rule.pop("to", None)
                mutated_path = tmp / "netpol-no-to.yaml"
                mutated_path.write_text(
                    yaml.safe_dump_all(mutated_docs, sort_keys=False), encoding="utf-8"
                )
                errs = val_mod.check_networkpolicy_egress(mutated_path)
                self.assertTrue(
                    any("'to'" in e for e in errs),
                    f"Esperado erro ao omitir 'to:' em regra de egress, obtido: {errs}",
                )

            for blocked_cidr in sorted(required_except):
                with self.subTest(missing_except_cidr=blocked_cidr):
                    mutated_docs = _load_netpol_docs()
                    for doc in mutated_docs:
                        if doc.get("metadata", {}).get("name") == "arkhe-verify-api-netpol":
                            for rule in doc["spec"]["egress"]:
                                if any(p.get("port") == 443 for p in rule.get("ports", [])):
                                    for peer in rule.get("to", []):
                                        if "ipBlock" in peer:
                                            peer["ipBlock"]["except"] = [
                                                c
                                                for c in peer["ipBlock"].get("except", [])
                                                if c != blocked_cidr
                                            ]
                    mutated_path = tmp / f"netpol-missing-{blocked_cidr.replace('/', '_')}.yaml"
                    mutated_path.write_text(
                        yaml.safe_dump_all(mutated_docs, sort_keys=False), encoding="utf-8"
                    )
                    errs = val_mod.check_networkpolicy_egress(mutated_path)
                    self.assertTrue(
                        any(blocked_cidr in e for e in errs),
                        f"Esperado erro ao remover {blocked_cidr} de ipBlock.except, obtido: {errs}",
                    )

            with self.subTest("ingress_exposing_health_fails"):
                mutated = yaml.safe_load(ingress_path.read_text(encoding="utf-8"))
                for rule in mutated["spec"]["rules"]:
                    for entry in rule["http"]["paths"]:
                        if entry["path"] == "/readyz":
                            entry["path"] = "/health"
                mutated_path = tmp / "ingress-health.yaml"
                mutated_path.write_text(yaml.safe_dump(mutated, sort_keys=False), encoding="utf-8")
                errs = val_mod.check_ingress_probe_routes(mutated_path)
                self.assertTrue(
                    any("/health" in e for e in errs) and any("/readyz" in e for e in errs),
                    f"Esperado erro ao expor /health em vez de /readyz, obtido: {errs}",
                )

            with self.subTest("ingress_pqc_tls_contract_passes_on_real_manifest"):
                self.assertEqual(
                    val_mod.check_ingress_pqc_tls_contract(ingress_path),
                    [],
                    "ingress-tls-waf.yaml deve cumprir TLS 1.3 + X25519MLKEM768 + rotação curta cert-manager",
                )

            with self.subTest("ingress_missing_x25519mlkem768_fails_closed"):
                mutated = yaml.safe_load(ingress_path.read_text(encoding="utf-8"))
                mutated["metadata"]["annotations"][
                    "nginx.ingress.kubernetes.io/server-snippet"
                ] = "ssl_ecdh_curve X25519:prime256v1;\n"
                mutated_path = tmp / "ingress-no-pqc-kem.yaml"
                mutated_path.write_text(yaml.safe_dump(mutated, sort_keys=False), encoding="utf-8")
                errs = val_mod.check_ingress_pqc_tls_contract(mutated_path)
                self.assertTrue(
                    any("X25519MLKEM768" in e for e in errs),
                    f"Esperado erro fail-closed ao remover X25519MLKEM768, obtido: {errs}",
                )

            with self.subTest("ingress_long_cert_duration_and_no_key_rotation_fails_closed"):
                mutated = yaml.safe_load(ingress_path.read_text(encoding="utf-8"))
                mutated["metadata"]["annotations"]["cert-manager.io/duration"] = "2160h"
                mutated["metadata"]["annotations"].pop(
                    "cert-manager.io/private-key-rotation-policy", None
                )
                mutated_path = tmp / "ingress-long-cert.yaml"
                mutated_path.write_text(yaml.safe_dump(mutated, sort_keys=False), encoding="utf-8")
                errs = val_mod.check_ingress_pqc_tls_contract(mutated_path)
                self.assertTrue(
                    any("duration" in e for e in errs)
                    and any("private-key-rotation-policy" in e for e in errs),
                    f"Esperado erro fail-closed para certificado longo sem rotação Always, obtido: {errs}",
                )

            with self.subTest("ingress_missing_readyz_fails"):
                mutated = yaml.safe_load(ingress_path.read_text(encoding="utf-8"))
                for rule in mutated["spec"]["rules"]:
                    rule["http"]["paths"] = [
                        entry for entry in rule["http"]["paths"] if entry["path"] != "/readyz"
                    ]
                mutated_path = tmp / "ingress-no-readyz.yaml"
                mutated_path.write_text(yaml.safe_dump(mutated, sort_keys=False), encoding="utf-8")
                errs = val_mod.check_ingress_probe_routes(mutated_path)
                self.assertTrue(
                    any("/readyz" in e for e in errs),
                    f"Esperado erro ao omitir /readyz no Ingress, obtido: {errs}",
                )

    def test_arkhe_service_and_cloud_deployment_graceful_shutdown_contract(self):
        deploy_path = ROOT / "packaging/core/deploy/cloud/deployment.yaml"
        validator_path = ROOT / "packaging/core/deploy/cloud/validate_cloud_manifests.py"

        for path in (
            ARKHE_SERVICE_SCHEMA,
            ARKHE_SERVICE_VALUES,
            ARKHE_SERVICE_WORKLOAD,
            deploy_path,
            validator_path,
        ):
            self.assertTrue(
                path.is_file(), f"Arquivo obrigatório ausente: {path.relative_to(ROOT)}"
            )
            self.assertNotIn(
                b"\r\n",
                path.read_bytes(),
                f"Arquivo contém terminadores CRLF: {path.relative_to(ROOT)}",
            )

        # 1. Contrato JSON Schema fechado para `lifecycle` em values.schema.json
        schema = json.loads(ARKHE_SERVICE_SCHEMA.read_text(encoding="utf-8"))
        self.assertIn(
            "lifecycle",
            schema.get("required", []),
            "values.schema.json deve exigir o bloco `lifecycle` na raiz",
        )
        lifecycle_schema = schema.get("properties", {}).get("lifecycle")
        self.assertIsInstance(
            lifecycle_schema,
            dict,
            "values.schema.json deve declarar properties.lifecycle",
        )
        self.assertIs(
            lifecycle_schema.get("additionalProperties"),
            False,
            "values.schema.json properties.lifecycle deve ser objeto fechado (additionalProperties: false)",
        )
        self.assertEqual(
            set(lifecycle_schema.get("required", [])),
            {"terminationGracePeriodSeconds", "preStopSleepSeconds"},
        )

        term_prop = lifecycle_schema["properties"]["terminationGracePeriodSeconds"]
        self.assertEqual(term_prop.get("type"), "integer")
        self.assertEqual(term_prop.get("minimum"), 15)
        self.assertEqual(term_prop.get("maximum"), 300)

        sleep_prop = lifecycle_schema["properties"]["preStopSleepSeconds"]
        self.assertEqual(sleep_prop.get("type"), "integer")
        self.assertEqual(sleep_prop.get("minimum"), 1)
        self.assertEqual(sleep_prop.get("maximum"), 60)

        # 2. Defaults em values.yaml e validação positiva/negativa no schema completo
        values = yaml.safe_load(ARKHE_SERVICE_VALUES.read_text(encoding="utf-8"))
        aws_values = yaml.safe_load(ARKHE_SERVICE_VALUES_AWS.read_text(encoding="utf-8"))
        lifecycle_values = values.get("lifecycle")
        self.assertIsInstance(
            lifecycle_values,
            dict,
            "values.yaml deve declarar o bloco padrão `lifecycle`",
        )
        self.assertEqual(lifecycle_values.get("terminationGracePeriodSeconds"), 35)
        self.assertEqual(lifecycle_values.get("preStopSleepSeconds"), 5)

        valid_doc = {
            **values,
            "admissionPolicy": aws_values["admissionPolicy"],
        }
        jsonschema.validate(instance=valid_doc, schema=schema)

        # Fronteiras válidas onde terminationGracePeriodSeconds > preStopSleepSeconds
        for valid_lifecycle in (
            {"terminationGracePeriodSeconds": 15, "preStopSleepSeconds": 14},
            {"terminationGracePeriodSeconds": 61, "preStopSleepSeconds": 60},
            {"terminationGracePeriodSeconds": 300, "preStopSleepSeconds": 60},
        ):
            with self.subTest(valid_lifecycle=valid_lifecycle):
                jsonschema.validate(instance=valid_lifecycle, schema=lifecycle_schema)

        # Casos negativos (fail-closed) no schema
        without_lifecycle = {k: v for k, v in valid_doc.items() if k != "lifecycle"}
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(instance=without_lifecycle, schema=schema)

        invalid_lifecycles = (
            {"terminationGracePeriodSeconds": 14, "preStopSleepSeconds": 5},
            {"terminationGracePeriodSeconds": 301, "preStopSleepSeconds": 5},
            {"terminationGracePeriodSeconds": 35, "preStopSleepSeconds": 0},
            {"terminationGracePeriodSeconds": 35, "preStopSleepSeconds": 61},
            {"terminationGracePeriodSeconds": 15, "preStopSleepSeconds": 15},
            {"terminationGracePeriodSeconds": 20, "preStopSleepSeconds": 25},
            {"terminationGracePeriodSeconds": 60, "preStopSleepSeconds": 60},
            {
                "terminationGracePeriodSeconds": 35,
                "preStopSleepSeconds": 5,
                "unexpectedField": True,
            },
        )
        for bad_lifecycle in invalid_lifecycles:
            with self.subTest(invalid_lifecycle=bad_lifecycle):
                with self.assertRaises(jsonschema.ValidationError):
                    jsonschema.validate(instance=bad_lifecycle, schema=lifecycle_schema)

        # 3. Template arkhe-service/templates/workload.yaml: PodSpec + preStop.sleep em service e pgbouncer
        workload_tpl = ARKHE_SERVICE_WORKLOAD.read_text(encoding="utf-8")
        self.assertIn(
            "terminationGracePeriodSeconds: {{ $termGrace }}",
            workload_tpl,
            "workload.yaml deve emitir terminationGracePeriodSeconds no PodSpec",
        )
        self.assertIn(
            "ge $preStopSleep $termGrace",
            workload_tpl,
            "workload.yaml deve falhar fechado quando preStopSleepSeconds >= terminationGracePeriodSeconds",
        )
        self.assertGreaterEqual(
            workload_tpl.count("seconds: {{ $preStopSleep }}"),
            2,
            "workload.yaml deve emitir lifecycle.preStop.sleep.seconds tanto no container service quanto no sidecar pgbouncer",
        )
        self.assertNotIn(
            "preStop:\n          exec:",
            workload_tpl,
            "workload.yaml deve usar preStop.sleep nativo (compatível com imagens distroless), não exec",
        )

        # Renderização real via helm template quando disponível no ambiente
        helm = shutil.which("helm")
        if helm:
            chart_dir = ROOT / "ops/multicloud/charts/arkhe-service"
            dummy_digest = "sha256:" + "a" * 64
            base_args = [
                helm,
                "template",
                "arkhe-graceful",
                str(chart_dir),
                "-f",
                str(ARKHE_SERVICE_VALUES_AWS),
                "--set",
                "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
                "--set",
                f"image.digest={dummy_digest}",
                "--set",
                "configSecret=arkhe-runtime",
                "--set",
                "pgbouncer.enabled=true",
                "--set",
                f"pgbouncer.image.digest={dummy_digest}",
                "--set",
                "pgbouncer.dbHost=arkhe-postgres-rw",
                "--set",
                "pgbouncer.dbSecretName=arkhe-pg-creds",
            ]
            res = subprocess.run(base_args, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            rendered_docs = [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict)]
            dep = next(d for d in rendered_docs if d.get("kind") == "Deployment")
            pod_spec = dep["spec"]["template"]["spec"]
            self.assertEqual(pod_spec.get("terminationGracePeriodSeconds"), 35)
            by_name = {c["name"]: c for c in pod_spec["containers"]}
            self.assertEqual(by_name["service"]["lifecycle"]["preStop"]["sleep"]["seconds"], 5)
            self.assertEqual(by_name["pgbouncer"]["lifecycle"]["preStop"]["sleep"]["seconds"], 5)

            bad_res = subprocess.run(
                [
                    *base_args,
                    "--set",
                    "lifecycle.terminationGracePeriodSeconds=15",
                    "--set",
                    "lifecycle.preStopSleepSeconds=15",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                bad_res.returncode,
                0,
                "helm template deve falhar quando preStopSleepSeconds >= terminationGracePeriodSeconds",
            )

        # 4. Manifesto cloud deployment.yaml e validador fail-closed
        deploy = yaml.safe_load(deploy_path.read_text(encoding="utf-8"))
        cloud_pod_spec = deploy["spec"]["template"]["spec"]
        self.assertEqual(cloud_pod_spec.get("terminationGracePeriodSeconds"), 35)
        verify_container = next(
            c for c in cloud_pod_spec["containers"] if c.get("name") == "verify"
        )
        self.assertEqual(
            verify_container.get("lifecycle", {})
            .get("preStop", {})
            .get("sleep", {})
            .get("seconds"),
            5,
        )

        val_spec = importlib.util.spec_from_file_location(
            "validate_cloud_manifests_graceful_shutdown", validator_path
        )
        self.assertIsNotNone(val_spec)
        self.assertIsNotNone(val_spec.loader)
        val_mod = importlib.util.module_from_spec(val_spec)
        sys.modules[val_spec.name] = val_mod
        try:
            val_spec.loader.exec_module(val_mod)
        finally:
            sys.modules.pop(val_spec.name, None)

        self.assertEqual(val_mod.check_deployment_graceful_shutdown(deploy_path), [])

    def test_cloud_deployment_manifests_contract(self):
        cloud_dir = ROOT / "packaging/core/deploy/cloud"
        hpa_pdb_path = cloud_dir / "hpa-pdb.yaml"
        validator_path = cloud_dir / "validate_cloud_manifests.py"

        for path in (hpa_pdb_path, validator_path):
            self.assertTrue(
                path.is_file(), f"Arquivo obrigatório ausente: {path.relative_to(ROOT)}"
            )
            self.assertNotIn(
                b"\r\n",
                path.read_bytes(),
                f"Arquivo contém terminadores CRLF: {path.relative_to(ROOT)}",
            )

        val_spec = importlib.util.spec_from_file_location(
            "validate_cloud_manifests_hpa_stability", validator_path
        )
        self.assertIsNotNone(val_spec)
        self.assertIsNotNone(val_spec.loader)
        val_mod = importlib.util.module_from_spec(val_spec)
        sys.modules[val_spec.name] = val_mod
        try:
            val_spec.loader.exec_module(val_mod)
        finally:
            sys.modules.pop(val_spec.name, None)

        # 1. Contrato positivo no manifesto real hpa-pdb.yaml
        self.assertEqual(
            val_mod.check_hpa_scale_down_stability(hpa_pdb_path),
            [],
            "hpa-pdb.yaml deve declarar spec.behavior.scaleDown.stabilizationWindowSeconds em [60, 3600]",
        )
        hpa_docs = [
            doc
            for doc in yaml.safe_load_all(hpa_pdb_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict)
        ]
        hpa = next((d for d in hpa_docs if d.get("kind") == "HorizontalPodAutoscaler"), None)
        self.assertIsNotNone(hpa, "hpa-pdb.yaml deve declarar HorizontalPodAutoscaler")
        scale_down = hpa.get("spec", {}).get("behavior", {}).get("scaleDown", {})
        window = scale_down.get("stabilizationWindowSeconds")
        self.assertIsInstance(window, int)
        self.assertNotIsInstance(window, bool)
        self.assertGreaterEqual(window, 60)
        self.assertLessEqual(window, 3600)
        self.assertEqual(window, 300)

        # 2. Testes negativos (fail-closed) para ausência ou valores fora de [60, 3600]
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            def _write_hpa_variant(filename: str, mutator) -> Path:
                docs = [
                    doc
                    for doc in yaml.safe_load_all(hpa_pdb_path.read_text(encoding="utf-8"))
                    if isinstance(doc, dict)
                ]
                for doc in docs:
                    if doc.get("kind") == "HorizontalPodAutoscaler":
                        mutator(doc)
                target = tmp / filename
                target.write_text(
                    yaml.safe_dump_all(docs, sort_keys=False),
                    encoding="utf-8",
                )
                return target

            with self.subTest("hpa_missing_behavior_fails"):
                path = _write_hpa_variant(
                    "hpa-no-behavior.yaml",
                    lambda d: d["spec"].pop("behavior", None),
                )
                errs = val_mod.check_hpa_scale_down_stability(path)
                self.assertTrue(
                    any("stabilizationWindowSeconds" in e for e in errs),
                    f"Esperado erro ao omitir spec.behavior, obtido: {errs}",
                )

            with self.subTest("hpa_missing_scaledown_fails"):
                path = _write_hpa_variant(
                    "hpa-no-scaledown.yaml",
                    lambda d: d["spec"].update({"behavior": {}}),
                )
                errs = val_mod.check_hpa_scale_down_stability(path)
                self.assertTrue(
                    any("stabilizationWindowSeconds" in e for e in errs),
                    f"Esperado erro ao omitir behavior.scaleDown, obtido: {errs}",
                )

            for label, bad_value in (
                ("zero", 0),
                ("below_min_30", 30),
                ("above_max_3601", 3601),
                ("bool_true", True),
                ("string_300", "300"),
            ):
                with self.subTest(f"hpa_invalid_window_{label}_fails"):
                    path = _write_hpa_variant(
                        f"hpa-bad-{label}.yaml",
                        lambda d, v=bad_value: d["spec"].update(
                            {"behavior": {"scaleDown": {"stabilizationWindowSeconds": v}}}
                        ),
                    )
                    errs = val_mod.check_hpa_scale_down_stability(path)
                    self.assertTrue(
                        any("stabilizationWindowSeconds" in e for e in errs),
                        f"Esperado erro para stabilizationWindowSeconds={bad_value!r}, obtido: {errs}",
                    )

            # 3. Fallback regex fail-closed quando PyYAML não está disponível
            orig_yaml = sys.modules.get("yaml")
            sys.modules["yaml"] = None  # type: ignore[assignment]
            try:
                self.assertEqual(
                    val_mod.check_hpa_scale_down_stability(hpa_pdb_path),
                    [],
                    "Fallback regex deve aprovar hpa-pdb.yaml válido sem PyYAML",
                )
                no_behavior_path = tmp / "hpa-no-behavior.yaml"
                self.assertTrue(
                    any(
                        "stabilizationWindowSeconds" in e
                        for e in val_mod.check_hpa_scale_down_stability(no_behavior_path)
                    ),
                    "Fallback regex deve falhar fechado quando behavior.scaleDown estiver ausente",
                )
                low_window_path = tmp / "hpa-bad-below_min_30.yaml"
                self.assertTrue(
                    any(
                        "stabilizationWindowSeconds" in e
                        for e in val_mod.check_hpa_scale_down_stability(low_window_path)
                    ),
                    "Fallback regex deve falhar fechado quando stabilizationWindowSeconds < 60",
                )
            finally:
                if orig_yaml is None:
                    sys.modules.pop("yaml", None)
                else:
                    sys.modules["yaml"] = orig_yaml

    def test_multicloud_workflow_covers_wormgraph_transitive_cargo_deps(self):
        """Garante que pull_request.paths de multicloud-validate.yml cubra todos os crates locais transitivos de evidence/arkhe-wormgraph."""
        wormgraph_dir = "evidence/arkhe-wormgraph"
        transitive_deps = _resolve_transitive_local_cargo_deps(ROOT, wormgraph_dir)
        self.assertIn(
            "storage/sql/crates/arkhe-sql",
            transitive_deps,
            "Fecho transitivo de evidence/arkhe-wormgraph deve incluir storage/sql/crates/arkhe-sql",
        )
        self.assertIn(
            "storage/sql/crates/arkhe-sql-pool",
            transitive_deps,
            "Fecho transitivo de evidence/arkhe-wormgraph deve incluir storage/sql/crates/arkhe-sql-pool",
        )

        multicloud_wf = yaml.safe_load(MULTICLOUD_WORKFLOW.read_text(encoding="utf-8"))
        self.assertIsInstance(multicloud_wf, dict)
        on_section = multicloud_wf.get("on") if "on" in multicloud_wf else multicloud_wf.get(True)
        self.assertIsInstance(on_section, dict)
        pr_paths = on_section.get("pull_request", {}).get("paths", [])
        self.assertIsInstance(pr_paths, list)
        self.assertGreater(len(pr_paths), 0)

        missing_deps = [
            f"{dep_dir}/**"
            for dep_dir in sorted(transitive_deps)
            if not _crate_dir_covered_by_workflow_paths(dep_dir, pr_paths)
        ]
        self.assertEqual(
            missing_deps,
            [],
            "multicloud-validate.yml pull_request.paths omite dependências Cargo locais transitivas "
            f"de {wormgraph_dir}: {missing_deps}. Atualize via validate_workflows.py --fix-paths.",
        )

        # Verificação negativa (fail-closed): remover arkhe-sql-pool/** deve quebrar a cobertura.
        without_sql_pool = [
            p
            for p in pr_paths
            if not _crate_dir_covered_by_workflow_paths("storage/sql/crates/arkhe-sql-pool", [p])
        ]
        self.assertFalse(
            _crate_dir_covered_by_workflow_paths(
                "storage/sql/crates/arkhe-sql-pool", without_sql_pool
            ),
            "Verificador de cobertura deve sinalizar omissão quando storage/sql/crates/arkhe-sql-pool/** é removido",
        )


if __name__ == "__main__":
    unittest.main()
