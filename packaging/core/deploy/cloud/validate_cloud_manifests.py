#!/usr/bin/env python3
"""Validate managed cloud Kubernetes manifests and PostgreSQL RLS/append-only migration."""

import hashlib
import re
import sys
import tomllib
from pathlib import Path

CLOUD_DIR = Path(__file__).resolve().parent
REPO_ROOT = CLOUD_DIR.parents[3]
_MULTICLOUD_SCRIPTS_DIR = str(REPO_ROOT / "ops" / "multicloud" / "scripts")
if _MULTICLOUD_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _MULTICLOUD_SCRIPTS_DIR)

from strict_io import StrictParseError, strict_json_load_object  # noqa: E402

CLOUD_MIGRATIONS_REL = "packaging/core/deploy/cloud/migrations"
RUST_BUILDER_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--\S+\s+)*(?:docker\.io/library/)?rust:([^\s@]+)",
    re.IGNORECASE,
)
IMAGE_LINE_RE = re.compile(r"^\s*(?:-\s*)?image:\s*(.*)$")
IMAGE_DIGEST_RE = re.compile(r"@sha256:[a-f0-9]{64}$")
PINNED_IMAGE_MANIFESTS = (
    "deployment.yaml",
    "nats-jetstream.yaml",
)
CONTAINER_TOOLCHAIN_FILES = (
    "packaging/core/deploy/Dockerfile",
    "packaging/sandbox/Containerfile",
    "ops/solana-swap-firewall/Dockerfile.gateway",
    "ops/health-agent/Dockerfile",
    "ops/runtime/Dockerfile",
)

REQUIRED_MANIFESTS = [
    "kustomization.yaml",
    "deployment.yaml",
    "service.yaml",
    "hpa-pdb.yaml",
    "ingress-tls-waf.yaml",
    "networkpolicy.yaml",
    "nats-jetstream.yaml",
    "postgres-ha.yaml",
    "monitoring.yaml",
]

RETIRED_MANIFESTS = [
    "billing-deployment.yaml",
    "billing-service.yaml",
    "billing-hpa-pdb.yaml",
    "billing-networkpolicy.yaml",
]

REQUIRED_DR_RLS_TABLES = (
    "provenance_observations",
    "billing_meter_events",
    "stripe_webhook_events",
    "tenant_billing_accounts",
    "stripe_invoices",
    "revoked_tokens",
    "api_keys",
)
RETIRED_001_MIGRATION_RE = re.compile(r"(?<![0-9])001_cloud_billing_rls\.sql")
REQUIRED_EGRESS_EXCEPT_CIDRS = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
)


def check_container_rust_toolchain_parity(repo_root: Path = REPO_ROOT) -> list[str]:
    """Fail closed if any container Rust builder FROM tag diverges from rust-toolchain.toml."""
    errors: list[str] = []
    toolchain_path = repo_root / "rust-toolchain.toml"
    if not toolchain_path.is_file():
        return ["missing rust-toolchain.toml"]
    try:
        toolchain_data = tomllib.loads(toolchain_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return [f"invalid rust-toolchain.toml: {exc}"]

    channel = toolchain_data.get("toolchain", {}).get("channel")
    if not isinstance(channel, str) or not channel.strip():
        return ["rust-toolchain.toml missing non-empty [toolchain].channel"]
    channel = channel.strip()

    for rel_path in CONTAINER_TOOLCHAIN_FILES:
        container_path = repo_root / rel_path
        if not container_path.is_file():
            errors.append(f"missing container file for rust toolchain parity: {rel_path}")
            continue
        found_rust_from = False
        for lineno, raw_line in enumerate(
            container_path.read_text(encoding="utf-8").splitlines(),
            start=1,
        ):
            match = RUST_BUILDER_FROM_RE.match(raw_line)
            if not match:
                continue
            found_rust_from = True
            tag = match.group(1)
            version_part = tag.split("-", 1)[0]
            if version_part != channel:
                errors.append(
                    f"container rust toolchain drift in {rel_path}:{lineno}: "
                    f"found rust:{tag}, expected channel {channel} from rust-toolchain.toml"
                )
        if not found_rust_from:
            errors.append(f"no Rust builder FROM line found in {rel_path}")
    return errors


def check_migration_prefixes(migrations_dir: Path) -> list[str]:
    """Fail closed if any SQL migration lacks a numeric prefix before '_' or shares a version."""
    errors: list[str] = []
    seen: dict[int, str] = {}
    for path in sorted(migrations_dir.glob("*.sql")):
        name = path.name
        prefix, sep, _ = name.partition("_")
        if not sep or not prefix or not (prefix.isascii() and prefix.isdigit()):
            errors.append(f'migration missing numeric prefix before "_": {name}')
            continue
        version = int(prefix)
        if version in seen:
            errors.append(
                f"duplicate migration numeric prefix {version}: {seen[version]} and {name}"
            )
        else:
            seen[version] = name
    return errors


def _extract_compose_postgres_volumes(compose_text: str) -> list[str]:
    """Extract volume mount strings declared under services.postgres.volumes in compose.yaml."""
    volumes: list[str] = []
    in_services = False
    in_postgres = False
    in_volumes = False
    volumes_indent = -1

    for raw_line in compose_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            in_services = stripped == "services:"
            in_postgres = False
            in_volumes = False
            continue

        if not in_services:
            continue

        if indent == 2 and stripped.endswith(":"):
            in_postgres = stripped == "postgres:"
            in_volumes = False
            continue

        if not in_postgres:
            continue

        if in_volumes:
            if indent <= volumes_indent:
                in_volumes = False
            elif stripped.startswith("- "):
                volumes.append(stripped[2:].strip().strip("'\""))
                continue

        if stripped.startswith("volumes:"):
            rest = stripped.split(":", 1)[1].strip()
            if rest.startswith("[") and rest.endswith("]"):
                inner = rest[1:-1].strip()
                if inner:
                    for item in inner.split(","):
                        entry = item.strip().strip("'\"")
                        if entry:
                            volumes.append(entry)
            else:
                in_volumes = True
                volumes_indent = indent

    return volumes


def check_compose_initdb(compose_path: Path) -> list[str]:
    """Fail closed if compose.yaml lacks a read-only /docker-entrypoint-initdb.d mount or ordered SQL."""
    errors: list[str] = []
    if not compose_path.is_file():
        return [f"missing compose file: {compose_path}"]

    volumes = _extract_compose_postgres_volumes(compose_path.read_text(encoding="utf-8"))
    initdb_mounts: list[tuple[str, str]] = []
    for entry in volumes:
        parts = entry.split(":")
        if len(parts) >= 2 and parts[1].strip() == "/docker-entrypoint-initdb.d":
            mode = parts[2].strip() if len(parts) >= 3 else ""
            initdb_mounts.append((parts[0].strip(), mode))

    if not initdb_mounts:
        return [f"{compose_path.name} postgres service must mount /docker-entrypoint-initdb.d:ro"]

    for source_rel, mode in initdb_mounts:
        if mode != "ro":
            errors.append(
                f"{compose_path.name} /docker-entrypoint-initdb.d mount must be read-only (:ro), got {mode or 'rw'}"
            )
        initdb_dir = (compose_path.parent / source_rel).resolve()
        if not initdb_dir.is_dir():
            errors.append(
                f"{compose_path.name} initdb mount source does not exist or is not a directory: {source_rel}"
            )
            continue
        sql_files = sorted(initdb_dir.glob("*.sql"))
        if not sql_files:
            errors.append(
                f"{compose_path.name} initdb directory contains no .sql files: {source_rel}"
            )
            continue
        errors.extend(check_migration_prefixes(initdb_dir))
        combined_sql = "\n".join(p.read_text(encoding="utf-8") for p in sql_files)
        for required_symbol in ("revoked_tokens", "arkhe_list_active_revoked_tokens"):
            if required_symbol not in combined_sql:
                errors.append(
                    f"{compose_path.name} initdb SQL in {source_rel} missing required definition: {required_symbol}"
                )

    return errors


def check_pinned_manifest_images(manifest_path: Path) -> list[str]:
    """Fail closed if any container image in a manifest lacks an immutable @sha256:<64-hex> digest."""
    errors: list[str] = []
    if not manifest_path.is_file():
        return [f"missing manifest for image digest check: {manifest_path.name}"]

    found_images = 0
    for lineno, raw_line in enumerate(
        manifest_path.read_text(encoding="utf-8").splitlines(),
        start=1,
    ):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = IMAGE_LINE_RE.match(raw_line)
        if not match:
            continue
        found_images += 1
        image_ref = match.group(1).strip()
        if image_ref and image_ref[0] in ("'", '"'):
            quote = image_ref[0]
            end_idx = image_ref.find(quote, 1)
            if end_idx != -1:
                image_ref = image_ref[1:end_idx]
        else:
            image_ref = image_ref.split(" #", 1)[0].strip()
        if not IMAGE_DIGEST_RE.search(image_ref):
            errors.append(
                f"{manifest_path.name}:{lineno} image must be pinned with immutable "
                f"@sha256:<64-hex> digest (got: {image_ref!r})"
            )

    if found_images == 0:
        errors.append(f"{manifest_path.name} missing container image declaration")
    return errors


def parse_ingress_routes(ingress_text: str) -> dict[str, tuple[str, str]]:
    """Extract (path -> (pathType, service_name)) pairs from ingress-tls-waf.yaml."""
    routes: dict[str, tuple[str, str]] = {}
    current_path = None
    current_type = None
    in_service = False
    for raw_line in ingress_text.splitlines():
        line = raw_line.strip()
        if line.startswith("- path:"):
            current_path = line.split(":", 1)[1].strip()
            current_type = None
            in_service = False
        elif line.startswith("pathType:") and current_path is not None:
            current_type = line.split(":", 1)[1].strip()
        elif line == "service:":
            in_service = True
        elif in_service and line.startswith("name:") and current_path is not None:
            svc = line.split(":", 1)[1].strip()
            routes[current_path] = (current_type or "", svc)
            in_service = False
    return routes


def check_postgres_ha_multi_az_parity(pg_ha_path: Path) -> list[str]:
    """Validate multi-AZ HA parity on CNPG Cluster and Pooler in postgres-ha.yaml."""
    errors: list[str] = []
    if not pg_ha_path.is_file():
        return [f"missing manifest: {pg_ha_path.name}"]

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return errors

    docs = [
        doc
        for doc in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
        if isinstance(doc, dict)
    ]
    by_kind = {doc.get("kind"): doc for doc in docs}

    cluster = by_kind.get("Cluster")
    if not isinstance(cluster, dict):
        errors.append("postgres-ha.yaml missing Cluster document")
    else:
        cluster_spec = cluster.get("spec") or {}
        affinity = cluster_spec.get("affinity") or {}
        if affinity.get("enablePodAntiAffinity") is not True:
            errors.append(
                "postgres-ha.yaml Cluster.spec.affinity.enablePodAntiAffinity must be true"
            )
        if affinity.get("topologyKey") != "topology.kubernetes.io/zone":
            errors.append(
                "postgres-ha.yaml Cluster.spec.affinity.topologyKey must be topology.kubernetes.io/zone"
            )
        if affinity.get("podAntiAffinityType") != "required":
            errors.append(
                "postgres-ha.yaml Cluster.spec.affinity.podAntiAffinityType must be required"
            )

        backup = cluster_spec.get("backup") or {}
        barman = backup.get("barmanObjectStore") if isinstance(backup, dict) else None
        if isinstance(barman, dict):
            dest = barman.get("destinationPath")
            if isinstance(dest, str) and dest.startswith("s3://"):
                allowed_s3_encryptions = {"AES256", "aws:kms"}
                wal = barman.get("wal")
                wal_encryption = wal.get("encryption") if isinstance(wal, dict) else None
                if wal_encryption not in allowed_s3_encryptions:
                    errors.append(
                        "postgres-ha.yaml Cluster.spec.backup.barmanObjectStore.wal.encryption "
                        f"must be one of {sorted(allowed_s3_encryptions)} for S3 destination "
                        f"{dest!r} (got: {wal_encryption!r})"
                    )
                data = barman.get("data")
                data_encryption = data.get("encryption") if isinstance(data, dict) else None
                if data_encryption not in allowed_s3_encryptions:
                    errors.append(
                        "postgres-ha.yaml Cluster.spec.backup.barmanObjectStore.data.encryption "
                        f"must be one of {sorted(allowed_s3_encryptions)} for S3 destination "
                        f"{dest!r} (got: {data_encryption!r})"
                    )

    pooler = by_kind.get("Pooler")
    if not isinstance(pooler, dict):
        errors.append("postgres-ha.yaml missing Pooler document")
    else:
        pooler_spec = pooler.get("spec", {})
        pgb_params = pooler_spec.get("pgbouncer", {}).get("parameters", {})
        if str(pgb_params.get("reserve_pool_size", "")).strip() != "5":
            errors.append(
                'postgres-ha.yaml Pooler.spec.pgbouncer.parameters.reserve_pool_size must be "5"'
            )
        constraints = (
            pooler_spec.get("template", {}).get("spec", {}).get("topologySpreadConstraints")
        )
        if not isinstance(constraints, list) or not constraints:
            errors.append(
                "postgres-ha.yaml Pooler.spec.template.spec.topologySpreadConstraints must be configured"
            )
        else:
            has_zone_spread = any(
                isinstance(c, dict)
                and c.get("topologyKey") == "topology.kubernetes.io/zone"
                and c.get("whenUnsatisfiable") == "DoNotSchedule"
                and c.get("maxSkew") == 1
                and c.get("labelSelector", {}).get("matchLabels", {}).get("cnpg.io/poolerName")
                == "arkhe-postgres-pooler-rw"
                for c in constraints
            )
            if not has_zone_spread:
                errors.append(
                    "postgres-ha.yaml Pooler topologySpreadConstraints must spread by "
                    "topology.kubernetes.io/zone with maxSkew: 1, whenUnsatisfiable: DoNotSchedule, "
                    "and labelSelector.matchLabels['cnpg.io/poolerName'] == 'arkhe-postgres-pooler-rw'"
                )

        pooler_pod_spec = pooler_spec.get("template", {}).get("spec", {})
        pod_seccomp_type = (
            pooler_pod_spec.get("securityContext", {}).get("seccompProfile", {}).get("type")
        )
        pooler_containers = pooler_pod_spec.get("containers", [])
        if not isinstance(pooler_containers, list) or not pooler_containers:
            errors.append(
                "postgres-ha.yaml Pooler.spec.template.spec.containers must declare pgbouncer with seccompProfile"
            )
        else:
            for container in pooler_containers:
                if not isinstance(container, dict):
                    continue
                c_name = container.get("name", "<unnamed>")
                c_seccomp_type = (
                    container.get("securityContext", {}).get("seccompProfile", {}).get("type")
                )
                effective_seccomp = c_seccomp_type or pod_seccomp_type
                if effective_seccomp != "RuntimeDefault":
                    errors.append(
                        f"postgres-ha.yaml Pooler container {c_name!r} must enforce "
                        f"seccompProfile.type == 'RuntimeDefault' (got: {effective_seccomp!r})"
                    )

    netpols_by_name: dict[str, dict] = {}
    for doc in docs:
        if doc.get("kind") != "NetworkPolicy":
            continue
        np_name = doc.get("metadata", {}).get("name")
        if isinstance(np_name, str) and np_name:
            if np_name in netpols_by_name:
                errors.append(f"postgres-ha.yaml duplicate NetworkPolicy/{np_name}")
            netpols_by_name[np_name] = doc

    errors.extend(_check_postgres_ha_network_policies(netpols_by_name))

    return errors


def _extract_rule_ports(rule: dict) -> set[tuple[str, object]]:
    """Return normalized (PROTOCOL, port) tuples for a NetworkPolicy rule."""
    return {
        (str(p.get("protocol", "TCP")).upper(), p.get("port"))
        for p in rule.get("ports", [])
        if isinstance(p, dict)
    }


def _has_dns_egress(egress_rules: list[dict]) -> bool:
    """Return True if egress rules allow UDP and TCP 53 to kube-dns."""
    has_udp_53 = False
    has_tcp_53 = False
    for rule in egress_rules:
        if not isinstance(rule, dict):
            continue
        ports = _extract_rule_ports(rule)
        for peer in rule.get("to", []):
            if not isinstance(peer, dict):
                continue
            labels = peer.get("podSelector", {}).get("matchLabels", {})
            if labels.get("k8s-app") == "kube-dns":
                if ("UDP", 53) in ports:
                    has_udp_53 = True
                if ("TCP", 53) in ports:
                    has_tcp_53 = True
    return has_udp_53 and has_tcp_53


def _check_postgres_ha_network_policies(netpols_by_name: dict[str, dict]) -> list[str]:
    """Validate strict Ingress/Egress NetworkPolicies for CNPG Pooler and Cluster."""
    errors: list[str] = []

    pooler_np = netpols_by_name.get("arkhe-postgres-pooler-netpol")
    if not isinstance(pooler_np, dict):
        errors.append("postgres-ha.yaml missing NetworkPolicy/arkhe-postgres-pooler-netpol")
    else:
        p_meta = pooler_np.get("metadata", {})
        if p_meta.get("namespace") != "arkhe-verify-cloud":
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol must set namespace: arkhe-verify-cloud"
            )
        p_spec = pooler_np.get("spec", {})
        p_selector = p_spec.get("podSelector", {}).get("matchLabels", {})
        if p_selector != {"cnpg.io/poolerName": "arkhe-postgres-pooler-rw"}:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol must select "
                "cnpg.io/poolerName: arkhe-postgres-pooler-rw"
            )
        p_types = set(p_spec.get("policyTypes") or [])
        if not {"Ingress", "Egress"}.issubset(p_types):
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol must declare policyTypes [Ingress, Egress]"
            )

        p_ingress = p_spec.get("ingress")
        has_api_6432 = False
        if not isinstance(p_ingress, list) or not p_ingress:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol must declare non-empty spec.ingress"
            )
        else:
            for idx, rule in enumerate(p_ingress):
                if not isinstance(rule, dict):
                    continue
                from_peers = rule.get("from")
                if not isinstance(from_peers, list) or not from_peers:
                    errors.append(
                        f"postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol ingress rule #{idx} "
                        "must define a non-empty 'from' block"
                    )
                    continue
                ports = _extract_rule_ports(rule)
                for peer in from_peers:
                    if not isinstance(peer, dict):
                        continue
                    labels = peer.get("podSelector", {}).get("matchLabels", {})
                    if labels.get("app") == "arkhe-verify-api" and ("TCP", 6432) in ports:
                        has_api_6432 = True
        if not has_api_6432:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol must allow ingress TCP 6432 "
                "from app: arkhe-verify-api"
            )

        p_egress = p_spec.get("egress")
        has_cluster_5432 = False
        if not isinstance(p_egress, list) or not p_egress:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol must declare non-empty spec.egress"
            )
        else:
            for idx, rule in enumerate(p_egress):
                if not isinstance(rule, dict):
                    continue
                to_peers = rule.get("to")
                if not isinstance(to_peers, list) or not to_peers:
                    errors.append(
                        f"postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol egress rule #{idx} "
                        "must define a non-empty 'to' block"
                    )
                    continue
                ports = _extract_rule_ports(rule)
                for peer in to_peers:
                    if not isinstance(peer, dict) or not peer:
                        errors.append(
                            f"postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol egress rule #{idx} "
                            "must not contain empty peers"
                        )
                        continue
                    if "ipBlock" in peer:
                        errors.append(
                            "postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol must not allow "
                            "external ipBlock egress"
                        )
                    labels = peer.get("podSelector", {}).get("matchLabels", {})
                    if labels.get("cnpg.io/cluster") == "arkhe-postgres" and ("TCP", 5432) in ports:
                        has_cluster_5432 = True
            if not _has_dns_egress(p_egress):
                errors.append(
                    "postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol must allow DNS egress "
                    "(UDP/TCP 53) to k8s-app: kube-dns"
                )
        if not has_cluster_5432:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-pooler-netpol must allow egress TCP 5432 "
                "to cnpg.io/cluster: arkhe-postgres"
            )

    cluster_np = netpols_by_name.get("arkhe-postgres-cluster-netpol")
    if not isinstance(cluster_np, dict):
        errors.append("postgres-ha.yaml missing NetworkPolicy/arkhe-postgres-cluster-netpol")
    else:
        c_meta = cluster_np.get("metadata", {})
        if c_meta.get("namespace") != "arkhe-verify-cloud":
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must set namespace: arkhe-verify-cloud"
            )
        c_spec = cluster_np.get("spec", {})
        c_selector = c_spec.get("podSelector", {}).get("matchLabels", {})
        if c_selector != {"cnpg.io/cluster": "arkhe-postgres"}:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must select "
                "cnpg.io/cluster: arkhe-postgres"
            )
        c_types = set(c_spec.get("policyTypes") or [])
        if not {"Ingress", "Egress"}.issubset(c_types):
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must declare policyTypes [Ingress, Egress]"
            )

        c_ingress = c_spec.get("ingress")
        has_pooler_5432 = False
        has_intra_5432 = False
        has_intra_8000 = False
        has_operator_8000 = False
        has_metrics_9187 = False
        if not isinstance(c_ingress, list) or not c_ingress:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must declare non-empty spec.ingress"
            )
        else:
            for idx, rule in enumerate(c_ingress):
                if not isinstance(rule, dict):
                    continue
                from_peers = rule.get("from")
                if not isinstance(from_peers, list) or not from_peers:
                    errors.append(
                        f"postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol ingress rule #{idx} "
                        "must define a non-empty 'from' block"
                    )
                    continue
                ports = _extract_rule_ports(rule)
                for peer in from_peers:
                    if not isinstance(peer, dict):
                        continue
                    pod_labels = peer.get("podSelector", {}).get("matchLabels", {})
                    ns_labels = peer.get("namespaceSelector", {}).get("matchLabels", {})
                    if pod_labels.get("app") == "arkhe-verify-api" and ("TCP", 5432) in ports:
                        errors.append(
                            "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must not allow "
                            "direct ingress TCP 5432 from app: arkhe-verify-api; route via Pooler"
                        )
                    if (
                        pod_labels.get("cnpg.io/poolerName") == "arkhe-postgres-pooler-rw"
                        and ("TCP", 5432) in ports
                    ):
                        has_pooler_5432 = True
                    if pod_labels.get("cnpg.io/cluster") == "arkhe-postgres":
                        if ("TCP", 5432) in ports:
                            has_intra_5432 = True
                        if ("TCP", 8000) in ports:
                            has_intra_8000 = True
                    if (
                        ns_labels.get("kubernetes.io/metadata.name") == "cnpg-system"
                        and ("TCP", 8000) in ports
                    ):
                        has_operator_8000 = True
                    if (
                        ns_labels.get("kubernetes.io/metadata.name") == "monitoring"
                        and ("TCP", 9187) in ports
                    ):
                        has_metrics_9187 = True
        if not has_pooler_5432:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must allow ingress TCP 5432 "
                "from cnpg.io/poolerName: arkhe-postgres-pooler-rw"
            )
        if not (has_intra_5432 and has_intra_8000):
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must allow intra-cluster "
                "ingress TCP 5432 and TCP 8000 from cnpg.io/cluster: arkhe-postgres"
            )
        if not has_operator_8000:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must allow ingress TCP 8000 "
                "from namespace cnpg-system"
            )
        if not has_metrics_9187:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must allow ingress TCP 9187 "
                "from namespace monitoring"
            )

        c_egress = c_spec.get("egress")
        has_egress_intra_5432 = False
        has_egress_intra_8000 = False
        has_barman_https = False
        if not isinstance(c_egress, list) or not c_egress:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must declare non-empty spec.egress"
            )
        else:
            for idx, rule in enumerate(c_egress):
                if not isinstance(rule, dict):
                    continue
                to_peers = rule.get("to")
                if not isinstance(to_peers, list) or not to_peers:
                    errors.append(
                        f"postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol egress rule #{idx} "
                        "must define a non-empty 'to' block"
                    )
                    continue
                ports = _extract_rule_ports(rule)
                is_https_rule = ("TCP", 443) in ports
                for peer_idx, peer in enumerate(to_peers):
                    if not isinstance(peer, dict) or not peer:
                        errors.append(
                            f"postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol egress rule #{idx} "
                            f"peer #{peer_idx} must be a non-empty selector or ipBlock"
                        )
                        continue
                    labels = peer.get("podSelector", {}).get("matchLabels", {})
                    if labels.get("cnpg.io/cluster") == "arkhe-postgres":
                        if ("TCP", 5432) in ports:
                            has_egress_intra_5432 = True
                        if ("TCP", 8000) in ports:
                            has_egress_intra_8000 = True
                    ip_block = peer.get("ipBlock")
                    if ip_block is None:
                        continue
                    if not isinstance(ip_block, dict):
                        errors.append(
                            f"postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol egress rule #{idx} "
                            f"peer #{peer_idx} ipBlock must be a mapping"
                        )
                        continue
                    cidr = str(ip_block.get("cidr", "")).strip()
                    except_raw = ip_block.get("except")
                    except_cidrs = (
                        {str(c).strip() for c in except_raw if isinstance(c, str)}
                        if isinstance(except_raw, list)
                        else set()
                    )
                    missing_except = [
                        c for c in REQUIRED_EGRESS_EXCEPT_CIDRS if c not in except_cidrs
                    ]
                    if cidr == "0.0.0.0/0" or is_https_rule:
                        if missing_except:
                            errors.append(
                                f"postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol egress rule #{idx} "
                                f"ipBlock (cidr={cidr!r}) must exclude RFC1918 and IMDS CIDRs in 'except'; "
                                f"missing: {', '.join(missing_except)}"
                            )
                        elif cidr == "0.0.0.0/0" and is_https_rule:
                            has_barman_https = True
            if not _has_dns_egress(c_egress):
                errors.append(
                    "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must allow DNS egress "
                    "(UDP/TCP 53) to k8s-app: kube-dns"
                )
        if not (has_egress_intra_5432 and has_egress_intra_8000):
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must allow intra-cluster "
                "egress TCP 5432 and TCP 8000 to cnpg.io/cluster: arkhe-postgres"
            )
        if not has_barman_https:
            errors.append(
                "postgres-ha.yaml NetworkPolicy/arkhe-postgres-cluster-netpol must define a TCP 443 "
                f"S3/Barman egress rule with ipBlock cidr 0.0.0.0/0 excluding {', '.join(REQUIRED_EGRESS_EXCEPT_CIDRS)}"
            )

    return errors


def check_nats_jetstream_ha(nats_path: Path) -> list[str]:
    """Validate 3-node NATS JetStream Raft HA, headless DNS, PDB, zonal spread, and NetworkPolicy."""
    errors: list[str] = []
    if not nats_path.is_file():
        return [f"missing manifest: {nats_path.name}"]

    raw_text = nats_path.read_text(encoding="utf-8")
    if "arkhe-billing-api" in raw_text:
        errors.append("nats-jetstream.yaml must not reference retired arkhe-billing-api")

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return errors

    docs = [doc for doc in yaml.safe_load_all(raw_text) if isinstance(doc, dict)]
    services = [doc for doc in docs if doc.get("kind") == "Service"]
    statefulsets = [doc for doc in docs if doc.get("kind") == "StatefulSet"]
    pdbs = [doc for doc in docs if doc.get("kind") == "PodDisruptionBudget"]
    netpols = [doc for doc in docs if doc.get("kind") == "NetworkPolicy"]

    sts = next(
        (doc for doc in statefulsets if doc.get("metadata", {}).get("name") == "arkhe-nats"),
        None,
    )
    if not isinstance(sts, dict):
        errors.append("nats-jetstream.yaml missing StatefulSet/arkhe-nats")
    else:
        sts_spec = sts.get("spec", {})
        replicas = sts_spec.get("replicas")
        if isinstance(replicas, bool) or not isinstance(replicas, int) or replicas < 3:
            errors.append(
                f"nats-jetstream.yaml StatefulSet/arkhe-nats must declare spec.replicas >= 3 for Raft HA (got: {replicas!r})"
            )

        service_name = sts_spec.get("serviceName")
        headless_svc = next(
            (
                svc
                for svc in services
                if svc.get("metadata", {}).get("name") == service_name
                and svc.get("spec", {}).get("clusterIP") == "None"
            ),
            None,
        )
        if not isinstance(headless_svc, dict):
            errors.append(
                "nats-jetstream.yaml StatefulSet/arkhe-nats spec.serviceName must reference a headless Service (spec.clusterIP: None)"
            )
        else:
            headless_spec = headless_svc.get("spec", {})
            if headless_spec.get("publishNotReadyAddresses") is not True:
                errors.append(
                    f"nats-jetstream.yaml headless Service/{service_name} must set publishNotReadyAddresses: true"
                )
            headless_ports = {
                p.get("port") for p in headless_spec.get("ports", []) if isinstance(p, dict)
            }
            if 6222 not in headless_ports:
                errors.append(
                    f"nats-jetstream.yaml headless Service/{service_name} must expose cluster port 6222"
                )

        pod_spec = sts_spec.get("template", {}).get("spec", {})
        constraints = pod_spec.get("topologySpreadConstraints")
        if not isinstance(constraints, list) or not constraints:
            errors.append(
                "nats-jetstream.yaml StatefulSet/arkhe-nats must configure topologySpreadConstraints"
            )
        else:
            has_zone_spread = any(
                isinstance(c, dict)
                and c.get("topologyKey") == "topology.kubernetes.io/zone"
                and c.get("whenUnsatisfiable") == "DoNotSchedule"
                and c.get("maxSkew") == 1
                and c.get("labelSelector", {}).get("matchLabels", {}).get("app") == "arkhe-nats"
                for c in constraints
            )
            if not has_zone_spread:
                errors.append(
                    "nats-jetstream.yaml StatefulSet/arkhe-nats topologySpreadConstraints must spread by "
                    "topology.kubernetes.io/zone with maxSkew: 1, whenUnsatisfiable: DoNotSchedule, "
                    "and labelSelector.matchLabels.app == 'arkhe-nats'"
                )

        containers = pod_spec.get("containers", [])
        nats_container = next(
            (c for c in containers if isinstance(c, dict) and c.get("name") == "nats"),
            None,
        )
        if not isinstance(nats_container, dict):
            errors.append("nats-jetstream.yaml StatefulSet/arkhe-nats missing container 'nats'")
        else:
            container_ports = {
                p.get("containerPort")
                for p in nats_container.get("ports", [])
                if isinstance(p, dict)
            }
            if 6222 not in container_ports:
                errors.append(
                    "nats-jetstream.yaml container 'nats' must expose cluster containerPort 6222"
                )
            args = [str(a) for a in nats_container.get("args", [])]
            for required_arg in (
                "--jetstream",
                "--cluster_name=arkhe-nats",
                "--cluster=nats://0.0.0.0:6222",
            ):
                if required_arg not in args:
                    errors.append(
                        f"nats-jetstream.yaml container 'nats' missing required cluster arg: {required_arg}"
                    )
            routes_arg = next((a for a in args if a.startswith("--routes=")), "")
            if not routes_arg:
                errors.append(
                    "nats-jetstream.yaml container 'nats' missing --routes= argument for Raft peers"
                )
            elif isinstance(service_name, str) and service_name:
                for ordinal in range(3):
                    expected_peer = (
                        f"nats://arkhe-nats-{ordinal}.{service_name}."
                        "arkhe-verify-cloud.svc.cluster.local:6222"
                    )
                    if expected_peer not in routes_arg:
                        errors.append(
                            f"nats-jetstream.yaml container 'nats' --routes missing peer: {expected_peer}"
                        )

    nats_pdb = next(
        (
            pdb
            for pdb in pdbs
            if pdb.get("spec", {}).get("selector", {}).get("matchLabels", {}).get("app")
            == "arkhe-nats"
        ),
        None,
    )
    if not isinstance(nats_pdb, dict):
        errors.append("nats-jetstream.yaml missing PodDisruptionBudget for app: arkhe-nats")
    else:
        min_avail = nats_pdb.get("spec", {}).get("minAvailable")
        if isinstance(min_avail, bool) or not isinstance(min_avail, int) or min_avail < 2:
            errors.append(
                f"nats-jetstream.yaml PodDisruptionBudget must set minAvailable >= 2 (got: {min_avail!r})"
            )

    netpol = next(
        (doc for doc in netpols if doc.get("metadata", {}).get("name") == "arkhe-nats-netpol"),
        None,
    )
    if not isinstance(netpol, dict):
        errors.append("nats-jetstream.yaml missing NetworkPolicy/arkhe-nats-netpol")
    else:
        np_spec = netpol.get("spec", {})
        has_cluster_ingress = False
        has_verify_client_ingress = False
        for rule in np_spec.get("ingress", []):
            if not isinstance(rule, dict):
                continue
            ports = {p.get("port") for p in rule.get("ports", []) if isinstance(p, dict)}
            for peer in rule.get("from", []):
                if not isinstance(peer, dict):
                    continue
                labels = peer.get("podSelector", {}).get("matchLabels", {})
                if labels.get("app") == "arkhe-nats" and 6222 in ports:
                    has_cluster_ingress = True
                if labels.get("app") == "arkhe-verify-api" and 4222 in ports:
                    has_verify_client_ingress = True
        if not has_verify_client_ingress:
            errors.append(
                "nats-jetstream.yaml NetworkPolicy/arkhe-nats-netpol must allow ingress TCP 4222 from app: arkhe-verify-api"
            )
        if not has_cluster_ingress:
            errors.append(
                "nats-jetstream.yaml NetworkPolicy/arkhe-nats-netpol must allow intra-NATS ingress TCP 6222 from app: arkhe-nats"
            )

        has_cluster_egress = False
        for rule in np_spec.get("egress", []):
            if not isinstance(rule, dict):
                continue
            ports = {p.get("port") for p in rule.get("ports", []) if isinstance(p, dict)}
            for peer in rule.get("to", []):
                if not isinstance(peer, dict):
                    continue
                labels = peer.get("podSelector", {}).get("matchLabels", {})
                if labels.get("app") == "arkhe-nats" and 6222 in ports:
                    has_cluster_egress = True
        if not has_cluster_egress:
            errors.append(
                "nats-jetstream.yaml NetworkPolicy/arkhe-nats-netpol must allow intra-NATS egress TCP 6222 to app: arkhe-nats"
            )

    return errors


def check_networkpolicy_egress(netpol_path: Path) -> list[str]:
    """Fail closed if default-deny is absent, API egress allows :5432, or any egress omits 'to'/RFC1918+IMDS exceptions."""
    errors: list[str] = []
    if not netpol_path.is_file():
        return [f"missing manifest: {netpol_path.name}"]

    raw_text = netpol_path.read_text(encoding="utf-8")

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        if "arkhe-verify-cloud-default-deny" not in raw_text:
            errors.append(
                f"{netpol_path.name} missing required NetworkPolicy/arkhe-verify-cloud-default-deny"
            )
        if "ipBlock:" not in raw_text:
            errors.append(
                f"{netpol_path.name} TCP 443 egress must restrict destination with an explicit ipBlock"
            )
        for cidr in REQUIRED_EGRESS_EXCEPT_CIDRS:
            if cidr not in raw_text:
                errors.append(
                    f"{netpol_path.name} egress ipBlock.except missing required CIDR: {cidr}"
                )
        return errors

    docs = [doc for doc in yaml.safe_load_all(raw_text) if isinstance(doc, dict)]
    netpols = [doc for doc in docs if doc.get("kind") == "NetworkPolicy"]
    if not netpols:
        return [f"{netpol_path.name} missing NetworkPolicy document"]

    by_name: dict[str, dict] = {}
    for doc in netpols:
        np_name = doc.get("metadata", {}).get("name")
        if isinstance(np_name, str) and np_name:
            if np_name in by_name:
                errors.append(f"{netpol_path.name} duplicate NetworkPolicy/{np_name}")
            by_name[np_name] = doc

    default_deny = by_name.get("arkhe-verify-cloud-default-deny")
    if not isinstance(default_deny, dict):
        errors.append(
            f"{netpol_path.name} missing required NetworkPolicy/arkhe-verify-cloud-default-deny"
        )
    else:
        dd_meta = default_deny.get("metadata", {})
        if dd_meta.get("namespace") != "arkhe-verify-cloud":
            errors.append(
                f"{netpol_path.name} NetworkPolicy/arkhe-verify-cloud-default-deny must set namespace: arkhe-verify-cloud"
            )
        dd_spec = default_deny.get("spec", {})
        if not isinstance(dd_spec.get("podSelector"), dict) or dd_spec.get("podSelector") != {}:
            errors.append(
                f"{netpol_path.name} NetworkPolicy/arkhe-verify-cloud-default-deny must declare podSelector: {{}}"
            )
        dd_types = set(dd_spec.get("policyTypes") or [])
        if not {"Ingress", "Egress"}.issubset(dd_types):
            errors.append(
                f"{netpol_path.name} NetworkPolicy/arkhe-verify-cloud-default-deny must declare policyTypes [Ingress, Egress]"
            )
        if dd_spec.get("ingress") != []:
            errors.append(
                f"{netpol_path.name} NetworkPolicy/arkhe-verify-cloud-default-deny must declare ingress: []"
            )
        if dd_spec.get("egress") != []:
            errors.append(
                f"{netpol_path.name} NetworkPolicy/arkhe-verify-cloud-default-deny must declare egress: []"
            )

    api_netpol = by_name.get("arkhe-verify-api-netpol")
    if not isinstance(api_netpol, dict):
        errors.append(f"{netpol_path.name} missing required NetworkPolicy/arkhe-verify-api-netpol")

    has_constrained_https_egress = False
    for doc in netpols:
        name = doc.get("metadata", {}).get("name", "<unnamed>")
        if name == "arkhe-verify-cloud-default-deny":
            continue
        spec = doc.get("spec", {})
        egress_rules = spec.get("egress")
        if not isinstance(egress_rules, list) or not egress_rules:
            errors.append(
                f"{netpol_path.name} NetworkPolicy/{name} must declare non-empty spec.egress"
            )
            continue

        for idx, rule in enumerate(egress_rules):
            if not isinstance(rule, dict):
                errors.append(
                    f"{netpol_path.name} NetworkPolicy/{name} egress rule #{idx} must be a mapping"
                )
                continue

            to_peers = rule.get("to")
            if not isinstance(to_peers, list) or not to_peers:
                errors.append(
                    f"{netpol_path.name} NetworkPolicy/{name} egress rule #{idx} must define a non-empty 'to' block (unrestricted egress is forbidden)"
                )
                continue

            ports = {
                (str(p.get("protocol", "TCP")).upper(), p.get("port"))
                for p in rule.get("ports", [])
                if isinstance(p, dict)
            }
            if name == "arkhe-verify-api-netpol" and any(p[1] == 5432 for p in ports):
                errors.append(
                    f"{netpol_path.name} NetworkPolicy/{name} egress rule #{idx} must not allow "
                    "direct PostgreSQL port 5432; route via CNPG Pooler port 6432"
                )
            is_https_rule = ("TCP", 443) in ports

            for peer_idx, peer in enumerate(to_peers):
                if not isinstance(peer, dict) or not peer:
                    errors.append(
                        f"{netpol_path.name} NetworkPolicy/{name} egress rule #{idx} peer #{peer_idx} must be a non-empty selector or ipBlock"
                    )
                    continue

                ip_block = peer.get("ipBlock")
                if ip_block is None:
                    continue
                if not isinstance(ip_block, dict):
                    errors.append(
                        f"{netpol_path.name} NetworkPolicy/{name} egress rule #{idx} peer #{peer_idx} ipBlock must be a mapping"
                    )
                    continue

                cidr = str(ip_block.get("cidr", "")).strip()
                except_raw = ip_block.get("except")
                except_cidrs = (
                    {str(c).strip() for c in except_raw if isinstance(c, str)}
                    if isinstance(except_raw, list)
                    else set()
                )
                missing_except = [c for c in REQUIRED_EGRESS_EXCEPT_CIDRS if c not in except_cidrs]
                if cidr == "0.0.0.0/0" or is_https_rule:
                    if missing_except:
                        errors.append(
                            f"{netpol_path.name} NetworkPolicy/{name} egress rule #{idx} ipBlock "
                            f"(cidr={cidr!r}) must exclude RFC1918 and IMDS CIDRs in 'except'; "
                            f"missing: {', '.join(missing_except)}"
                        )
                    elif cidr == "0.0.0.0/0" and is_https_rule:
                        has_constrained_https_egress = True

    if not has_constrained_https_egress:
        errors.append(
            f"{netpol_path.name} must define a TCP 443 egress rule with ipBlock cidr 0.0.0.0/0 "
            f"excluding {', '.join(REQUIRED_EGRESS_EXCEPT_CIDRS)}"
        )

    return errors


def check_ingress_probe_routes(ingress_path: Path) -> list[str]:
    """Validate Ingress routes: enforce /v1/verify, /v1/billing, /readyz and forbid external /health."""
    errors: list[str] = []
    if not ingress_path.is_file():
        return [f"missing manifest: {ingress_path.name}"]

    raw_text = ingress_path.read_text(encoding="utf-8")
    routes: dict[str, tuple[str, str]] = {}

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        routes = parse_ingress_routes(raw_text)
    else:
        docs = [doc for doc in yaml.safe_load_all(raw_text) if isinstance(doc, dict)]
        ingresses = [doc for doc in docs if doc.get("kind") == "Ingress"]
        if not ingresses:
            return [f"{ingress_path.name} missing Ingress document"]
        for doc in ingresses:
            for rule in doc.get("spec", {}).get("rules", []) or []:
                if not isinstance(rule, dict):
                    continue
                for entry in rule.get("http", {}).get("paths", []) or []:
                    if not isinstance(entry, dict):
                        continue
                    path = entry.get("path")
                    path_type = entry.get("pathType") or ""
                    svc_name = entry.get("backend", {}).get("service", {}).get("name") or ""
                    if isinstance(path, str):
                        routes[path] = (str(path_type), str(svc_name))

    if "/health" in routes:
        errors.append(
            f"{ingress_path.name} must not expose liveness route /health externally; use /readyz (Exact) instead"
        )
    if routes.get("/readyz") != ("Exact", "arkhe-verify-api"):
        errors.append(
            f"{ingress_path.name} must route /readyz (Exact) to arkhe-verify-api, got {routes.get('/readyz')}"
        )
    if routes.get("/v1/verify") != ("Exact", "arkhe-verify-api"):
        errors.append(
            f"{ingress_path.name} must route /v1/verify (Exact) to arkhe-verify-api, got {routes.get('/v1/verify')}"
        )
    if routes.get("/v1/billing") != ("Prefix", "arkhe-verify-api"):
        errors.append(
            f"{ingress_path.name} must route /v1/billing (Prefix) to arkhe-verify-api, got {routes.get('/v1/billing')}"
        )

    return errors


def check_deployment_hpa_replicas_conflict(deploy_path: Path, hpa_path: Path) -> list[str]:
    """Fail closed if a Deployment declares spec.replicas while an HPA targets the same Deployment."""
    errors: list[str] = []
    if not deploy_path.is_file():
        return [f"missing manifest: {deploy_path.name}"]
    if not hpa_path.is_file():
        return [f"missing manifest: {hpa_path.name}"]

    deploy_text = deploy_path.read_text(encoding="utf-8")
    hpa_text = hpa_path.read_text(encoding="utf-8")

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        if "kind: HorizontalPodAutoscaler" in hpa_text and re.search(
            r"^\s*replicas\s*:", deploy_text, flags=re.MULTILINE
        ):
            errors.append(
                f"{deploy_path.name} must not declare spec.replicas when {hpa_path.name} defines an HPA for the same Deployment"
            )
        return errors

    deploy_docs = [doc for doc in yaml.safe_load_all(deploy_text) if isinstance(doc, dict)]
    hpa_docs = [doc for doc in yaml.safe_load_all(hpa_text) if isinstance(doc, dict)]

    hpa_targets: set[str] = set()
    for doc in hpa_docs:
        if doc.get("kind") != "HorizontalPodAutoscaler":
            continue
        target = doc.get("spec", {}).get("scaleTargetRef", {})
        if target.get("kind") == "Deployment" and isinstance(target.get("name"), str):
            hpa_targets.add(target["name"])

    for doc in deploy_docs:
        if doc.get("kind") != "Deployment":
            continue
        name = doc.get("metadata", {}).get("name")
        if name in hpa_targets and "replicas" in doc.get("spec", {}):
            errors.append(
                f"{deploy_path.name} Deployment/{name} must omit spec.replicas because "
                f"{hpa_path.name} manages replicas via HorizontalPodAutoscaler"
            )

    return errors


def check_deployment_graceful_shutdown(deploy_path: Path) -> list[str]:
    """Fail closed if Deployment lacks terminationGracePeriodSeconds >= 15 or verify preStop.sleep."""
    errors: list[str] = []
    if not deploy_path.is_file():
        return [f"missing manifest: {deploy_path.name}"]

    deploy_text = deploy_path.read_text(encoding="utf-8")

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        term_match = re.search(
            r"^\s*terminationGracePeriodSeconds\s*:\s*(\d+)\s*$",
            deploy_text,
            flags=re.MULTILINE,
        )
        sleep_match = re.search(
            r"lifecycle:\s*\n\s*preStop:\s*\n\s*sleep:\s*\n\s*seconds:\s*(\d+)",
            deploy_text,
            flags=re.MULTILINE,
        )
        if not term_match:
            errors.append(
                f"{deploy_path.name} PodSpec must declare terminationGracePeriodSeconds >= 15"
            )
        if not sleep_match:
            errors.append(
                f"{deploy_path.name} container 'verify' must declare lifecycle.preStop.sleep.seconds >= 1"
            )
        if term_match and sleep_match:
            term_val = int(term_match.group(1))
            sleep_val = int(sleep_match.group(1))
            if term_val < 15:
                errors.append(
                    f"{deploy_path.name} terminationGracePeriodSeconds must be >= 15 (got: {term_val})"
                )
            if sleep_val < 1:
                errors.append(
                    f"{deploy_path.name} lifecycle.preStop.sleep.seconds must be >= 1 (got: {sleep_val})"
                )
            if sleep_val >= term_val:
                errors.append(
                    f"{deploy_path.name} lifecycle.preStop.sleep.seconds ({sleep_val}) must be < "
                    f"terminationGracePeriodSeconds ({term_val})"
                )
        return errors

    deploy_docs = [doc for doc in yaml.safe_load_all(deploy_text) if isinstance(doc, dict)]
    deployments = [doc for doc in deploy_docs if doc.get("kind") == "Deployment"]
    if not deployments:
        return [f"{deploy_path.name} missing Deployment document"]

    for doc in deployments:
        name = doc.get("metadata", {}).get("name", "<unnamed>")
        pod_spec = doc.get("spec", {}).get("template", {}).get("spec")
        if not isinstance(pod_spec, dict):
            errors.append(f"{deploy_path.name} Deployment/{name} missing spec.template.spec")
            continue

        term_grace = pod_spec.get("terminationGracePeriodSeconds")
        term_valid = (
            not isinstance(term_grace, bool) and isinstance(term_grace, int) and term_grace >= 15
        )
        if not term_valid:
            errors.append(
                f"{deploy_path.name} Deployment/{name} PodSpec must declare "
                f"terminationGracePeriodSeconds >= 15 (got: {term_grace!r})"
            )

        containers = pod_spec.get("containers", [])
        verify_container = next(
            (c for c in containers if isinstance(c, dict) and c.get("name") == "verify"),
            None,
        )
        if not isinstance(verify_container, dict):
            errors.append(f"{deploy_path.name} Deployment/{name} missing container 'verify'")
            continue

        lifecycle = verify_container.get("lifecycle")
        pre_stop = lifecycle.get("preStop") if isinstance(lifecycle, dict) else None
        sleep_cfg = pre_stop.get("sleep") if isinstance(pre_stop, dict) else None
        sleep_secs = sleep_cfg.get("seconds") if isinstance(sleep_cfg, dict) else None

        sleep_valid = (
            not isinstance(sleep_secs, bool) and isinstance(sleep_secs, int) and sleep_secs >= 1
        )
        if not sleep_valid:
            errors.append(
                f"{deploy_path.name} Deployment/{name} container 'verify' must declare "
                f"lifecycle.preStop.sleep.seconds >= 1 (got: {sleep_secs!r})"
            )
        elif term_valid and sleep_secs >= term_grace:
            errors.append(
                f"{deploy_path.name} Deployment/{name} container 'verify' "
                f"lifecycle.preStop.sleep.seconds ({sleep_secs}) must be strictly less than "
                f"terminationGracePeriodSeconds ({term_grace})"
            )

    return errors


def check_pg_dr_rehearsal_and_runbook(
    rehearsal_path: Path | None = None,
    runbook_path: Path | None = None,
) -> list[str]:
    """Fail closed if pg_dr_rehearsal.sh or RUNBOOK-SRE.md drifts from DR/RLS invariants."""
    errors: list[str] = []
    rehearsal = rehearsal_path or (CLOUD_DIR / "scripts" / "pg_dr_rehearsal.sh")
    runbook = runbook_path or (CLOUD_DIR / "RUNBOOK-SRE.md")

    if not rehearsal.is_file():
        errors.append(f"missing DR rehearsal script: {rehearsal}")
    else:
        rehearsal_bytes = rehearsal.read_bytes()
        if b"\r\n" in rehearsal_bytes:
            errors.append(f"{rehearsal.name} must not contain CRLF line endings")
        rehearsal_text = rehearsal_bytes.decode("utf-8")

        if "pg_restore --list" in rehearsal_text:
            errors.append(
                f"{rehearsal.name} must not rely on superficial 'pg_restore --list'; "
                "perform an isolated restore into a disposable database with pg_restore --exit-on-error"
            )

        if "migrations/*.sql" not in rehearsal_text and "*.sql" not in rehearsal_text:
            errors.append(
                f"{rehearsal.name} must apply all ordered SQL migrations via migrations/*.sql"
            )

        for required_token, reason in (
            ("DO $$", "fail-closed PL/pgSQL DO $$ block for FORCE RLS verification"),
            ("RAISE EXCEPTION", "fail-closed RAISE EXCEPTION when FORCE RLS is missing"),
            ("relrowsecurity", "pg_class.relrowsecurity check"),
            ("relforcerowsecurity", "pg_class.relforcerowsecurity check"),
            ("pg_dump", "logical backup via pg_dump"),
            ("--format=custom", "custom-format pg_dump archive"),
            ("CREATE DATABASE", "disposable rehearsal database creation"),
            ("DROP DATABASE IF EXISTS", "disposable rehearsal database cleanup"),
            ("trap cleanup EXIT", "guaranteed cleanup trap on exit"),
            ("pg_restore", "real logical restore via pg_restore"),
            ("--no-owner", "pg_restore --no-owner flag"),
            ("--exit-on-error", "pg_restore --exit-on-error fail-closed flag"),
            ("arkhe-cloud-pg-dr-rehearsal/v1", "deterministic JSON evidence schema"),
        ):
            if required_token not in rehearsal_text:
                errors.append(
                    f"{rehearsal.name} missing required fail-closed DR control "
                    f"({reason}): {required_token}"
                )

        for table in REQUIRED_DR_RLS_TABLES:
            if f"'{table}'" not in rehearsal_text:
                errors.append(
                    f"{rehearsal.name} missing required multi-tenant table in FORCE RLS assertion: {table}"
                )

        if not re.search(
            r"assert_force_rls[^\n]*REHEARSAL_URL|psql[^\n]*REHEARSAL_URL[^\n]*relforcerowsecurity",
            rehearsal_text,
        ):
            errors.append(
                f"{rehearsal.name} must verify FORCE RLS integrity on the restored rehearsal database"
            )

    if not runbook.is_file():
        errors.append(f"missing SRE runbook: {runbook}")
    else:
        runbook_bytes = runbook.read_bytes()
        if b"\r\n" in runbook_bytes:
            errors.append(f"{runbook.name} must not contain CRLF line endings")
        runbook_text = runbook_bytes.decode("utf-8")

        if "arkhe-billing-api" in runbook_text:
            errors.append(f"{runbook.name} must not reference retired arkhe-billing-api")
        if RETIRED_001_MIGRATION_RE.search(runbook_text):
            errors.append(f"{runbook.name} must not reference retired 001_cloud_billing_rls.sql")

        for required_token in (
            "arkhe-verify-api",
            "migrations/",
            "pg_dr_rehearsal.sh",
            "arkhe-cloud-pg-dr-rehearsal/v1",
        ):
            if required_token not in runbook_text:
                errors.append(
                    f"{runbook.name} missing required operational reference: {required_token}"
                )

    return errors


def main() -> int:
    errors = []

    for name in REQUIRED_MANIFESTS:
        path = CLOUD_DIR / name
        if not path.is_file():
            errors.append(f"missing manifest: {name}")

    for name in RETIRED_MANIFESTS:
        path = CLOUD_DIR / name
        if path.exists():
            errors.append(f"retired manifest must be removed: {name}")

    deployment = (CLOUD_DIR / "deployment.yaml").read_text(encoding="utf-8")
    for token in [
        "runAsNonRoot: true",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "path: /health",
        "path: /readyz",
        'prometheus.io/scrape: "true"',
        "ARKHE_OIDC_CONFIG",
        "ARKHE_KMS_KEYRING",
        "ARKHE_RATE_LIMIT_CAPACITY",
        "ARKHE_BROKER_URL",
        "ARKHE_BROKER_OUTAGE_POLICY",
        "ARKHE_STRIPE_SECRET_KEY",
        "ARKHE_STRIPE_ACCOUNT_ID",
        "ARKHE_STRIPE_WEBHOOK_SECRET",
        "ARKHE_STRIPE_PRICE_STARTER",
        "ARKHE_STRIPE_PRICE_PRO",
        "ARKHE_STRIPE_PRICE_ENTERPRISE",
        "ARKHE_BILLING_ALLOWED_REDIRECT_ORIGINS",
        "ARKHE_BILLING_SYNC_INTERVAL_SECS",
        "ARKHE_ENFORCE_BILLING_STATUS",
        "arkhe-postgres-pooler-rw",
        ":6432",
        "ARKHE_PG_TRANSACTION_POOLING",
    ]:
        if token not in deployment:
            errors.append(f"deployment.yaml missing required setting: {token}")

    errors.extend(
        check_deployment_hpa_replicas_conflict(
            CLOUD_DIR / "deployment.yaml",
            CLOUD_DIR / "hpa-pdb.yaml",
        )
    )
    errors.extend(check_deployment_graceful_shutdown(CLOUD_DIR / "deployment.yaml"))

    netpol_path = CLOUD_DIR / "networkpolicy.yaml"
    netpol = netpol_path.read_text(encoding="utf-8")
    for token in [
        "name: arkhe-verify-cloud-default-deny",
        "name: arkhe-verify-api-netpol",
        "app: arkhe-verify-api",
        "cnpg.io/poolerName: arkhe-postgres-pooler-rw",
        "port: 6432",
        "port: 4222",
        "app: arkhe-nats",
        "port: 443",
    ]:
        if token not in netpol:
            errors.append(f"networkpolicy.yaml missing required setting: {token}")
    if "port: 5432" in netpol:
        errors.append(
            "networkpolicy.yaml must not allow direct egress to PostgreSQL port 5432; route via CNPG Pooler port 6432"
        )
    errors.extend(check_networkpolicy_egress(netpol_path))

    nats_path = CLOUD_DIR / "nats-jetstream.yaml"
    nats = nats_path.read_text(encoding="utf-8")
    for token in [
        "--jetstream",
        "--cluster_name=arkhe-nats",
        "--cluster=nats://0.0.0.0:6222",
        "--routes=",
        "port: 4222",
        "port: 6222",
        "clusterIP: None",
        "kind: PodDisruptionBudget",
        "minAvailable: 2",
        "topology.kubernetes.io/zone",
        "whenUnsatisfiable: DoNotSchedule",
        "name: arkhe-nats",
        "readOnlyRootFilesystem: true",
    ]:
        if token not in nats:
            errors.append(f"nats-jetstream.yaml missing required setting: {token}")
    errors.extend(check_nats_jetstream_ha(nats_path))

    ingress_path = CLOUD_DIR / "ingress-tls-waf.yaml"
    ingress = ingress_path.read_text(encoding="utf-8")
    for token in [
        "TLSv1.3",
        'enable-modsecurity: "true"',
        'enable-owasp-core-rules: "true"',
        'nginx.ingress.kubernetes.io/proxy-connect-timeout: "5"',
        'nginx.ingress.kubernetes.io/proxy-read-timeout: "30"',
        'nginx.ingress.kubernetes.io/proxy-send-timeout: "30"',
        'nginx.ingress.kubernetes.io/proxy-next-upstream: "error timeout http_502 http_503"',
        "/v1/verify",
        "/v1/billing",
        "/readyz",
    ]:
        if token not in ingress:
            errors.append(f"ingress-tls-waf.yaml missing required setting: {token}")

    errors.extend(check_ingress_probe_routes(ingress_path))

    pg_ha_path = CLOUD_DIR / "postgres-ha.yaml"
    pg_ha = pg_ha_path.read_text(encoding="utf-8")
    for token in [
        "instances: 3",
        "enableSuperuserAccess: false",
        "enablePodAntiAffinity: true",
        "topologyKey: topology.kubernetes.io/zone",
        "podAntiAffinityType: required",
        'wal_level: "replica"',
        'archive_timeout: "60s"',
        "barmanObjectStore",
        "inheritFromIAMRole: true",
        "ScheduledBackup",
        "method: barmanObjectStore",
        "kind: Pooler",
        "name: arkhe-postgres-pooler-rw",
        "poolMode: transaction",
        'max_client_conn: "1000"',
        'default_pool_size: "25"',
        'reserve_pool_size: "5"',
        'ignore_startup_parameters: "extra_float_digits,options"',
        "topologySpreadConstraints:",
        "whenUnsatisfiable: DoNotSchedule",
        "cnpg.io/poolerName: arkhe-postgres-pooler-rw",
        "seccompProfile:",
        "type: RuntimeDefault",
        "name: arkhe-postgres-pooler-netpol",
        "name: arkhe-postgres-cluster-netpol",
    ]:
        if token not in pg_ha:
            errors.append(f"postgres-ha.yaml missing required setting: {token}")
    errors.extend(check_postgres_ha_multi_az_parity(pg_ha_path))

    mon = (CLOUD_DIR / "monitoring.yaml").read_text(encoding="utf-8")
    for token in [
        "ServiceMonitor",
        "PrometheusRule",
        "ArkheVerifyHighLatencyP99",
        "oncall-sre",
        "name: arkhe-verify-api",
    ]:
        if token not in mon:
            errors.append(f"monitoring.yaml missing required setting: {token}")
    if "arkhe-billing-api" in mon:
        errors.append("monitoring.yaml must not reference retired arkhe-billing-api")

    sql = (CLOUD_DIR / "migrations" / "20261201000001_cloud_billing_rls.sql").read_text(
        encoding="utf-8"
    )
    for token in [
        "arkhe_assert_tenant()",
        "arkhe_reject_mutation()",
        "ENABLE ROW LEVEL SECURITY",
        "FORCE ROW LEVEL SECURITY",
        "BEFORE UPDATE OR DELETE",
        "billing_meter_events",
        "provenance_observations",
        "stripe_webhook_events",
        "tenant_billing_accounts",
        "stripe_invoices",
        "revoked_tokens",
    ]:
        if token not in sql:
            errors.append(
                f"20261201000001_cloud_billing_rls.sql missing required security invariant: {token}"
            )

    sql2 = (CLOUD_DIR / "migrations" / "20261201000002_billing_meter_sync_trigger.sql").read_text(
        encoding="utf-8"
    )
    for token in [
        "arkhe_reject_meter_event_mutation()",
        "BEFORE UPDATE OR DELETE ON billing_meter_events",
        "OLD.stripe_usage_record_id IS NULL",
    ]:
        if token not in sql2:
            errors.append(
                f"20261201000002_billing_meter_sync_trigger.sql missing required security invariant: {token}"
            )

    sql3 = (CLOUD_DIR / "migrations" / "20261201000004_meter_sync_discovery.sql").read_text(
        encoding="utf-8"
    )
    for token in [
        "idx_billing_meter_events_unsent",
        "arkhe_discover_unsent_meter_tenants",
        "arkhe_resolve_tenant_by_stripe_customer",
        "SECURITY DEFINER",
        "SET search_path = pg_catalog, public",
        "billing_meter_events",
        "tenant_billing_accounts",
        "stripe_usage_record_id IS NULL",
    ]:
        if token not in sql3:
            errors.append(
                f"20261201000004_meter_sync_discovery.sql missing required discovery invariant: {token}"
            )
    if "GRANT BYPASSRLS" in sql3.upper() or "ALTER ROLE" in sql3.upper():
        errors.append(
            "20261201000004_meter_sync_discovery.sql must not grant BYPASSRLS to any role"
        )

    sql5_path = CLOUD_DIR / "migrations" / "20261201000003_api_keys_rls.sql"
    if not sql5_path.is_file():
        errors.append("missing migration: 20261201000003_api_keys_rls.sql")
    else:
        sql5 = sql5_path.read_text(encoding="utf-8")
        for token in [
            "api_keys",
            "arkhe_assert_tenant()",
            "ENABLE ROW LEVEL SECURITY",
            "FORCE ROW LEVEL SECURITY",
        ]:
            if token not in sql5:
                errors.append(
                    f"20261201000003_api_keys_rls.sql missing required security invariant: {token}"
                )

    migrations_dir = CLOUD_DIR / "migrations"
    errors.extend(check_migration_prefixes(migrations_dir))
    actual_checksums: dict[str, str] = {}
    for mig in sorted(migrations_dir.glob("*.sql")):
        actual_checksums[mig.name] = hashlib.sha256(mig.read_bytes()).hexdigest()

    lock_path = REPO_ROOT / "config" / "migrations.lock.json"
    if not lock_path.is_file():
        errors.append("missing config/migrations.lock.json")
    else:
        try:
            lock_data = strict_json_load_object(lock_path)
        except (OSError, StrictParseError) as exc:
            errors.append(f"invalid config/migrations.lock.json: {exc}")
            lock_data = {}
        cloud_suite = lock_data.get("suites", {}).get("cloud-billing", {})
        expected_cloud = cloud_suite.get("migrations", {}) if isinstance(cloud_suite, dict) else {}
        for key in sorted(set(actual_checksums) - set(expected_cloud)):
            errors.append(f"unlocked cloud migration file: {CLOUD_MIGRATIONS_REL}/{key}")
        for key in sorted(set(expected_cloud) - set(actual_checksums)):
            errors.append(f"missing locked cloud migration file: {CLOUD_MIGRATIONS_REL}/{key}")
        for key in sorted(set(actual_checksums) & set(expected_cloud)):
            if actual_checksums[key] != expected_cloud[key]:
                errors.append(f"cloud migration checksum drift: {CLOUD_MIGRATIONS_REL}/{key}")

    for manifest_name in PINNED_IMAGE_MANIFESTS:
        errors.extend(check_pinned_manifest_images(CLOUD_DIR / manifest_name))

    errors.extend(check_compose_initdb(CLOUD_DIR.parent / "compose.yaml"))
    errors.extend(check_container_rust_toolchain_parity(REPO_ROOT))
    errors.extend(
        check_pg_dr_rehearsal_and_runbook(
            CLOUD_DIR / "scripts" / "pg_dr_rehearsal.sh",
            CLOUD_DIR / "RUNBOOK-SRE.md",
        )
    )

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"PASS cloud deployment validation: {len(REQUIRED_MANIFESTS)} manifests + "
        "FORCE RLS & append-only SQL migration verified"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
