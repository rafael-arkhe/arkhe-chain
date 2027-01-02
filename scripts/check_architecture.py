"""Fail closed on layout drift, duplicate active crates, outside dependencies or changed migrations."""

import datetime
import hashlib
import math
import os
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS_DIR = str(ROOT / "scripts")
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)
_MULTICLOUD_SCRIPTS_DIR = str(ROOT / "ops" / "multicloud" / "scripts")
if _MULTICLOUD_SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _MULTICLOUD_SCRIPTS_DIR)

from check_openapi_breaking import DEFAULT_OPENAPI_SPECS  # noqa: E402
from strict_io import StrictParseError, strict_json_load_object, strict_json_loads  # noqa: E402

CANONICAL_REPO_NAME = "rafael-arkhe/arkhe-chain"
REGISTRY_REL_PATH = "architecture-registry.toml"
PREFLIGHT_VERSION_RE = re.compile(r"Arkhe Preflight v(\d+)")
VERSIONED_PREFLIGHT_SCRIPT_RE = re.compile(r"^arkhe_preflight_v\d+\.py$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RUST_BUILDER_FROM_RE = re.compile(
    r"^\s*FROM\s+(?:--\S+\s+)*(?:docker\.io/library/)?rust:([^\s@]+)",
    re.IGNORECASE,
)
CONTAINER_TOOLCHAIN_FILES = (
    "packaging/core/deploy/Dockerfile",
    "packaging/sandbox/Containerfile",
    "ops/solana-swap-firewall/Dockerfile.gateway",
    "ops/health-agent/Dockerfile",
    "ops/runtime/Dockerfile",
)
REQUIRED_WAIVER_FIELDS = ("id", "path", "owner", "reason", "expires_on")
CANONICAL_RINGS = (
    ("tcb-core", 0),
    ("runtime-product", 1),
    ("anchors-and-adapters", 2),
    ("surfaces-and-labs", 3),
)
CANONICAL_RING_RANKS = dict(CANONICAL_RINGS)
CANONICAL_RING_PREFIXES = {
    "tcb-core": ("kernel", "governance", "verification", "evidence", "storage/sql"),
    "runtime-product": ("orchestration", "packaging/core"),
    "anchors-and-adapters": ("contracts", "p2p", "integrations", "integration"),
    "surfaces-and-labs": ("apps", "browser", "mobile", "cognition", "python", "examples"),
}
KNOWN_WAIVER_RULES = frozenset(
    {
        "dependency_wall",
        "authorization_allow",
        "pure_verifier",
        "work_identity",
        "embedded_assets",
        "migration_prefix",
        "workspace_membership",
    }
)
CONNECTOR_BLUEPRINTS_CONTRACT = "ConnectorBlueprintContractV1"
CONNECTOR_BLUEPRINTS_SCHEMA_VERSION = 1
CONNECTOR_BLUEPRINTS_REL_PATH = "docs/architecture/connectors-blueprints.json"
SLO_BUDGETS_CONTRACT = "SloBudgetsContractV1"
SLO_BUDGETS_SCHEMA_VERSION = 1
SLO_BUDGETS_REL_PATH = "scripts/load/slo-budgets.json"
SLO_K6_SCRIPT_REL_PATH = "scripts/load/http-slo.k6.js"
REQUIRED_SLO_SERVICES = (
    "arkhe-ask",
    "arkhe-runtime",
    "solana-swap-gateway",
    "arkhe-intra",
    "arkhe-custody",
    "arkhe_serving_gateway",
    "aaca-evidence-api",
)
OPENAPI_SPEC_TO_SLO_SERVICE = {
    "apps/arkhe-ask/openapi.json": "arkhe-ask",
    "apps/arkhe-custody/openapi.json": "arkhe-custody",
    "orchestration/arkhe-runtime/openapi.json": "arkhe-runtime",
    "orchestration/arkhe-runtime/config/solana-swap-openapi.json": "solana-swap-gateway",
    "integrations/arkhe-python-runtime/openapi.json": "arkhe_serving_gateway",
    "schemas/aaca/aaca-evidence-api.openapi.v1.json": "aaca-evidence-api",
}
REQUIRED_SLO_PROFILES = ("smoke", "load", "stress")
STRICT_AUTH_SLO_PROFILES = ("load", "stress")
SLO_HEALTH_ROUTE_RE = re.compile(
    r"(?:^|[/_-])(?:healthz?|readyz?|metrics)(?:[/_-]|$)", re.IGNORECASE
)
REQUIRED_EXTERNAL_CONNECTORS = ("juno", "agievm", "salesforce-crm-bridge", "mcp")
REQUIRED_CONNECTOR_SLA_FIELDS = (
    "p95_ms",
    "p99_ms",
    "timeout_ms",
    "rpo_seconds",
    "rto_seconds",
    "max_retries",
)
CONNECTOR_BLUEPRINT_ROOT_KEYS = frozenset(
    {
        "contract",
        "schema_version",
        "required_connectors",
        "schema",
        "connectors",
    }
)
CONNECTOR_BLUEPRINTS_SCHEMA_ALLOWED_KEYS = frozenset(
    {
        "required_connector_fields",
        "required_sla_fields",
    }
)
CONNECTOR_ENTRY_ALLOWED_KEYS = frozenset(
    {
        "diagram_ref",
        "sla",
        "multi_endpoint_failover",
        "fail_closed_modes",
        "integration_test_refs",
    }
)
CONNECTOR_SLA_ALLOWED_KEYS = frozenset(REQUIRED_CONNECTOR_SLA_FIELDS)
CONNECTOR_FAILOVER_ALLOWED_KEYS = frozenset({"supported", "status", "config_field"})
SLO_BUDGETS_ROOT_KEYS = frozenset(
    {
        "contract",
        "schema_version",
        "source_blueprints",
        "connectors",
        "services",
        "profiles",
    }
)
SLO_CONNECTOR_ALLOWED_KEYS = frozenset({"p95_ms", "p99_ms", "timeout_ms", "max_error_rate"})
SLO_SERVICE_ALLOWED_KEYS = frozenset(
    {
        "blueprint_ref",
        "default_base_url",
        "p95_ms",
        "p99_ms",
        "timeout_ms",
        "max_error_rate",
        "routes",
    }
)
SLO_BUDGET_ROUTE_ALLOWED_KEYS = frozenset(
    {
        "name",
        "method",
        "path",
        "expected_status",
        "requires_auth",
        "auth_mode",
        "origin_header",
        "requires_signed_body",
        "body_env",
        "headers",
        "body",
        "body_schema_example",
    }
)
SLO_BUDGET_PROFILE_ALLOWED_KEYS = frozenset(
    {
        "vus",
        "duration",
        "stages",
        "sleep_s",
        "fail_on_missing_auth",
    }
)
SLO_BUDGET_PROFILE_STAGE_ALLOWED_KEYS = frozenset(
    {
        "duration",
        "target",
    }
)
CONNECTOR_MAX_TIMEOUT_MS = {
    "agievm": 5000,
    "juno": 10000,
    "salesforce-crm-bridge": 10000,
    "mcp": 5000,
}
REQUIRED_CONNECTOR_FAIL_CLOSED_MODES = {
    "salesforce-crm-bridge": ("ERR_WITNESS_REQUIRED", "ERR_ROLLBACK_DETECTED"),
}
FAIL_CLOSED_MODE_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
MARKDOWN_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
ASCII_DIAGRAM_TOKENS = ("-->", "->", "┌", "+---")
ADR_CATALOG_REL_PATH = "docs/adr/README.md"
ADR_TEMPLATE_REL_PATH = "docs/adr/0000-template.md"
ADR_TEMPLATE_GEOPOLITICAL_SECTION_HEADING = (
    "## Contexto Geopolítico, Histórico e de Sistemas de Poder"
)
REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_HEADERS = (
    "Dimensão",
    "Exposição e Atores / Jurisdições",
    "Mecanismo de Falha ou Captura",
    "Mitigação Arquitetural / Limite Assumido",
)
REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_DIMENSIONS = (
    "Jurisdição e Conflito de Leis",
    "Adversários Estatais e Captura Institucional",
    "Sanções, Controles de Exportação e Cadeia de Suprimentos",
    "Dinâmica Macro-Histórica e Assimetria de Poder",
)
PRIORITY_GEOPOLITICAL_ADRS = (
    "docs/adr/ADR-010-kya-brasil-consume-or-mirror.md",
    "docs/adr/ADR-014-afir-as-default.md",
    "docs/adr/ADR-017-bft-limits.md",
    "docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md",
)
ADR_DECISION_SCHEMA_REL_PATH = "schemas/adr-decision-record.v1.schema.json"
ADR_FRONTMATTER_MIN_NUM = 32
ADR_MIN_SUBSTANTIVE_CHARS = 10
ADR_SUBSTANTIVE_FRONTMATTER_FIELDS = (
    "premortem_failure_modes",
    "second_order_effects",
    "steelman_alternative",
    "revisit_trigger",
)
PLACEHOLDER_DECISION_VALUES = frozenset(
    {
        "tbd",
        "todo",
        "n/a",
        "na",
        "pendente",
        "a definir",
        "nenhum",
        "nenhuma",
        "-",
        "--",
        "---",
        "—",
    }
)
ADR_FILENAME_RE = re.compile(r"^ADR-(\d+)(?:-.+)?\.md$")
ADR_SCOPED_ID_RE = re.compile(r"^`?([A-Z][A-Z0-9]*)-(\d+)`?$")
ADR_MARKDOWN_LINK_RE = re.compile(r"^\[([^\]]+)\]\(([^)]+)\)$")
ADR_STATUS_LINE_RE = re.compile(r"^\s*(?:\*\*)?Status(?:\*\*)?\s*:\s*(.+?)\s*$", re.IGNORECASE)
ADR_STRATEGIC_SCOPE_LINE_RE = re.compile(
    r"^\s*(?:\*\*)?(?:strategic_scope|escopo[\s_-]+estrat[eé]gico)(?:\*\*)?\s*:\s*(.+?)\s*$",
    re.IGNORECASE,
)
STRATEGIC_ADR_MIN_NUM = 32
STRATEGIC_ADR_SCOPES = frozenset({"institutional"})
GEOPOLITICAL_POWER_SECTION_LABEL = "Contexto Geopolítico, Histórico e de Sistemas de Poder"
ADR_REVERSIBILITY_LINE_RE = re.compile(
    r"^\s*(?:\*\*)?(?:Reversibilidade|Reversibility)(?:\*\*)?\s*:\s*(?:\*\*)?\s*(.+?)\s*$",
    re.IGNORECASE,
)
ADR_SCOPE_DIRS = {
    "ADR": "docs/adr",
    "GLOBAL": "docs/adr",
    "SQL": "storage/sql/docs/adr",
    "P2P": "p2p/docs/adr",
    "VERIF": "verification/docs/ADR",
    "GOV": "governance/arkhe-governance/docs",
    "PIX": "integrations/arkhe-pix/docs/adr",
    "KYA": "integrations/arkhe-kya/docs/adr",
    "ENT": "apps/arkhe-enterprise/docs/specs/adr",
}
VALID_ADR_STATUSES = frozenset(
    {
        "proposto",
        "aceito",
        "depreciado",
        "substituído",
        "substituido",
        "proposed",
        "accepted",
        "deprecated",
        "superseded",
    }
)
VALID_ADR_REVERSIBILITIES = frozenset({"1-way", "2-way"})
ADR_REVERSIBILITY_COMPATIBILITY = {
    "reversible": frozenset({"2-way"}),
    "partially_reversible": frozenset({"1-way", "2-way"}),
    "irreversible": frozenset({"1-way"}),
}
REQUIRED_ADR_SECTION_MATCHERS = (
    ("Contexto", ("contexto", "context")),
    ("Decisão", ("decisão", "decisao", "decision")),
    (
        "Alternativas Rejeitadas",
        ("alternativas rejeitadas", "alternativas", "rejected alternatives"),
    ),
    ("Consequências", ("consequências", "consequencias", "consequences")),
    (
        "Análise Estrutural, Pre-mortem e Vieses",
        (
            "análise estrutural",
            "analise estrutural",
            "pre-mortem",
            "premortem",
            "pré-mortem",
            "vieses",
        ),
    ),
    (
        "Validação e Testes Consumidores",
        ("validação", "validacao", "testes consumidores", "validation"),
    ),
)
# Historical and MANIFEST.sha256-sealed ADRs predating ADR-032 reversibility/pre-mortem enforcement (ADR-001..ADR-031, ADR-021).
# These are still validated for catalog indexing, existence, and ID uniqueness,
# but are exempt from retroactive section/header rewrites so sealed hashes remain intact.
LEGACY_EXEMPT_ADRS = frozenset(
    {
        "docs/adr/ADR-001-cognition-no-authority.md",
        "docs/adr/ADR-002-no-direct-wormgraph-write.md",
        "docs/adr/ADR-003-work-environment-boundary.md",
        "docs/adr/ADR-004-invariant-resolver.md",
        "docs/adr/ADR-005-ontology-snapshot.md",
        "docs/adr/ADR-006-resolution-bindings.md",
        "docs/adr/ADR-007-verified-path.md",
        "docs/adr/ADR-008-presentation-and-state.md",
        "docs/adr/ADR-009-onboarding-preview-before-commit.md",
        "docs/adr/ADR-010-kya-brasil-consume-or-mirror.md",
        "docs/adr/ADR-011-receipt-not-settlement.md",
        "docs/adr/ADR-012-pix-txid-as-evidence.md",
        "docs/adr/ADR-013-pinned-signer-poc.md",
        "docs/adr/ADR-014-afir-as-default.md",
        "docs/adr/ADR-015-omninode-for-weights.md",
        "docs/adr/ADR-016-mobile-mmr-strongbox.md",
        "docs/adr/ADR-017-bft-limits.md",
        "docs/adr/ADR-018-journal-persistence.md",
        "docs/adr/ADR-019-cloud-evidence-adapters.md",
        "docs/adr/ADR-020-juno-xclock-v2-and-cwhooks-exclusion.md",
        "docs/adr/ADR-021-politica-documental-ptbr-e-artefatos-selados-sha256.md",
        "docs/adr/ADR-022-append-only-via-revoke-and-trigger.md",
        "docs/adr/ADR-023-runtime-role-nosuperuser-nobypassrls.md",
        "docs/adr/ADR-024-partitioning-deferred.md",
        "docs/adr/ADR-025-mmr-checkpoint.md",
        "docs/adr/ADR-026-cqrs-materialized-views.md",
        "docs/adr/ADR-027-mcp-as-primary-surface.md",
        "docs/adr/ADR-028-cosign-as-container-bridge.md",
        "docs/adr/ADR-029-wormgraph-as-substrate.md",
        "docs/adr/ADR-030-golden-vectors-independence.md",
        "docs/adr/ADR-031-chunks-hash-partitioning-hnsw-outbox-cleanup.md",
    }
)


def _normalize_adr_status_token(raw_value):
    """Extract the leading status keyword from a Status: header or catalog cell."""
    cleaned = raw_value.strip().strip("*_`").strip()
    if not cleaned:
        return ""
    token = re.split(r"[\s(\.,;:/—–-]+", cleaned, maxsplit=1)[0]
    return token.lower()


def _normalize_adr_reversibility_token(raw_value):
    """Extract and normalize the leading 1-way/2-way token from a Reversibilidade: header."""
    cleaned = raw_value.strip().strip("*_`").strip()
    if not cleaned or "|" in cleaned:
        return cleaned.lower()
    token = re.split(r"[\s(\.,;:/—–]+", cleaned, maxsplit=1)[0].strip("*_`")
    return token.lower()


def parse_adr_catalog(readme_text):
    """Parse scoped ADR index entries from Markdown table rows in docs/adr/README.md."""
    entries = []
    for lineno, raw_line in enumerate(readme_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped.startswith("|") or not stripped.endswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) < 5:
            continue
        id_match = ADR_SCOPED_ID_RE.match(cells[0])
        if not id_match:
            continue
        scope, num_str = id_match.group(1), id_match.group(2)
        path_cell = cells[4].strip()
        link_match = ADR_MARKDOWN_LINK_RE.match(path_cell)
        rel_path = link_match.group(1).strip().strip("`") if link_match else path_cell.strip("`")
        entries.append(
            {
                "scoped_id": f"{scope}-{num_str}",
                "scope": scope,
                "num_str": num_str,
                "num": int(num_str),
                "title": cells[1],
                "status": cells[2],
                "date": cells[3],
                "path": rel_path,
                "line": lineno,
            }
        )
    return entries


def discover_adr_files(root=ROOT):
    """Discover all ADR-*.md files in the repository, skipping build/vendor/evidence trees."""
    skip_names = {
        ".git",
        "target",
        "node_modules",
        "__pycache__",
        "pkg",
        "dist",
        ".angular",
        ".venv",
    }
    root_resolved = Path(root).resolve()
    evidence_dir = (root_resolved / "docs/evidence").resolve()
    found = []
    for directory, dirs, files in os.walk(root_resolved):
        current = Path(directory).resolve()
        if current == evidence_dir:
            dirs[:] = []
            continue
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in skip_names and (current / d).resolve() != evidence_dir
        ]
        for name in sorted(files):
            if ADR_FILENAME_RE.match(name):
                found.append((current / name).relative_to(root_resolved).as_posix())
    return sorted(found)


def _extract_h2_headings(text):
    """Extract lowercased H2 heading texts outside fenced code blocks."""
    headings = []
    in_fence = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        heading_match = MARKDOWN_HEADING_RE.match(raw_line)
        if heading_match and len(heading_match.group(1)) == 2:
            headings.append(heading_match.group(2).strip().lower())
    return headings


def _has_geopolitical_power_section(headings):
    """Return True if H2 headings include the mandatory geopolitical/power-systems section."""
    return any(
        ("geopolítico" in heading or "geopolitico" in heading) and "sistemas de poder" in heading
        for heading in headings
    )


def _has_institutional_strategic_scope(text):
    """Return True if an ADR declares strategic_scope: institutional outside code fences."""
    in_fence = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        scope_match = ADR_STRATEGIC_SCOPE_LINE_RE.match(raw_line)
        if scope_match:
            raw_scopes = re.split(r"[\s,;]+", scope_match.group(1).strip().strip("*_`"))
            if any(token.lower() in STRATEGIC_ADR_SCOPES for token in raw_scopes if token):
                return True
    return False


def extract_adr_frontmatter(text):
    """Extract leading YAML frontmatter delimited by '---' lines.

    Returns (frontmatter_text | None, body_text, error_message | None).
    """
    normalized = text.removeprefix("\ufeff")
    lines = normalized.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, normalized, None
    for idx in range(1, len(lines)):
        if lines[idx].strip() in {"---", "..."}:
            frontmatter = "\n".join(lines[1:idx])
            body = "\n".join(lines[idx + 1 :])
            return frontmatter, body, None
    return None, normalized, "unterminated YAML frontmatter (missing closing '---')"


def _strip_yaml_inline_comment(raw):
    """Strip an unquoted YAML inline comment (# preceded by start-of-string or whitespace)."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(raw):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (idx == 0 or raw[idx - 1].isspace()):
                return raw[:idx]
    return raw


def _split_yaml_flow_list(inner):
    """Split a YAML flow sequence body by top-level commas, respecting quotes."""
    items = []
    buf = []
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if in_double:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
                buf.append(ch)
            elif ch == "'":
                in_single = True
                buf.append(ch)
            elif ch == ",":
                items.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
    if in_single or in_double:
        raise ValueError("unterminated quoted string inside inline list")
    tail = "".join(buf).strip()
    if tail or items:
        items.append(tail)
    return items


def _parse_yaml_scalar(raw):
    """Parse a YAML 1.2 scalar or inline flow list into a JSON-compatible Python value."""
    val = raw.strip()
    if not val:
        return None
    if val.startswith('"'):
        if len(val) < 2 or not val.endswith('"'):
            raise ValueError(f"unterminated double-quoted string: {val!r}")
        try:
            decoded = strict_json_loads(val, source="<adr-yaml-scalar>")
        except StrictParseError as exc:
            raise ValueError(f"invalid double-quoted string {val!r}: {exc}") from exc
        if not isinstance(decoded, str):
            raise ValueError(f"expected string literal, got {val!r}")
        return decoded
    if val.startswith("'"):
        if len(val) < 2 or not val.endswith("'"):
            raise ValueError(f"unterminated single-quoted string: {val!r}")
        return val[1:-1].replace("''", "'")
    if val.startswith("["):
        if not val.endswith("]"):
            raise ValueError(f"unterminated inline list: {val!r}")
        inner = val[1:-1].strip()
        if not inner:
            return []
        parts = _split_yaml_flow_list(inner)
        if any(not part for part in parts):
            raise ValueError(f"empty item in inline list: {val!r}")
        return [_parse_yaml_scalar(part) for part in parts]
    if val in {"true", "True", "TRUE"}:
        return True
    if val in {"false", "False", "FALSE"}:
        return False
    if val in {"null", "Null", "NULL", "~"}:
        return None
    lower = val.lower()
    if lower in {".nan", "nan", ".inf", "+.inf", "-.inf", "inf", "+inf", "-inf"}:
        raise ValueError(f"non-finite numeric literal not allowed: {val!r}")
    if re.fullmatch(r"[+-]?\d+", val):
        return int(val)
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+|\d+(?:\.\d+)?[eE][+-]?\d+)", val):
        num = float(val)
        if not math.isfinite(num):
            raise ValueError(f"non-finite numeric literal not allowed: {val!r}")
        return num
    return val


def parse_yaml_frontmatter(yaml_text):
    """Parse a flat/list YAML frontmatter mapping in fail-closed mode using stdlib only.

    Returns (mapping | None, error_message | None).
    """
    lines = yaml_text.splitlines()
    data = {}
    idx = 0
    total = len(lines)

    while idx < total:
        raw_line = lines[idx]
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            return None, f"line {idx + 1}: tabs are not allowed for YAML indentation"
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if raw_line[0].isspace():
            return None, f"line {idx + 1}: unexpected indentation outside a block value"
        if ":" not in raw_line:
            return None, f"line {idx + 1}: expected 'key: value' mapping entry, got {stripped!r}"
        key_raw, val_raw = raw_line.split(":", 1)
        key = key_raw.strip()
        if not key or not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
            return None, f"line {idx + 1}: invalid YAML mapping key {key_raw!r}"
        if key in data:
            return None, f"line {idx + 1}: duplicate YAML key {key!r}"

        rest = _strip_yaml_inline_comment(val_raw).strip()
        idx += 1

        if rest in {"|", "|-", "|+", ">", ">-", ">+"}:
            block_lines = []
            while idx < total:
                next_line = lines[idx]
                if not next_line.strip():
                    block_lines.append("")
                    idx += 1
                    continue
                if next_line[0].isspace():
                    if "\t" in next_line[: len(next_line) - len(next_line.lstrip(" \t"))]:
                        return None, f"line {idx + 1}: tabs are not allowed for YAML indentation"
                    block_lines.append(next_line)
                    idx += 1
                    continue
                break
            non_empty_indents = [
                len(line) - len(line.lstrip(" ")) for line in block_lines if line.strip()
            ]
            min_indent = min(non_empty_indents) if non_empty_indents else 0
            dedented = [line[min_indent:] if line.strip() else "" for line in block_lines]
            if rest.startswith(">"):
                joined = " ".join(line.strip() for line in dedented if line.strip())
            else:
                joined = "\n".join(dedented).strip("\n")
            data[key] = joined
            continue

        if rest == "":
            seq_items = []
            while idx < total:
                next_line = lines[idx]
                next_stripped = next_line.strip()
                if not next_stripped or next_stripped.startswith("#"):
                    idx += 1
                    continue
                if "\t" in next_line[: len(next_line) - len(next_line.lstrip(" \t"))]:
                    return None, f"line {idx + 1}: tabs are not allowed for YAML indentation"
                if next_stripped == "-" or next_stripped.startswith("- "):
                    item_raw = _strip_yaml_inline_comment(next_stripped[1:]).strip()
                    try:
                        seq_items.append(_parse_yaml_scalar(item_raw))
                    except ValueError as exc:
                        return None, f"line {idx + 1}: {exc}"
                    idx += 1
                    continue
                if not next_line[0].isspace():
                    break
                return None, f"line {idx + 1}: expected list item '- ...' under {key!r}"
            data[key] = seq_items if seq_items else None
            continue

        try:
            data[key] = _parse_yaml_scalar(rest)
        except ValueError as exc:
            return None, f"line {idx}: {exc}"

    return data, None


def _load_adr_decision_schema(schema_path):
    """Load and sanity-check the closed JSON Schema for ADR frontmatter."""
    try:
        schema = strict_json_load_object(schema_path)
    except (OSError, StrictParseError) as exc:
        return None, f"invalid ADR decision schema {schema_path}: {exc}"
    if schema.get("type") != "object":
        return None, f"ADR decision schema {schema_path} must declare root type 'object'"
    if schema.get("additionalProperties") is not False:
        return None, f"ADR decision schema {schema_path} must declare additionalProperties=false"
    if not isinstance(schema.get("required"), list) or not isinstance(
        schema.get("properties"), dict
    ):
        return (
            None,
            f"ADR decision schema {schema_path} must declare 'required' list and 'properties' object",
        )
    return schema, None


def _matches_json_schema_type(value, expected_type):
    """Return True if value satisfies the given JSON Schema primitive type."""
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return (
            isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
        )
    if expected_type == "null":
        return value is None
    return False


def validate_against_json_schema(instance, schema, path="$"):
    """Validate an instance against a Draft 2020-12 JSON Schema subset (stdlib-only, fail-closed)."""
    errors = []
    expected_type = schema.get("type")
    if isinstance(expected_type, str):
        if not _matches_json_schema_type(instance, expected_type):
            return [f"{path}: expected type '{expected_type}', got {type(instance).__name__}"]
    elif isinstance(expected_type, list):
        if not any(_matches_json_schema_type(instance, t) for t in expected_type):
            return [f"{path}: expected one of types {expected_type}, got {type(instance).__name__}"]

    if "const" in schema:
        expected_const = schema["const"]
        if type(instance) is not type(expected_const) or instance != expected_const:
            errors.append(f"{path}: value must equal {expected_const!r}, got {instance!r}")

    if "enum" in schema:
        allowed = schema["enum"]
        if not any(
            (
                type(instance) is type(opt)
                or (
                    isinstance(instance, (int, float))
                    and not isinstance(instance, bool)
                    and isinstance(opt, (int, float))
                    and not isinstance(opt, bool)
                )
            )
            and instance == opt
            for opt in allowed
        ):
            errors.append(f"{path}: invalid value {instance!r} (expected one of {allowed})")

    if isinstance(instance, dict):
        required_keys = schema.get("required", [])
        for key in required_keys:
            if key not in instance:
                errors.append(f"{path}: missing required field '{key}'")
        properties = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            unknown = sorted(set(instance.keys()) - set(properties.keys()))
            for key in unknown:
                errors.append(
                    f"{path}: additional property '{key}' is not allowed (additionalProperties: false)"
                )
        for key, prop_schema in properties.items():
            if key in instance and isinstance(prop_schema, dict):
                errors.extend(
                    validate_against_json_schema(instance[key], prop_schema, f"{path}.{key}")
                )

    elif isinstance(instance, list):
        min_items = schema.get("minItems")
        if isinstance(min_items, int) and len(instance) < min_items:
            errors.append(f"{path}: must contain at least {min_items} item(s), got {len(instance)}")
        max_items = schema.get("maxItems")
        if isinstance(max_items, int) and len(instance) > max_items:
            errors.append(f"{path}: must contain at most {max_items} item(s), got {len(instance)}")
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(instance):
                errors.extend(validate_against_json_schema(item, item_schema, f"{path}[{idx}]"))

    elif isinstance(instance, str):
        min_length = schema.get("minLength")
        if isinstance(min_length, int) and len(instance) < min_length:
            errors.append(f"{path}: string length must be >= {min_length}")
        pattern = schema.get("pattern")
        if isinstance(pattern, str) and re.search(pattern, instance) is None:
            errors.append(f"{path}: string {instance!r} does not match pattern {pattern!r}")

    elif isinstance(instance, (int, float)) and not isinstance(instance, bool):
        minimum = schema.get("minimum")
        if minimum is not None and instance < minimum:
            errors.append(f"{path}: value {instance} is less than minimum {minimum}")
        maximum = schema.get("maximum")
        if maximum is not None and instance > maximum:
            errors.append(f"{path}: value {instance} exceeds maximum {maximum}")
        exc_min = schema.get("exclusiveMinimum")
        if exc_min is not None and instance <= exc_min:
            errors.append(f"{path}: value {instance} must be > {exc_min}")
        exc_max = schema.get("exclusiveMaximum")
        if exc_max is not None and instance >= exc_max:
            errors.append(f"{path}: value {instance} must be < {exc_max}")

    return errors


def _normalize_decision_text(value):
    """Collapse whitespace and lowercase an ADR decision text value."""
    return " ".join(value.split()).lower()


def _is_placeholder_decision_value(value):
    """Return True when a decision text value is an explicit placeholder token."""
    normalized = _normalize_decision_text(value)
    return (
        normalized in PLACEHOLDER_DECISION_VALUES
        or normalized.rstrip(".") in PLACEHOLDER_DECISION_VALUES
    )


def _extract_substantive_section_text(body):
    """Extract non-placeholder substantive text outside HTML comments from an ADR section body."""
    cleaned = HTML_COMMENT_RE.sub("", body)
    substantive_parts = []
    for line in cleaned.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        part = stripped.strip(" -*>\t`")
        if not part:
            continue
        if _is_placeholder_decision_value(part):
            continue
        substantive_parts.append(part)
    joined = " ".join(substantive_parts)
    if _is_placeholder_decision_value(joined):
        return ""
    return joined


def _has_substantive_section_content(body):
    """Return True when an ADR section body has at least ADR_MIN_SUBSTANTIVE_CHARS non-placeholder chars."""
    return len(_extract_substantive_section_text(body)) >= ADR_MIN_SUBSTANTIVE_CHARS


def _validate_adr_frontmatter(rel_path, text, schema):
    """Validate structured YAML frontmatter on an ADR against the closed decision schema."""
    frontmatter_raw, _body, extract_err = extract_adr_frontmatter(text)
    if extract_err is not None:
        return [f"adr_catalog: {rel_path} {extract_err}"]
    if frontmatter_raw is None:
        return [
            f"adr_catalog: {rel_path} missing mandatory YAML frontmatter "
            f"(required for >= ADR-{ADR_FRONTMATTER_MIN_NUM:03d} by {ADR_DECISION_SCHEMA_REL_PATH})"
        ]
    parsed, parse_err = parse_yaml_frontmatter(frontmatter_raw)
    if parse_err is not None:
        return [f"adr_catalog: {rel_path} invalid YAML frontmatter: {parse_err}"]
    violations = validate_against_json_schema(parsed, schema)
    errors = [f"adr_catalog: {rel_path} frontmatter schema violation: {err}" for err in violations]
    if isinstance(parsed, dict):
        for field in ADR_SUBSTANTIVE_FRONTMATTER_FIELDS:
            if field not in parsed:
                continue
            raw_val = parsed[field]
            entries = []
            if isinstance(raw_val, str):
                entries.append((f"$.{field}", raw_val))
            elif isinstance(raw_val, list):
                for idx, item in enumerate(raw_val):
                    if isinstance(item, str):
                        entries.append((f"$.{field}[{idx}]", item))
            for field_path, text_val in entries:
                if _is_placeholder_decision_value(text_val):
                    errors.append(
                        f"adr_catalog: {rel_path} frontmatter placeholder value not allowed "
                        f"at {field_path}: {text_val!r}"
                    )
                elif (
                    len(text_val) >= ADR_MIN_SUBSTANTIVE_CHARS
                    and len(_normalize_decision_text(text_val)) < ADR_MIN_SUBSTANTIVE_CHARS
                ):
                    errors.append(
                        f"adr_catalog: {rel_path} frontmatter value at {field_path} "
                        f"must contain at least {ADR_MIN_SUBSTANTIVE_CHARS} non-whitespace characters"
                    )
    return errors


def _validate_new_adr_document(rel_path, text, adr_num=None):
    """Validate mandatory Status/Reversibilidade headers and MADR sections on non-legacy ADR documents."""
    errors = []
    frontmatter_raw, body_text, extract_err = extract_adr_frontmatter(text)
    status_token = None
    reversibility_token = None
    sections = []
    in_fence = False
    for raw_line in body_text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            if sections:
                sections[-1][1].append(raw_line)
            continue
        if in_fence:
            if sections:
                sections[-1][1].append(raw_line)
            continue
        if status_token is None:
            status_match = ADR_STATUS_LINE_RE.match(raw_line)
            if status_match:
                status_token = _normalize_adr_status_token(status_match.group(1))
        if reversibility_token is None:
            rev_match = ADR_REVERSIBILITY_LINE_RE.match(raw_line)
            if rev_match:
                reversibility_token = _normalize_adr_reversibility_token(rev_match.group(1))
        heading_match = MARKDOWN_HEADING_RE.match(raw_line)
        if heading_match and len(heading_match.group(1)) == 2:
            heading_text = heading_match.group(2).strip().lower()
            sections.append((heading_text, []))
            continue
        if sections:
            sections[-1][1].append(raw_line)

    if status_token is None:
        errors.append(f"adr_catalog: {rel_path} missing mandatory 'Status:' header")
    elif status_token not in VALID_ADR_STATUSES:
        errors.append(
            f"adr_catalog: {rel_path} has invalid Status value {status_token!r} "
            f"(expected one of {sorted(VALID_ADR_STATUSES)})"
        )

    if reversibility_token is None:
        errors.append(
            f"adr_catalog: {rel_path} missing mandatory 'Reversibilidade:' header "
            f"(expected one of {sorted(VALID_ADR_REVERSIBILITIES)})"
        )
    elif reversibility_token not in VALID_ADR_REVERSIBILITIES:
        errors.append(
            f"adr_catalog: {rel_path} has invalid Reversibilidade value {reversibility_token!r} "
            f"(expected one of {sorted(VALID_ADR_REVERSIBILITIES)})"
        )
    elif frontmatter_raw is not None and extract_err is None:
        parsed_fm, fm_parse_err = parse_yaml_frontmatter(frontmatter_raw)
        if fm_parse_err is None and isinstance(parsed_fm, dict):
            fm_reversibility = parsed_fm.get("reversibility")
            allowed_headers = ADR_REVERSIBILITY_COMPATIBILITY.get(fm_reversibility)
            if allowed_headers is not None and reversibility_token not in allowed_headers:
                errors.append(
                    f"adr_catalog: {rel_path} contradictory reversibility: "
                    f"frontmatter reversibility={fm_reversibility!r} is incompatible with "
                    f"'Reversibilidade: {reversibility_token}' "
                    f"(expected one of {sorted(allowed_headers)})"
                )

    section_bodies = [(heading, "\n".join(body_lines)) for heading, body_lines in sections]
    enforce_substantive_sections = adr_num is not None and adr_num >= ADR_FRONTMATTER_MIN_NUM

    for label, keywords in REQUIRED_ADR_SECTION_MATCHERS:
        matched_bodies = [
            body for heading, body in section_bodies if any(kw in heading for kw in keywords)
        ]
        if not matched_bodies:
            errors.append(f"adr_catalog: {rel_path} missing mandatory section '## {label}'")
        elif enforce_substantive_sections and not any(
            _has_substantive_section_content(body) for body in matched_bodies
        ):
            errors.append(
                f"adr_catalog: {rel_path} section '## {label}' must contain at least "
                f"{ADR_MIN_SUBSTANTIVE_CHARS} non-placeholder characters"
            )

    requires_geopolitical = (
        adr_num is not None and adr_num >= STRATEGIC_ADR_MIN_NUM
    ) or _has_institutional_strategic_scope(text)
    if requires_geopolitical:
        geo_bodies = [
            body for heading, body in section_bodies if _has_geopolitical_power_section([heading])
        ]
        if not geo_bodies:
            errors.append(
                f"adr_catalog: {rel_path} missing mandatory strategic section "
                f"'## {GEOPOLITICAL_POWER_SECTION_LABEL}'"
            )
        elif enforce_substantive_sections and not any(
            _has_substantive_section_content(body) for body in geo_bodies
        ):
            errors.append(
                f"adr_catalog: {rel_path} section '## {GEOPOLITICAL_POWER_SECTION_LABEL}' "
                f"must contain at least {ADR_MIN_SUBSTANTIVE_CHARS} non-placeholder characters"
            )
    return errors


def check_adr_template_geopolitical_power_section(root=ROOT):
    """Validate that docs/adr/0000-template.md includes the geopolitical, historical, and power-systems table."""
    errors = []
    root_resolved = Path(root).resolve()
    template_path = root_resolved / ADR_TEMPLATE_REL_PATH
    if not template_path.is_file():
        return [f"adr_catalog: missing standard template {ADR_TEMPLATE_REL_PATH}"]

    template_text = template_path.read_text(encoding="utf-8")
    if ADR_TEMPLATE_GEOPOLITICAL_SECTION_HEADING not in template_text:
        errors.append(
            f"adr_catalog: {ADR_TEMPLATE_REL_PATH} missing mandatory section "
            f"'{ADR_TEMPLATE_GEOPOLITICAL_SECTION_HEADING}'"
        )

    for header in REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_HEADERS:
        if header not in template_text:
            errors.append(
                f"adr_catalog: {ADR_TEMPLATE_REL_PATH} missing geopolitical table header {header!r}"
            )

    for dimension in REQUIRED_ADR_TEMPLATE_GEOPOLITICAL_DIMENSIONS:
        if dimension not in template_text:
            errors.append(
                f"adr_catalog: {ADR_TEMPLATE_REL_PATH} missing geopolitical dimension {dimension!r}"
            )

    return errors


def check_adr_catalog(root=ROOT, legacy_exempt=LEGACY_EXEMPT_ADRS, schema_path=None):
    """Fail closed if any ADR is unindexed, collides IDs within a scope, or lacks required MADR structure."""
    errors = []
    root_resolved = Path(root).resolve()
    catalog_path = root_resolved / ADR_CATALOG_REL_PATH
    template_path = root_resolved / ADR_TEMPLATE_REL_PATH
    resolved_schema_path = (
        Path(schema_path)
        if schema_path is not None
        else (root_resolved / ADR_DECISION_SCHEMA_REL_PATH)
    )

    if not template_path.is_file():
        errors.append(f"adr_catalog: missing standard template {ADR_TEMPLATE_REL_PATH}")
    else:
        template_headings = _extract_h2_headings(template_path.read_text(encoding="utf-8"))
        if not _has_geopolitical_power_section(template_headings):
            errors.append(
                f"adr_catalog: template {ADR_TEMPLATE_REL_PATH} missing mandatory section "
                f"'## {GEOPOLITICAL_POWER_SECTION_LABEL}'"
            )
        errors.extend(check_adr_template_geopolitical_power_section(root_resolved))

    if not catalog_path.is_file():
        errors.append(f"adr_catalog: missing master catalog {ADR_CATALOG_REL_PATH}")
        return errors

    entries = parse_adr_catalog(catalog_path.read_text(encoding="utf-8"))
    if not entries:
        errors.append(f"adr_catalog: no ADR entries parsed from {ADR_CATALOG_REL_PATH}")
        return errors

    dir_to_scopes = {}
    for scope, rel_dir in ADR_SCOPE_DIRS.items():
        dir_to_scopes.setdefault(Path(rel_dir).as_posix(), set()).add(scope)
    seen_scoped_ids = {}
    seen_scope_nums = {}
    seen_paths = {}
    indexed_paths = set()

    for entry in entries:
        scoped_id = entry["scoped_id"]
        scope = entry["scope"]
        num = entry["num"]
        rel_path = entry["path"]
        lineno = entry["line"]

        if scoped_id in seen_scoped_ids:
            errors.append(
                f"adr_catalog: duplicate scoped ID {scoped_id} in {ADR_CATALOG_REL_PATH} "
                f"(lines {seen_scoped_ids[scoped_id]} and {lineno})"
            )
        else:
            seen_scoped_ids[scoped_id] = lineno

        scope_key = (scope, num)
        if scope_key in seen_scope_nums:
            errors.append(
                f"adr_catalog: duplicate ADR numeric ID {num} in scope {scope}: "
                f"{seen_scope_nums[scope_key]} and {scoped_id}"
            )
        else:
            seen_scope_nums[scope_key] = scoped_id

        status_token = _normalize_adr_status_token(entry["status"])
        if status_token not in VALID_ADR_STATUSES:
            errors.append(
                f"adr_catalog: invalid status {entry['status']!r} for {scoped_id} "
                f"in {ADR_CATALOG_REL_PATH}:{lineno}"
            )

        raw_date = entry["date"].strip().strip("`")
        if not ISO_DATE_RE.match(raw_date):
            errors.append(
                f"adr_catalog: date must be YYYY-MM-DD for {scoped_id} "
                f"in {ADR_CATALOG_REL_PATH}:{lineno}, got {raw_date!r}"
            )
        else:
            try:
                datetime.date.fromisoformat(raw_date)
            except ValueError:
                errors.append(
                    f"adr_catalog: invalid calendar date {raw_date!r} for {scoped_id} "
                    f"in {ADR_CATALOG_REL_PATH}:{lineno}"
                )

        path_obj = Path(rel_path)
        if (
            not rel_path
            or path_obj.is_absolute()
            or ".." in path_obj.parts
            or rel_path.startswith("/")
        ):
            errors.append(
                f"adr_catalog: invalid relative path {rel_path!r} for {scoped_id} "
                f"in {ADR_CATALOG_REL_PATH}:{lineno}"
            )
            continue

        norm_path = path_obj.as_posix()
        if norm_path in seen_paths:
            errors.append(
                f"adr_catalog: duplicate catalog path {norm_path} for {seen_paths[norm_path]} and {scoped_id}"
            )
        else:
            seen_paths[norm_path] = scoped_id
        indexed_paths.add(norm_path)

        target_file = (root_resolved / path_obj).resolve()
        if not target_file.is_relative_to(root_resolved) or not target_file.is_file():
            errors.append(
                f"adr_catalog: catalog entry {scoped_id} points to missing file {norm_path}"
            )
            continue

        fname_match = ADR_FILENAME_RE.match(path_obj.name)
        if not fname_match:
            errors.append(
                f"adr_catalog: catalog entry {scoped_id} path {norm_path} does not match ADR-<num>*.md"
            )
        elif int(fname_match.group(1)) != num:
            errors.append(
                f"adr_catalog: numeric ID mismatch for {scoped_id}: "
                f"catalog has {num}, filename {path_obj.name} has {int(fname_match.group(1))}"
            )

        parent_dir = path_obj.parent.as_posix()
        allowed_scopes = dir_to_scopes.get(parent_dir)
        if allowed_scopes is not None and scope not in allowed_scopes:
            errors.append(
                f"adr_catalog: scope mismatch for {norm_path}: "
                f"expected prefix in {sorted(allowed_scopes)}, got {scope}"
            )

    discovered = discover_adr_files(root_resolved)
    has_frontmatter_required_adr = any(
        (m := ADR_FILENAME_RE.match(Path(rel_path).name)) is not None
        and int(m.group(1)) >= ADR_FRONTMATTER_MIN_NUM
        for rel_path in discovered
    )
    decision_schema = None
    if (
        schema_path is not None
        or root_resolved == ROOT.resolve()
        or has_frontmatter_required_adr
        or resolved_schema_path.is_file()
    ):
        if not resolved_schema_path.is_file():
            errors.append(
                f"adr_catalog: missing ADR decision record schema {ADR_DECISION_SCHEMA_REL_PATH}"
            )
        else:
            decision_schema, schema_err = _load_adr_decision_schema(resolved_schema_path)
            if schema_err is not None:
                errors.append(f"adr_catalog: {schema_err}")
            elif template_path.is_file():
                template_text = template_path.read_text(encoding="utf-8")
                errors.extend(
                    _validate_adr_frontmatter(ADR_TEMPLATE_REL_PATH, template_text, decision_schema)
                )

    discovered_by_dir_num = {}
    for rel_path in discovered:
        path_obj = Path(rel_path)
        parent_dir = path_obj.parent.as_posix()
        fname_match = ADR_FILENAME_RE.match(path_obj.name)
        file_num = None
        if fname_match:
            file_num = int(fname_match.group(1))
            dir_key = (parent_dir, file_num)
            if dir_key in discovered_by_dir_num:
                errors.append(
                    f"adr_catalog: duplicate ADR numeric ID {file_num} in directory {parent_dir}: "
                    f"{discovered_by_dir_num[dir_key]} and {rel_path}"
                )
            else:
                discovered_by_dir_num[dir_key] = rel_path

        if rel_path not in indexed_paths:
            errors.append(
                f"adr_catalog: unindexed ADR file {rel_path} "
                f"(register it in {ADR_CATALOG_REL_PATH})"
            )

        requires_frontmatter = file_num is not None and file_num >= ADR_FRONTMATTER_MIN_NUM
        if rel_path not in legacy_exempt or requires_frontmatter:
            text = (root_resolved / rel_path).read_text(encoding="utf-8")
            if rel_path not in legacy_exempt:
                errors.extend(_validate_new_adr_document(rel_path, text, adr_num=file_num))
            if requires_frontmatter and decision_schema is not None:
                errors.extend(_validate_adr_frontmatter(rel_path, text, decision_schema))

    return errors


def _slugify_markdown_heading(text):
    """Compute a GFM-compatible anchor slug from a Markdown heading title."""
    cleaned = re.sub(r"\s*\{#[^}]+\}\s*$", "", text.strip())
    cleaned = cleaned.lower()
    cleaned = re.sub(r"[^\w\s-]", "", cleaned)
    cleaned = re.sub(r"\s+", "-", cleaned.strip())
    return cleaned


def _section_has_mermaid_or_ascii_diagram(markdown_text, anchor):
    """Return (section_found, has_diagram) for the target Markdown anchor."""
    lines = markdown_text.splitlines()
    in_fence = False
    section_level = None
    section_lines = []
    for raw_line in lines:
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            if section_level is not None:
                section_lines.append(raw_line)
            in_fence = not in_fence
            continue
        if not in_fence:
            heading = MARKDOWN_HEADING_RE.match(raw_line)
            if heading:
                level = len(heading.group(1))
                title = heading.group(2)
                if section_level is None:
                    if _slugify_markdown_heading(title) == anchor:
                        section_level = level
                        continue
                else:
                    if level <= section_level:
                        break
        if section_level is not None:
            section_lines.append(raw_line)

    if section_level is None:
        return False, False

    in_block = False
    block_lang = ""
    block_lines = []
    for raw_line in section_lines:
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            if not in_block:
                in_block = True
                block_lang = stripped[3:].strip().lower()
                block_lines = []
            else:
                non_empty = [ln for ln in block_lines if ln.strip()]
                if block_lang == "mermaid" and non_empty:
                    return True, True
                if any(token in ln for ln in non_empty for token in ASCII_DIAGRAM_TOKENS):
                    return True, True
                in_block = False
                block_lang = ""
                block_lines = []
        elif in_block:
            block_lines.append(raw_line)
    return True, False


def _check_unknown_keys(mapping, allowed_keys, prefix, errors):
    """Append a fail-closed error if mapping contains any key outside allowed_keys."""
    unknown = sorted(set(mapping.keys()) - allowed_keys)
    if unknown:
        errors.append(f"{prefix}: unknown keys not allowed by closed schema: {', '.join(unknown)}")


def check_connector_blueprints(root=ROOT, catalog_path=None):
    """Fail closed if docs/architecture/connectors-blueprints.json is missing, incomplete, or stale."""
    errors = []
    root_resolved = Path(root).resolve()
    if catalog_path is not None:
        resolved_catalog = Path(catalog_path)
    else:
        env_override = os.environ.get("ARKHE_CONNECTOR_BLUEPRINTS_PATH", "").strip()
        if env_override:
            override_path = Path(env_override)
            resolved_catalog = (
                override_path if override_path.is_absolute() else root_resolved / override_path
            )
        else:
            resolved_catalog = root_resolved / CONNECTOR_BLUEPRINTS_REL_PATH

    if not resolved_catalog.is_file():
        return [
            f"connector_blueprints: missing catalog file {CONNECTOR_BLUEPRINTS_REL_PATH} "
            f"(resolved: {resolved_catalog})"
        ]

    try:
        catalog = strict_json_load_object(resolved_catalog)
    except (OSError, StrictParseError) as exc:
        return [f"connector_blueprints: invalid JSON in {resolved_catalog}: {exc}"]

    _check_unknown_keys(
        catalog,
        CONNECTOR_BLUEPRINT_ROOT_KEYS,
        "connector_blueprints",
        errors,
    )
    if "schema" in catalog:
        if isinstance(catalog["schema"], dict):
            _check_unknown_keys(
                catalog["schema"],
                CONNECTOR_BLUEPRINTS_SCHEMA_ALLOWED_KEYS,
                "connector_blueprints.schema",
                errors,
            )
        else:
            errors.append("connector_blueprints: 'schema' must be a JSON object")

    if catalog.get("contract") != CONNECTOR_BLUEPRINTS_CONTRACT:
        errors.append(
            f"connector_blueprints: contract must be {CONNECTOR_BLUEPRINTS_CONTRACT!r}, "
            f"got {catalog.get('contract')!r}"
        )

    schema_version = catalog.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != CONNECTOR_BLUEPRINTS_SCHEMA_VERSION:
        errors.append(
            f"connector_blueprints: schema_version must be {CONNECTOR_BLUEPRINTS_SCHEMA_VERSION}, "
            f"got {schema_version!r}"
        )

    connectors = catalog.get("connectors")
    if not isinstance(connectors, dict) or not connectors:
        errors.append("connector_blueprints: missing or empty 'connectors' mapping")
        return errors

    for required in REQUIRED_EXTERNAL_CONNECTORS:
        if required not in connectors:
            errors.append(f"connector_blueprints: missing required external connector '{required}'")

    for name in sorted(set(REQUIRED_EXTERNAL_CONNECTORS) | set(connectors.keys())):
        if name not in connectors:
            continue
        entry = connectors[name]
        prefix = f"connector_blueprints[{name}]"
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: connector entry must be a JSON object")
            continue

        _check_unknown_keys(
            entry,
            CONNECTOR_ENTRY_ALLOWED_KEYS,
            prefix,
            errors,
        )

        # 1. diagram_ref: <relative-markdown-file>#<section-anchor> with Mermaid/ASCII diagram.
        diagram_ref = entry.get("diagram_ref")
        if not isinstance(diagram_ref, str) or not diagram_ref.strip() or "#" not in diagram_ref:
            errors.append(
                f"{prefix}: missing or invalid 'diagram_ref' (expected '<relative_path>#<section_anchor>')"
            )
        else:
            rel_doc, anchor = diagram_ref.strip().split("#", 1)
            rel_doc = rel_doc.strip()
            anchor = anchor.strip().lower()
            rel_doc_path = Path(rel_doc)
            if (
                not rel_doc
                or not anchor
                or rel_doc_path.is_absolute()
                or ".." in rel_doc_path.parts
                or rel_doc.startswith("/")
            ):
                errors.append(f"{prefix}: invalid relative 'diagram_ref' path {diagram_ref!r}")
            else:
                doc_file = (root_resolved / rel_doc_path).resolve()
                if not doc_file.is_relative_to(root_resolved) or not doc_file.is_file():
                    errors.append(f"{prefix}: diagram_ref target file does not exist: {rel_doc}")
                else:
                    doc_text = doc_file.read_text(encoding="utf-8")
                    section_found, has_diagram = _section_has_mermaid_or_ascii_diagram(
                        doc_text, anchor
                    )
                    if not section_found:
                        errors.append(
                            f"{prefix}: diagram_ref section '#{anchor}' not found in {rel_doc}"
                        )
                    elif not has_diagram:
                        errors.append(
                            f"{prefix}: diagram_ref section '{diagram_ref}' lacks a Mermaid or ASCII diagram"
                        )

        # 2. sla: mandatory numeric fields with coherent bounds.
        sla = entry.get("sla")
        if not isinstance(sla, dict):
            errors.append(f"{prefix}: missing or invalid 'sla' object")
        else:
            _check_unknown_keys(
                sla,
                CONNECTOR_SLA_ALLOWED_KEYS,
                f"{prefix}.sla",
                errors,
            )
            sla_values = {}
            for field in REQUIRED_CONNECTOR_SLA_FIELDS:
                val = sla.get(field)
                if (
                    isinstance(val, bool)
                    or not isinstance(val, (int, float))
                    or not math.isfinite(val)
                ):
                    errors.append(f"{prefix}: sla.{field} must be a finite number, got {val!r}")
                    continue
                sla_values[field] = val
            if "p95_ms" in sla_values and sla_values["p95_ms"] <= 0:
                errors.append(f"{prefix}: sla.p95_ms must be > 0")
            if "p99_ms" in sla_values and sla_values["p99_ms"] <= 0:
                errors.append(f"{prefix}: sla.p99_ms must be > 0")
            if "timeout_ms" in sla_values and sla_values["timeout_ms"] <= 0:
                errors.append(f"{prefix}: sla.timeout_ms must be > 0")
            if (
                "p95_ms" in sla_values
                and "p99_ms" in sla_values
                and sla_values["p95_ms"] > sla_values["p99_ms"]
            ):
                errors.append(f"{prefix}: sla.p95_ms must be <= sla.p99_ms")
            if (
                "p99_ms" in sla_values
                and "timeout_ms" in sla_values
                and sla_values["p99_ms"] > sla_values["timeout_ms"]
            ):
                errors.append(f"{prefix}: sla.p99_ms must be <= sla.timeout_ms")
            if "rpo_seconds" in sla_values and sla_values["rpo_seconds"] < 0:
                errors.append(f"{prefix}: sla.rpo_seconds must be >= 0")
            if "rto_seconds" in sla_values and sla_values["rto_seconds"] < 0:
                errors.append(f"{prefix}: sla.rto_seconds must be >= 0")
            if "max_retries" in sla_values:
                if not isinstance(sla_values["max_retries"], int) or sla_values["max_retries"] < 0:
                    errors.append(f"{prefix}: sla.max_retries must be an integer >= 0")
            max_timeout_ms = CONNECTOR_MAX_TIMEOUT_MS.get(name)
            if (
                max_timeout_ms is not None
                and "timeout_ms" in sla_values
                and sla_values["timeout_ms"] > max_timeout_ms
            ):
                errors.append(
                    f"{prefix}: sla.timeout_ms ({sla_values['timeout_ms']}) exceeds canonical ceiling {max_timeout_ms}"
                )

        failover = entry.get("multi_endpoint_failover")
        if name == "juno":
            if not isinstance(failover, dict):
                errors.append(f"{prefix}: missing or invalid 'multi_endpoint_failover' object")
            else:
                _check_unknown_keys(
                    failover,
                    CONNECTOR_FAILOVER_ALLOWED_KEYS,
                    f"{prefix}.multi_endpoint_failover",
                    errors,
                )
                if failover.get("supported") is not True:
                    errors.append(
                        f"{prefix}: multi_endpoint_failover.supported must be true, "
                        f"got {failover.get('supported')!r}"
                    )
                status = failover.get("status")
                if not isinstance(status, str) or status.strip() != "implemented":
                    errors.append(
                        f"{prefix}: multi_endpoint_failover.status must be 'implemented', "
                        f"got {status!r}"
                    )
                config_field = failover.get("config_field")
                if not isinstance(config_field, str) or not config_field.strip():
                    errors.append(
                        f"{prefix}: multi_endpoint_failover.config_field must be a non-empty string, "
                        f"got {config_field!r}"
                    )
        elif failover is not None:
            if not isinstance(failover, dict):
                errors.append(f"{prefix}: invalid 'multi_endpoint_failover' object")
            else:
                _check_unknown_keys(
                    failover,
                    CONNECTOR_FAILOVER_ALLOWED_KEYS,
                    f"{prefix}.multi_endpoint_failover",
                    errors,
                )

        # 3. fail_closed_modes: non-empty list of verifiable error/rejection codes.
        modes = entry.get("fail_closed_modes")
        if not isinstance(modes, list) or not modes:
            errors.append(f"{prefix}: 'fail_closed_modes' must be a non-empty list")
        else:
            seen_modes = set()
            for idx, mode in enumerate(modes):
                if (
                    not isinstance(mode, str)
                    or not mode.strip()
                    or mode != mode.strip()
                    or not FAIL_CLOSED_MODE_RE.match(mode)
                ):
                    errors.append(
                        f"{prefix}: fail_closed_modes[{idx}] must be a valid error/rejection code, got {mode!r}"
                    )
                    continue
                if mode in seen_modes:
                    errors.append(f"{prefix}: duplicate fail_closed_modes entry {mode!r}")
                seen_modes.add(mode)
            for required_mode in REQUIRED_CONNECTOR_FAIL_CLOSED_MODES.get(name, ()):
                if required_mode not in seen_modes:
                    errors.append(
                        f"{prefix}: fail_closed_modes missing required code {required_mode!r}"
                    )

        # 4. integration_test_refs: non-empty list of existing relative test file paths.
        test_refs = entry.get("integration_test_refs")
        if not isinstance(test_refs, list) or not test_refs:
            errors.append(f"{prefix}: 'integration_test_refs' must be a non-empty list")
        else:
            seen_refs = set()
            for idx, raw_ref in enumerate(test_refs):
                if not isinstance(raw_ref, str) or not raw_ref.strip():
                    errors.append(
                        f"{prefix}: integration_test_refs[{idx}] must be a non-empty path string"
                    )
                    continue
                norm_ref = raw_ref.strip()
                ref_path = Path(norm_ref)
                if ref_path.is_absolute() or ".." in ref_path.parts or norm_ref.startswith("/"):
                    errors.append(
                        f"{prefix}: invalid relative integration_test_refs path {norm_ref!r}"
                    )
                    continue
                if norm_ref in seen_refs:
                    errors.append(f"{prefix}: duplicate integration_test_refs path {norm_ref!r}")
                    continue
                seen_refs.add(norm_ref)
                resolved_test = (root_resolved / ref_path).resolve()
                if not resolved_test.is_relative_to(root_resolved) or not resolved_test.is_file():
                    errors.append(
                        f"{prefix}: integration_test_refs target does not exist: {norm_ref}"
                    )

    return errors


def check_container_rust_toolchain_parity(root=ROOT):
    """Fail closed if any container Rust builder FROM tag diverges from rust-toolchain.toml."""
    errors = []
    toolchain_path = root / "rust-toolchain.toml"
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
        container_path = root / rel_path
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


def _waiver_today(today=None):
    """Return reference UTC date for waiver expiration checks (supports env override for tests)."""
    if today is not None:
        if isinstance(today, str):
            return datetime.date.fromisoformat(today)
        return today
    override = os.environ.get("ARKHE_WAIVER_TODAY", "").strip()
    if override:
        if not ISO_DATE_RE.match(override):
            raise ValueError(f"invalid ARKHE_WAIVER_TODAY date format: {override!r}")
        return datetime.date.fromisoformat(override)
    return datetime.datetime.now(datetime.UTC).date()


def parse_boundary_waivers(architecture, today=None):
    """Parse and validate time-boxed boundary_waivers; fail closed on missing/malformed/expired entries."""
    errors = []
    raw_waivers = architecture.get("boundary_waivers", [])
    if not isinstance(raw_waivers, list):
        return [], ["boundary_waivers must be a JSON list"]
    try:
        ref_date = _waiver_today(today)
    except ValueError as error:
        return [], [str(error)]

    valid = []
    seen_ids = set()
    for index, entry in enumerate(raw_waivers):
        label = f"boundary_waivers[{index}]"
        if not isinstance(entry, dict):
            errors.append(f"{label}: waiver entry must be an object")
            continue

        entry_errors = []
        for field in REQUIRED_WAIVER_FIELDS:
            value = entry.get(field)
            if not isinstance(value, str) or not value.strip():
                entry_errors.append(f"{label}: missing or empty mandatory field '{field}'")

        waiver_id = entry.get("id", "").strip() if isinstance(entry.get("id"), str) else ""
        if waiver_id:
            if waiver_id in seen_ids:
                entry_errors.append(f"{label}: duplicate boundary waiver id '{waiver_id}'")
            seen_ids.add(waiver_id)

        raw_path = entry.get("path", "").strip() if isinstance(entry.get("path"), str) else ""
        norm_path = ""
        if raw_path:
            rel = Path(raw_path)
            if rel.is_absolute() or ".." in rel.parts or raw_path.startswith("/"):
                entry_errors.append(
                    f"{label} ({waiver_id or 'unknown'}): invalid relative path '{raw_path}'"
                )
            else:
                norm_path = rel.as_posix().rstrip("/")

        rule = entry.get("rule")
        if rule is not None:
            if not isinstance(rule, str) or rule.strip() not in KNOWN_WAIVER_RULES:
                entry_errors.append(
                    f"{label} ({waiver_id or 'unknown'}): unknown waiver rule {rule!r}"
                )
            else:
                rule = rule.strip()

        detail = entry.get("detail")
        if detail is not None:
            if not isinstance(detail, str) or not detail.strip():
                entry_errors.append(
                    f"{label} ({waiver_id or 'unknown'}): optional field 'detail' must be a non-empty string"
                )
            else:
                detail = detail.strip()

        raw_expires = (
            entry.get("expires_on", "").strip() if isinstance(entry.get("expires_on"), str) else ""
        )
        if raw_expires:
            if not ISO_DATE_RE.match(raw_expires):
                entry_errors.append(
                    f"{label} ({waiver_id or 'unknown'}): expires_on must be YYYY-MM-DD, got {raw_expires!r}"
                )
            else:
                try:
                    expires_date = datetime.date.fromisoformat(raw_expires)
                except ValueError:
                    entry_errors.append(
                        f"{label} ({waiver_id or 'unknown'}): invalid expires_on calendar date {raw_expires!r}"
                    )
                else:
                    if ref_date > expires_date:
                        entry_errors.append(
                            f"expired boundary waiver '{waiver_id or label}' ({norm_path or raw_path}): "
                            f"expired on {raw_expires} (current date {ref_date.isoformat()})"
                        )

        if entry_errors:
            errors.extend(entry_errors)
            continue

        valid.append(
            {
                "id": waiver_id,
                "path": norm_path,
                "owner": entry["owner"].strip(),
                "reason": entry["reason"].strip(),
                "expires_on": raw_expires,
                "rule": rule,
                "detail": detail,
            }
        )
    return valid, errors


def has_active_waiver(waivers, *, rule, path, detail=None):
    """Return True if an active, validated waiver matches the given rule, path, and optional detail."""
    norm_path = Path(path).as_posix().rstrip("/")
    for waiver in waivers or ():
        if waiver.get("path") != norm_path:
            continue
        waiver_rule = waiver.get("rule")
        if waiver_rule is not None and waiver_rule != rule:
            continue
        waiver_detail = waiver.get("detail")
        if detail is not None and waiver_detail is not None and waiver_detail != detail:
            continue
        return True
    return False


def check_migration_prefixes(migrations_dir, require_timestamp=False):
    """Fail closed if any SQL migration lacks a numeric prefix before '_' or shares a version."""
    errors = []
    seen = {}
    for path in sorted(migrations_dir.glob("*.sql")):
        name = path.name
        prefix, sep, _ = name.partition("_")
        if not sep or not prefix or not (prefix.isascii() and prefix.isdigit()):
            errors.append(f'migration missing numeric prefix before "_": {name}')
            continue
        if require_timestamp and len(prefix) != 14:
            errors.append(f"migration prefix must be 14-digit YYYYMMDDNNNNNN timestamp: {name}")
            continue
        version = int(prefix)
        if version in seen:
            errors.append(
                f"duplicate migration numeric prefix {version}: {seen[version]} and {name}"
            )
        else:
            seen[version] = name
    return errors


def discover_sql_migration_dirs(root, ignored_roots=None):
    """Discover all directories named 'migrations' containing '*.sql' files in the repository."""
    skip_names = {".git", "target", "node_modules", "__pycache__", "pkg", "dist", ".angular"}
    ignored = {p.resolve() for p in (ignored_roots or set())}
    evidence_dir = (root / "docs/evidence").resolve()
    found = set()
    for directory, dirs, files in os.walk(root):
        current = Path(directory).resolve()
        if current == evidence_dir or current in ignored:
            dirs[:] = []
            continue
        dirs[:] = [
            d
            for d in dirs
            if d not in skip_names
            and (current / d).resolve() != evidence_dir
            and (current / d).resolve() not in ignored
        ]
        if Path(directory).name == "migrations" and any(f.endswith(".sql") for f in files):
            found.add(Path(directory).relative_to(root).as_posix())
    return found


def discover_migration_dirs(root, excluded=None):
    """Discover every SQL migrations directory in the repository, skipping build/vendor trees."""
    excluded = set(excluded or ())
    found = []
    for directory, dirs, files in os.walk(root):
        dirs[:] = [
            d
            for d in sorted(dirs)
            if d not in ["target", "node_modules", "__pycache__", ".git", "pkg", "dist", ".angular"]
            and (Path(directory) / d).resolve() not in excluded
        ]
        current = Path(directory)
        if current.name == "migrations" and any(name.endswith(".sql") for name in files):
            found.append(current)
    return sorted(found)


def check_migration_manifest(root, ignored_roots=None, waivers=None):
    """Validate versioned multi-suite config/migrations.lock.json and reject unregistered SQL migration directories."""
    errors = []
    if waivers is None:
        arch_path = root / "config/architecture.json"
        if arch_path.is_file():
            try:
                arch_data = strict_json_load_object(arch_path)
                waivers, waiver_errors = parse_boundary_waivers(arch_data)
                errors.extend(waiver_errors)
            except Exception:
                waivers = []
        else:
            waivers = []
    manifest_path = root / "config/migrations.lock.json"
    if not manifest_path.is_file():
        return ["missing unified migration manifest: config/migrations.lock.json"], 0
    try:
        manifest = strict_json_load_object(manifest_path)
    except Exception as error:
        return ["invalid config/migrations.lock.json: " + str(error)], 0
    if (
        manifest.get("schema_version") != 2
        or not isinstance(manifest.get("suites"), dict)
        or not manifest["suites"]
    ):
        return ["config/migrations.lock.json must use schema_version 2 with non-empty suites"], 0
    default_suite = manifest.get("default_suite")
    if default_suite not in manifest["suites"]:
        errors.append(f"config/migrations.lock.json default_suite {default_suite!r} not in suites")
    registered_dirs = set()
    total_migrations = 0
    for suite_name, suite in manifest["suites"].items():
        rel_dir = suite.get("directory", "")
        expected = suite.get("migrations", {})
        if not rel_dir or not isinstance(expected, dict):
            errors.append(f"invalid migration suite definition: {suite_name}")
            continue
        registered_dirs.add(Path(rel_dir).as_posix())
        suite_dir = root / rel_dir
        if not suite_dir.is_dir():
            errors.append(f"migration suite {suite_name} directory missing: {rel_dir}")
            continue
        actual = {
            p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(suite_dir.glob("*.sql"))
        }
        if actual != expected:
            errors.append(
                f"published migration files differ from locked source identities in suite {suite_name} ({rel_dir})"
            )
        require_ts = not has_active_waiver(waivers, rule="migration_prefix", path=rel_dir)
        for err in check_migration_prefixes(suite_dir, require_timestamp=require_ts):
            errors.append(f"[{suite_name}] {err}")
        total_migrations += len(expected)
    # Exclude unregistered independent_workspaces (e.g. isolated experiments with their own lockfiles),
    # while always scanning any independent workspace that owns a registered suite (such as packaging/core).
    registered_resolved = {(root / d).resolve() for d in registered_dirs}
    effective_ignored = set()
    for p in ignored_roots or set():
        rp = p.resolve()
        if any(reg.is_relative_to(rp) for reg in registered_resolved):
            continue
        effective_ignored.add(rp)
    discovered_dirs = discover_sql_migration_dirs(root, ignored_roots=effective_ignored)
    unregistered = sorted(discovered_dirs - registered_dirs)
    for rel_dir in unregistered:
        errors.append(
            f"unregistered SQL migration directory: {rel_dir} (register it in config/migrations.lock.json)"
        )
    return errors, total_migrations


def check_preflight_verifier(root):
    """Fail closed on duplicate versioned preflight scripts under apps/ or version drift."""
    errors = []
    script_path = root / "verification/preflight/arkhe_preflight.py"
    manifest_path = root / "verification/preflight/version.json"
    if not script_path.is_file():
        errors.append(
            "missing canonical preflight verifier: verification/preflight/arkhe_preflight.py"
        )
    if not manifest_path.is_file():
        errors.append("missing canonical preflight manifest: verification/preflight/version.json")
        return errors
    try:
        manifest = strict_json_load_object(manifest_path)
    except Exception as error:
        errors.append("invalid verification/preflight/version.json: " + str(error))
        return errors
    version = str(manifest.get("version", "")).strip()
    release_date = str(manifest.get("releaseDate", "")).strip()
    download_filename = str(manifest.get("downloadFilename", "")).strip()
    if not version or not version.isdigit():
        errors.append("verification/preflight/version.json must define a numeric string version")
        return errors
    if not release_date:
        errors.append("verification/preflight/version.json missing releaseDate")
    expected_filename = f"arkhe_preflight_v{version}.py"
    if download_filename != expected_filename:
        errors.append(
            f"verification/preflight/version.json downloadFilename must be {expected_filename}, got {download_filename!r}"
        )
    apps_dir = root / "apps"
    if apps_dir.is_dir():
        for directory, dirs, files in os.walk(apps_dir):
            dirs[:] = [
                d
                for d in dirs
                if d not in ["target", "node_modules", "__pycache__", "dist", ".angular"]
            ]
            for name in sorted(files):
                if VERSIONED_PREFLIGHT_SCRIPT_RE.match(name):
                    rel = (Path(directory) / name).relative_to(root).as_posix()
                    errors.append(
                        f"duplicate versioned preflight verifier in {rel}; use verification/preflight/arkhe_preflight.py instead"
                    )
    expected_label = f"Arkhe Preflight v{version}"

    def verify_version_label(rel_path, text, field_desc):
        matches = PREFLIGHT_VERSION_RE.findall(text)
        if not matches or any(m != version for m in matches):
            errors.append(
                f"{rel_path} ({field_desc}) does not match {expected_label} from verification/preflight/version.json"
            )

    metadata_path = root / "apps/preflight/metadata.json"
    if not metadata_path.is_file():
        errors.append("missing apps/preflight/metadata.json")
    else:
        try:
            metadata = strict_json_load_object(metadata_path)
            verify_version_label(
                "apps/preflight/metadata.json", str(metadata.get("name", "")), "name"
            )
        except Exception as error:
            errors.append("invalid apps/preflight/metadata.json: " + str(error))
    index_path = root / "apps/preflight/src/index.html"
    if not index_path.is_file():
        errors.append("missing apps/preflight/src/index.html")
    else:
        verify_version_label(
            "apps/preflight/src/index.html",
            index_path.read_text(encoding="utf-8"),
            "title/og:title",
        )
    catalog_path = root / "packages/i18n-pt-br/catalogs/preflight.pt-br.json"
    if not catalog_path.is_file():
        errors.append("missing packages/i18n-pt-br/catalogs/preflight.pt-br.json")
    else:
        try:
            catalog = strict_json_load_object(catalog_path)
            verify_version_label(
                "packages/i18n-pt-br/catalogs/preflight.pt-br.json",
                str(catalog.get("meta.title", "")),
                "meta.title",
            )
        except Exception as error:
            errors.append(
                "invalid packages/i18n-pt-br/catalogs/preflight.pt-br.json: " + str(error)
            )
    return errors


def vendor_paths(root, architecture, members):
    """Skip only explicitly registered reference checkouts, never active members."""
    paths = set()
    for item in architecture.get("vendor_roots", []):
        value = item.get("path", "")
        relative = Path(value)
        if (
            relative.is_absolute()
            or ".." in relative.parts
            or not item.get("reason")
            or not item.get("upstream")
        ):
            raise ValueError("invalid vendor root: " + value)
        path = (root / relative).resolve()
        allowed = any(
            path.is_relative_to((root / package / "output").resolve())
            and path != (root / package / "output").resolve()
            for package in architecture["node_packages"]
        )
        if (
            not path.is_relative_to(root.resolve())
            or not allowed
            or any((root / member).resolve().is_relative_to(path) for member in members)
        ):
            raise ValueError(
                "vendor root hides active workspace or exceeds reference boundary: " + value
            )
        paths.add(path)
    return paths


def independent_paths(root, architecture, members):
    """Registered crates with their own workspace and lockfile, outside the unified build."""
    paths = set()
    for item in architecture.get("independent_workspaces", []):
        value = item.get("path", "")
        relative = Path(value)
        if relative.is_absolute() or ".." in relative.parts or not item.get("reason"):
            raise ValueError("invalid independent workspace: " + value)
        path = (root / relative).resolve()
        if not path.is_relative_to(root.resolve()):
            raise ValueError("independent workspace outside the root: " + value)
        # Separate repositories are absent from a clean checkout; an absent path hides nothing.
        if not path.exists():
            continue
        manifest = path / "Cargo.toml"
        if not manifest.is_file() or not (path / "Cargo.lock").is_file():
            raise ValueError("independent workspace needs Cargo.toml and Cargo.lock: " + value)
        if "workspace" not in tomllib.loads(manifest.read_text()):
            raise ValueError("independent workspace lacks its own [workspace]: " + value)
        if any(
            (root / m).resolve().is_relative_to(path) or path.is_relative_to((root / m).resolve())
            for m in members
        ):
            raise ValueError("independent workspace overlaps an active member: " + value)
        paths.add(path)
    return paths


RUST_CRATE_ROOTS = (
    "apps",
    "kernel",
    "cognition",
    "governance",
    "work",
    "evidence",
    "orchestration",
    "storage",
    "verification",
    "integrations",
    "barrier",
    "state",
    "probes",
    "models",
    "formal",
    "eval",
    "p2p",
    "contracts",
    "firmware",
    "packaging",
    "python",
    "examples",
    "fuzz",
)


def discover_crates(root, layers, vendors):
    found = set()
    for layer in layers:
        for folder, dirs, files in os.walk(root / layer):
            dirs[:] = [
                d
                for d in dirs
                if d not in ["target", "node_modules", "__pycache__", "pkg"]
                and (Path(folder) / d).resolve() not in vendors
            ]
            if "Cargo.toml" in files:
                found.add(Path(folder).relative_to(root).as_posix())
    return found


def function_body(text, name):
    """Return the brace body of the first Rust function with this name."""
    start = text.find("fn " + name)
    if start < 0:
        return None
    opening = text.find("{", start)
    if opening < 0:
        return None
    depth = 0
    for index, char in enumerate(text[opening:], opening):
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[opening : index + 1]
    return None


def _is_health_slo_route(route):
    """Return True if an SLO route entry is strictly a health/readiness probe."""
    if not isinstance(route, dict):
        return True
    name = str(route.get("name", "")).strip()
    path = str(route.get("path", "")).strip()
    return bool(SLO_HEALTH_ROUTE_RE.search(name) or SLO_HEALTH_ROUTE_RE.search(path))


def _extract_makefile_target_recipe(makefile_text, target_name):
    """Extract the recipe lines belonging to a given Makefile target."""
    lines = makefile_text.splitlines()
    target_prefix = f"{target_name}:"
    in_target = False
    recipe_lines = []
    for line in lines:
        if not in_target:
            if line.startswith(target_prefix):
                in_target = True
            continue
        if line.startswith("\t"):
            recipe_lines.append(line.strip())
        elif line.strip() == "" or line.lstrip().startswith("#"):
            continue
        else:
            break
    return recipe_lines


def validate_slo_budgets_parity(
    root=ROOT,
    budgets_path=None,
    blueprints_path=None,
    k6_script_path=None,
    makefile_path=None,
    openapi_specs=None,
    spec_to_service=None,
):
    """Fail closed if scripts/load/slo-budgets.json is missing, permissive, or breaks 1:1 OpenAPI gateway parity."""
    errors = []
    root_resolved = Path(root).resolve()
    resolved_budgets = (
        Path(budgets_path) if budgets_path is not None else root_resolved / SLO_BUDGETS_REL_PATH
    )
    resolved_blueprints = (
        Path(blueprints_path)
        if blueprints_path is not None
        else root_resolved / CONNECTOR_BLUEPRINTS_REL_PATH
    )

    if not resolved_budgets.is_file():
        return [
            f"slo_budgets: missing budget file {SLO_BUDGETS_REL_PATH} (resolved: {resolved_budgets})"
        ]
    if not resolved_blueprints.is_file():
        return [
            f"slo_budgets: missing blueprints file {CONNECTOR_BLUEPRINTS_REL_PATH} (resolved: {resolved_blueprints})"
        ]

    try:
        budgets = strict_json_load_object(resolved_budgets)
        blueprints = strict_json_load_object(resolved_blueprints)
    except (OSError, StrictParseError) as exc:
        return [f"slo_budgets: invalid JSON: {exc}"]

    _check_unknown_keys(
        budgets,
        SLO_BUDGETS_ROOT_KEYS,
        "slo_budgets",
        errors,
    )
    if budgets.get("contract") != SLO_BUDGETS_CONTRACT:
        errors.append(
            f"slo_budgets: contract must be {SLO_BUDGETS_CONTRACT!r}, got {budgets.get('contract')!r}"
        )
    if (
        isinstance(budgets.get("schema_version"), bool)
        or budgets.get("schema_version") != SLO_BUDGETS_SCHEMA_VERSION
    ):
        errors.append(
            f"slo_budgets: schema_version must be {SLO_BUDGETS_SCHEMA_VERSION}, got {budgets.get('schema_version')!r}"
        )

    bp_connectors = blueprints.get("connectors") if isinstance(blueprints, dict) else {}
    if not isinstance(bp_connectors, dict) or not bp_connectors:
        return ["slo_budgets: connectors-blueprints.json has no connectors"]

    slo_connectors = budgets.get("connectors")
    if not isinstance(slo_connectors, dict):
        errors.append("slo_budgets: missing 'connectors' object")
        slo_connectors = {}
    else:
        _check_unknown_keys(
            slo_connectors,
            frozenset(bp_connectors.keys()),
            "slo_budgets.connectors",
            errors,
        )
        for conn_name in sorted(slo_connectors.keys()):
            slo_entry = slo_connectors[conn_name]
            if isinstance(slo_entry, dict):
                _check_unknown_keys(
                    slo_entry,
                    SLO_CONNECTOR_ALLOWED_KEYS,
                    f"slo_budgets[connectors.{conn_name}]",
                    errors,
                )

    for conn_name, bp_entry in bp_connectors.items():
        bp_sla = bp_entry.get("sla", {}) if isinstance(bp_entry, dict) else {}
        slo_entry = slo_connectors.get(conn_name)
        if not isinstance(slo_entry, dict):
            errors.append(f"slo_budgets: missing connector '{conn_name}'")
            continue
        for field in ("p95_ms", "p99_ms", "timeout_ms"):
            val = slo_entry.get(field)
            bp_val = bp_sla.get(field)
            if (
                isinstance(val, bool)
                or not isinstance(val, (int, float))
                or not math.isfinite(val)
                or val <= 0
            ):
                errors.append(f"slo_budgets[connectors.{conn_name}]: {field} must be > 0")
            else:
                if (
                    isinstance(bp_val, (int, float))
                    and not isinstance(bp_val, bool)
                    and val > bp_val
                ):
                    errors.append(
                        f"slo_budgets[connectors.{conn_name}]: {field}={val} exceeds blueprint SLA {bp_val}"
                    )
                max_timeout_ms = (
                    CONNECTOR_MAX_TIMEOUT_MS.get(conn_name) if field == "timeout_ms" else None
                )
                if max_timeout_ms is not None and val > max_timeout_ms:
                    errors.append(
                        f"slo_budgets[connectors.{conn_name}]: timeout_ms={val} exceeds canonical ceiling {max_timeout_ms}"
                    )
        p95, p99, timeout_ms = (
            slo_entry.get("p95_ms"),
            slo_entry.get("p99_ms"),
            slo_entry.get("timeout_ms"),
        )
        if (
            isinstance(p95, (int, float))
            and isinstance(p99, (int, float))
            and not isinstance(p95, bool)
            and not isinstance(p99, bool)
            and p95 > p99
        ):
            errors.append(f"slo_budgets[connectors.{conn_name}]: p95_ms ({p95}) > p99_ms ({p99})")
        if (
            isinstance(p99, (int, float))
            and isinstance(timeout_ms, (int, float))
            and not isinstance(p99, bool)
            and not isinstance(timeout_ms, bool)
            and p99 > timeout_ms
        ):
            errors.append(
                f"slo_budgets[connectors.{conn_name}]: p99_ms ({p99}) > timeout_ms ({timeout_ms})"
            )
        err_rate = slo_entry.get("max_error_rate")
        if (
            isinstance(err_rate, bool)
            or not isinstance(err_rate, (int, float))
            or err_rate <= 0
            or err_rate > 0.01
        ):
            errors.append(
                f"slo_budgets[connectors.{conn_name}]: max_error_rate must be in (0, 0.01]"
            )

    services = budgets.get("services")
    if not isinstance(services, dict):
        errors.append("slo_budgets: missing 'services' object")
        services = {}
    else:
        for svc_name in sorted(services.keys()):
            svc_cfg = services[svc_name]
            if not isinstance(svc_cfg, dict):
                continue
            _check_unknown_keys(
                svc_cfg,
                SLO_SERVICE_ALLOWED_KEYS,
                f"slo_budgets[services.{svc_name}]",
                errors,
            )
            svc_routes = svc_cfg.get("routes")
            if isinstance(svc_routes, list):
                for idx, route in enumerate(svc_routes):
                    if isinstance(route, dict):
                        _check_unknown_keys(
                            route,
                            SLO_BUDGET_ROUTE_ALLOWED_KEYS,
                            f"slo_budgets[services.{svc_name}.routes[{idx}]]",
                            errors,
                        )

    # Structural 1:1 parity guard: every gateway spec in DEFAULT_OPENAPI_SPECS must map
    # uniquely to a budgeted service in scripts/load/slo-budgets.json.
    effective_openapi_specs = (
        DEFAULT_OPENAPI_SPECS if openapi_specs is None else tuple(openapi_specs)
    )
    effective_spec_to_service = (
        OPENAPI_SPEC_TO_SLO_SERVICE if spec_to_service is None else spec_to_service
    )
    if not isinstance(effective_spec_to_service, dict):
        errors.append("slo_budgets[openapi_parity]: OPENAPI_SPEC_TO_SLO_SERVICE must be a mapping")
        normalized_mapping = {}
    else:
        normalized_mapping = {
            Path(str(spec_path)).as_posix(): svc_name
            for spec_path, svc_name in effective_spec_to_service.items()
        }

    normalized_specs = set()
    seen_mapped_services = {}
    for raw_spec in effective_openapi_specs:
        norm_spec = Path(str(raw_spec)).as_posix()
        normalized_specs.add(norm_spec)
        if norm_spec not in normalized_mapping:
            errors.append(
                f"slo_budgets[openapi_parity]: OpenAPI spec '{norm_spec}' in DEFAULT_OPENAPI_SPECS "
                "has no canonical service mapping in OPENAPI_SPEC_TO_SLO_SERVICE"
            )
            continue
        mapped_service = normalized_mapping[norm_spec]
        if not isinstance(mapped_service, str) or not mapped_service.strip():
            errors.append(
                f"slo_budgets[openapi_parity]: OpenAPI spec '{norm_spec}' maps to invalid "
                f"service name {mapped_service!r}"
            )
            continue
        mapped_service = mapped_service.strip()
        if mapped_service in seen_mapped_services:
            errors.append(
                f"slo_budgets[openapi_parity]: duplicate 1:1 mapping for service "
                f"'{mapped_service}' from '{seen_mapped_services[mapped_service]}' and '{norm_spec}'"
            )
        else:
            seen_mapped_services[mapped_service] = norm_spec
        if not isinstance(services.get(mapped_service), dict):
            errors.append(
                f"slo_budgets[openapi_parity]: OpenAPI spec '{norm_spec}' maps to service "
                f"'{mapped_service}', which is missing from {SLO_BUDGETS_REL_PATH}"
            )

    for stale_spec in sorted(set(normalized_mapping.keys()) - normalized_specs):
        errors.append(
            f"slo_budgets[openapi_parity]: stale mapping '{stale_spec}' in "
            "OPENAPI_SPEC_TO_SLO_SERVICE is not present in DEFAULT_OPENAPI_SPECS"
        )

    for svc_name in REQUIRED_SLO_SERVICES:
        svc = services.get(svc_name)
        if not isinstance(svc, dict):
            errors.append(f"slo_budgets: missing required service '{svc_name}'")
            continue
        bp_ref = svc.get("blueprint_ref")
        if bp_ref not in bp_connectors:
            errors.append(f"slo_budgets[services.{svc_name}]: invalid blueprint_ref {bp_ref!r}")
            continue
        bp_sla = bp_connectors[bp_ref].get("sla", {})
        for field in ("p95_ms", "p99_ms", "timeout_ms"):
            val = svc.get(field)
            bp_val = bp_sla.get(field)
            if (
                isinstance(val, bool)
                or not isinstance(val, (int, float))
                or not math.isfinite(val)
                or val <= 0
            ):
                errors.append(f"slo_budgets[services.{svc_name}]: {field} must be > 0")
            else:
                if (
                    isinstance(bp_val, (int, float))
                    and not isinstance(bp_val, bool)
                    and val > bp_val
                ):
                    errors.append(
                        f"slo_budgets[services.{svc_name}]: {field}={val} exceeds blueprint '{bp_ref}' SLA {bp_val}"
                    )
                max_timeout_ms = (
                    CONNECTOR_MAX_TIMEOUT_MS.get(bp_ref) if field == "timeout_ms" else None
                )
                if max_timeout_ms is not None and val > max_timeout_ms:
                    errors.append(
                        f"slo_budgets[services.{svc_name}]: timeout_ms={val} exceeds canonical '{bp_ref}' ceiling {max_timeout_ms}"
                    )
        p95, p99, timeout_ms = svc.get("p95_ms"), svc.get("p99_ms"), svc.get("timeout_ms")
        if (
            isinstance(p95, (int, float))
            and isinstance(p99, (int, float))
            and not isinstance(p95, bool)
            and not isinstance(p99, bool)
            and p95 > p99
        ):
            errors.append(f"slo_budgets[services.{svc_name}]: p95_ms ({p95}) > p99_ms ({p99})")
        if (
            isinstance(p99, (int, float))
            and isinstance(timeout_ms, (int, float))
            and not isinstance(p99, bool)
            and not isinstance(timeout_ms, bool)
            and p99 > timeout_ms
        ):
            errors.append(
                f"slo_budgets[services.{svc_name}]: p99_ms ({p99}) > timeout_ms ({timeout_ms})"
            )
        err_rate = svc.get("max_error_rate")
        if (
            isinstance(err_rate, bool)
            or not isinstance(err_rate, (int, float))
            or err_rate <= 0
            or err_rate > 0.01
        ):
            errors.append(f"slo_budgets[services.{svc_name}]: max_error_rate must be in (0, 0.01]")
        routes = svc.get("routes")
        if not isinstance(routes, list) or not routes:
            errors.append(f"slo_budgets[services.{svc_name}]: routes must be a non-empty list")
        else:
            if not any(not _is_health_slo_route(route) for route in routes):
                errors.append(
                    f"slo_budgets[services.{svc_name}]: routes must include at least one non-health functional route"
                )
            for idx, route in enumerate(routes):
                if not isinstance(route, dict):
                    continue
                if route.get("requires_signed_body") is True:
                    body_env = route.get("body_env")
                    if not isinstance(body_env, str) or not body_env.strip():
                        errors.append(
                            f"slo_budgets[services.{svc_name}.routes[{idx}]]: "
                            "requires_signed_body=true requires non-empty body_env"
                        )
                    if "body" in route:
                        errors.append(
                            f"slo_budgets[services.{svc_name}.routes[{idx}]]: "
                            "requires_signed_body=true forbids static body"
                        )

    profiles = budgets.get("profiles")
    if not isinstance(profiles, dict):
        errors.append("slo_budgets: missing 'profiles' object")
    else:
        _check_unknown_keys(
            profiles,
            frozenset(REQUIRED_SLO_PROFILES),
            "slo_budgets.profiles",
            errors,
        )
        for profile_name, profile_cfg in profiles.items():
            if not isinstance(profile_cfg, dict):
                continue
            _check_unknown_keys(
                profile_cfg,
                SLO_BUDGET_PROFILE_ALLOWED_KEYS,
                f"slo_budgets[profiles.{profile_name}]",
                errors,
            )
            stages = profile_cfg.get("stages")
            if isinstance(stages, list):
                for idx, stage in enumerate(stages):
                    if isinstance(stage, dict):
                        _check_unknown_keys(
                            stage,
                            SLO_BUDGET_PROFILE_STAGE_ALLOWED_KEYS,
                            f"slo_budgets[profiles.{profile_name}.stages[{idx}]]",
                            errors,
                        )
        for profile in REQUIRED_SLO_PROFILES:
            profile_cfg = profiles.get(profile)
            if not isinstance(profile_cfg, dict):
                errors.append(f"slo_budgets: missing required profile '{profile}'")
                continue
            if profile in STRICT_AUTH_SLO_PROFILES:
                if profile_cfg.get("fail_on_missing_auth") is not True:
                    errors.append(
                        f"slo_budgets[profiles.{profile}]: fail_on_missing_auth must be true (fail-closed)"
                    )
            elif not isinstance(profile_cfg.get("fail_on_missing_auth"), bool):
                errors.append(
                    f"slo_budgets[profiles.{profile}]: fail_on_missing_auth must be a boolean"
                )

    resolved_k6 = (
        Path(k6_script_path)
        if k6_script_path is not None
        else root_resolved / SLO_K6_SCRIPT_REL_PATH
    )
    if not resolved_k6.is_file():
        errors.append(
            f"slo_budgets: missing k6 script {SLO_K6_SCRIPT_REL_PATH} (resolved: {resolved_k6})"
        )
    else:
        k6_text = resolved_k6.read_text(encoding="utf-8")
        has_fail_closed_auth = (
            "REQUIRE_AUTH_ROUTES" in k6_text
            and "fail_on_missing_auth" in k6_text
            and bool(re.search(r"PROFILE\s*!==?\s*['\"]smoke['\"]", k6_text))
            and "throw new Error" in k6_text
        )
        if not has_fail_closed_auth:
            errors.append(
                f"slo_budgets[{SLO_K6_SCRIPT_REL_PATH}]: must fail-closed when AUTH_TOKEN is missing "
                "on non-smoke profiles or REQUIRE_AUTH_ROUTES=1"
            )

    resolved_makefile = (
        Path(makefile_path) if makefile_path is not None else root_resolved / "Makefile"
    )
    if not resolved_makefile.is_file():
        errors.append(f"slo_budgets: missing Makefile (resolved: {resolved_makefile})")
    else:
        makefile_text = resolved_makefile.read_text(encoding="utf-8")
        recipe_lines = _extract_makefile_target_recipe(makefile_text, "check-contracts")
        if not any("npm run test:load:budgets" in line for line in recipe_lines):
            errors.append(
                "slo_budgets[Makefile]: check-contracts target must run 'npm run test:load:budgets'"
            )

    return errors


def check_slo_budgets_parity(
    root=ROOT,
    budgets_path=None,
    blueprints_path=None,
    k6_script_path=None,
    makefile_path=None,
    openapi_specs=None,
    spec_to_service=None,
):
    """Backwards-compatible entry point delegating to validate_slo_budgets_parity."""
    return validate_slo_budgets_parity(
        root=root,
        budgets_path=budgets_path,
        blueprints_path=blueprints_path,
        k6_script_path=k6_script_path,
        makefile_path=makefile_path,
        openapi_specs=openapi_specs,
        spec_to_service=spec_to_service,
    )


def _path_within_any(rel_path, prefixes):
    """Return True if normalized POSIX path equals or sits underneath any prefix."""
    norm = Path(rel_path).as_posix().rstrip("/")
    return any(norm == prefix or norm.startswith(prefix + "/") for prefix in prefixes)


def _load_registry_workspace_spec(root=ROOT, repo_name=CANONICAL_REPO_NAME):
    """Load canonical workspace root and exception prefixes from architecture-registry.toml."""
    root_resolved = Path(root).resolve()
    registry_path = root_resolved / REGISTRY_REL_PATH
    if not registry_path.is_file():
        raise ValueError(f"missing canonical registry: {REGISTRY_REL_PATH}")
    try:
        registry = tomllib.loads(registry_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"invalid {REGISTRY_REL_PATH}: {exc}") from exc

    workspaces = registry.get("workspaces")
    if not isinstance(workspaces, dict) or repo_name not in workspaces:
        raise ValueError(f'{REGISTRY_REL_PATH} missing [workspaces."{repo_name}"]')
    ws_entry = workspaces[repo_name]
    if not isinstance(ws_entry, dict):
        raise ValueError(f'{REGISTRY_REL_PATH} [workspaces."{repo_name}"] must be a table')

    raw_ws_root = ws_entry.get("root")
    if not isinstance(raw_ws_root, str) or not raw_ws_root.strip():
        raise ValueError(f'{REGISTRY_REL_PATH} [workspaces."{repo_name}"] missing non-empty root')
    rel_ws_root = Path(raw_ws_root.strip())
    if rel_ws_root.is_absolute() or ".." in rel_ws_root.parts:
        raise ValueError(
            f'{REGISTRY_REL_PATH} [workspaces."{repo_name}"].root invalid: {raw_ws_root!r}'
        )
    ws_dir = (root_resolved / rel_ws_root).resolve()
    if not ws_dir.is_relative_to(root_resolved):
        raise ValueError(f"{REGISTRY_REL_PATH} workspace root escapes repository: {raw_ws_root!r}")

    manifest_path = ws_dir / "Cargo.toml"
    if not manifest_path.is_file():
        raise ValueError(
            f"{REGISTRY_REL_PATH} workspace manifest missing: {manifest_path.relative_to(root_resolved).as_posix()}"
        )

    exceptions = set()
    for item in ws_entry.get("exceptions", []):
        if isinstance(item, dict) and isinstance(item.get("path"), str) and item["path"].strip():
            exceptions.add(Path(item["path"].strip()).as_posix().rstrip("/"))

    return registry, manifest_path, sorted(exceptions)


def derive_rust_members(root=ROOT, repo_name=CANONICAL_REPO_NAME):
    """Derive canonical active Rust workspace members from architecture-registry.toml."""
    _registry, manifest_path, exceptions = _load_registry_workspace_spec(root, repo_name=repo_name)
    try:
        cargo_data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"invalid {manifest_path.name}: {exc}") from exc

    workspace = cargo_data.get("workspace")
    if not isinstance(workspace, dict) or not isinstance(workspace.get("members"), list):
        raise ValueError(f"{manifest_path.name} missing [workspace].members list")

    members = []
    seen = set()
    for raw_member in workspace["members"]:
        if not isinstance(raw_member, str) or not raw_member.strip():
            raise ValueError(
                f"{manifest_path.name} contains invalid workspace member: {raw_member!r}"
            )
        norm = Path(raw_member.strip()).as_posix().rstrip("/")
        if norm in seen:
            raise ValueError(f"{manifest_path.name} contains duplicate workspace member: {norm}")
        seen.add(norm)
        if not _path_within_any(norm, exceptions):
            members.append(norm)
    return members


def check_rust_members_against_registry(
    root=ROOT,
    architecture=None,
    workspace=None,
    repo_name=CANONICAL_REPO_NAME,
):
    """Validate that config/architecture.json does not duplicate rust_members and Cargo.toml matches architecture-registry.toml."""
    errors = []
    root_resolved = Path(root).resolve()

    if architecture is None:
        arch_path = root_resolved / "config/architecture.json"
        if not arch_path.is_file():
            return ["missing config/architecture.json"]
        try:
            architecture = strict_json_load_object(arch_path)
        except Exception as exc:
            return [f"invalid config/architecture.json: {exc}"]

    if isinstance(architecture, dict) and "rust_members" in architecture:
        errors.append(
            "config/architecture.json must not duplicate 'rust_members'; "
            "derive active Rust crates from architecture-registry.toml instead"
        )

    try:
        registry, manifest_path, exceptions = _load_registry_workspace_spec(
            root_resolved, repo_name=repo_name
        )
    except ValueError as exc:
        errors.append(str(exc))
        return errors

    if workspace is None:
        try:
            cargo_data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"invalid {manifest_path.name}: {exc}")
            return errors
        workspace = cargo_data.get("workspace")

    if not isinstance(workspace, dict) or not isinstance(workspace.get("members"), list):
        errors.append("Cargo.toml missing [workspace].members list")
        return errors

    raw_members = workspace["members"]
    if len(raw_members) != len(set(raw_members)):
        errors.append("duplicate entries in Cargo.toml [workspace].members")

    member_set = set()
    for member in raw_members:
        if not isinstance(member, str) or not member.strip():
            errors.append(f"invalid Cargo.toml [workspace].members entry: {member!r}")
            continue
        norm = Path(member.strip()).as_posix().rstrip("/")
        member_set.add(norm)
        if _path_within_any(norm, exceptions):
            errors.append(
                f"Cargo.toml [workspace].members includes path exempted in {REGISTRY_REL_PATH}: {norm}"
            )

    for section in ("reserved_crates", "transversal_crates", "domain_crates"):
        entries = registry.get(section, {})
        if not isinstance(entries, dict):
            continue
        for crate_name, entry in entries.items():
            if not isinstance(entry, dict) or entry.get("owner_repo") != repo_name:
                continue
            canonical_path = entry.get("canonical_path")
            if not isinstance(canonical_path, str) or not canonical_path.strip():
                continue
            norm_path = Path(canonical_path.strip()).as_posix().rstrip("/")
            if _path_within_any(norm_path, exceptions):
                continue
            if norm_path not in member_set:
                errors.append(
                    f"canonical crate {section}.{crate_name} ({norm_path}) from {REGISTRY_REL_PATH} "
                    "is missing from Cargo.toml [workspace].members"
                )

    return errors


def collect_pure_verifier_dependencies(manifest):
    """Collect production/build dependency names from a Cargo manifest, including target.<cfg>.* tables.

    Dev-dependencies (`[dev-dependencies]` and `[target.<cfg>.dev-dependencies]`) are excluded because
    Cargo never links them into library/production artifacts (they are scoped to examples and tests).
    """
    deps = set()
    if not isinstance(manifest, dict):
        return deps

    def _collect_group(table):
        if not isinstance(table, dict):
            return
        for dep_name, dep_spec in table.items():
            deps.add(dep_name)
            if isinstance(dep_spec, dict):
                pkg_name = dep_spec.get("package")
                if isinstance(pkg_name, str) and pkg_name.strip():
                    deps.add(pkg_name.strip())

    for group in ("dependencies", "build-dependencies"):
        _collect_group(manifest.get(group, {}))

    targets = manifest.get("target", {})
    if isinstance(targets, dict):
        for target_table in targets.values():
            if not isinstance(target_table, dict):
                continue
            for group in ("dependencies", "build-dependencies"):
                _collect_group(target_table.get(group, {}))

    return deps


def check_pure_verifier_dependencies(manifest, forbid_dependencies):
    """Return sorted forbidden production dependencies found in a pure verifier Cargo manifest."""
    pure_deps = collect_pure_verifier_dependencies(manifest)
    return sorted(pure_deps.intersection(forbid_dependencies))


def _strip_rust_cfg_test_and_comments(text: str) -> str:
    """Remove comentários // e blocos #[cfg(test)] de código Rust para análise de produção."""
    cfg_test_re = re.compile(r"^#\[cfg\([^]]*\btest\b[^]]*\)\]")
    kept_lines: list[str] = []
    pending_cfg_test = False
    test_brace_depth = 0

    for raw_line in text.splitlines():
        code = raw_line.split("//", 1)[0]
        trimmed = code.strip()

        if test_brace_depth > 0:
            test_brace_depth = max(0, test_brace_depth + code.count("{") - code.count("}"))
            continue

        if cfg_test_re.match(trimmed):
            pending_cfg_test = True
            continue

        if pending_cfg_test:
            if "{" in code:
                test_brace_depth = max(0, code.count("{") - code.count("}"))
                pending_cfg_test = False
                continue
            if trimmed.endswith(";"):
                pending_cfg_test = False
                continue
            continue

        kept_lines.append(code)

    return "\n".join(kept_lines)


def _strip_solidity_comments(text: str) -> str:
    """Remove comentários /* ... */ e // de arquivos Solidity."""
    no_block = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return "\n".join(line.split("//", 1)[0] for line in no_block.splitlines())


def _resolve_member_component(member: str, components: list[dict]):
    """Resolve o componente mais específico de config/architecture.json que cobre o membro Cargo."""
    matches = [
        comp
        for comp in components
        if isinstance(comp, dict)
        and isinstance(comp.get("path"), str)
        and (member == comp["path"] or member.startswith(comp["path"] + "/"))
    ]
    if not matches:
        return None
    matches.sort(key=lambda comp: len(comp["path"]), reverse=True)
    return matches[0]


def validate_component_rings(architecture):
    """Valida o contrato dos 4 anéis concêntricos e o campo obrigatório 'ring' em cada componente."""
    errors = []
    rings = architecture.get("rings")
    if not isinstance(rings, dict):
        errors.append(
            "missing or invalid top-level 'rings' declaration in config/architecture.json"
        )
    else:
        expected_ring_ids = set(CANONICAL_RING_RANKS.keys())
        actual_ring_ids = set(rings.keys())
        missing_rings = sorted(expected_ring_ids - actual_ring_ids)
        extra_rings = sorted(actual_ring_ids - expected_ring_ids)
        for ring_id in missing_rings:
            errors.append(f"rings declaration missing canonical ring '{ring_id}'")
        for ring_id in extra_rings:
            errors.append(f"rings declaration contains unknown ring '{ring_id}'")
        for ring_id, expected_rank in CANONICAL_RINGS:
            entry = rings.get(ring_id)
            if not isinstance(entry, dict):
                errors.append(f"rings['{ring_id}'] must be a JSON object")
                continue
            rank = entry.get("rank")
            if type(rank) is not int or rank != expected_rank:
                errors.append(f"rings['{ring_id}'].rank must be {expected_rank}, got {rank!r}")

    components = architecture.get("components")
    if not isinstance(components, list) or not components:
        errors.append("architecture 'components' must be a non-empty list")
        return errors

    for index, comp in enumerate(components):
        if not isinstance(comp, dict):
            errors.append(f"components[{index}] must be a JSON object")
            continue
        comp_id = comp.get("id", f"<index:{index}>")
        comp_path = comp.get("path", "")
        ring = comp.get("ring")
        if not isinstance(ring, str) or not ring.strip():
            errors.append(f"component '{comp_id}' missing mandatory 'ring' field")
            continue
        if ring not in CANONICAL_RING_RANKS:
            errors.append(
                f"component '{comp_id}' has invalid ring '{ring}' "
                f"(expected one of {sorted(CANONICAL_RING_RANKS)})"
            )
            continue
        if isinstance(comp_path, str):
            for canonical_ring, prefixes in CANONICAL_RING_PREFIXES.items():
                if any(
                    comp_path == prefix or comp_path.startswith(prefix + "/") for prefix in prefixes
                ):
                    if ring != canonical_ring:
                        errors.append(
                            f"component '{comp_id}' ({comp_path}) must belong to ring "
                            f"'{canonical_ring}', got '{ring}'"
                        )
                    break

    return errors


def _detect_crate_dependency_cycles(graph: dict[str, set[str]]) -> list[str]:
    """Detecta ciclos no grafo direcionado de dependências entre crates usando DFS 3-cores."""
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=visited
    stack: list[str] = []
    cycles: list[str] = []
    seen_cycles: set[tuple[str, ...]] = set()

    def dfs(node: str):
        state[node] = 1
        stack.append(node)
        for neighbor in sorted(graph.get(node, ())):
            neighbor_state = state.get(neighbor, 0)
            if neighbor_state == 1:
                idx = stack.index(neighbor)
                cycle_nodes = stack[idx:] + [neighbor]
                canonical = tuple(cycle_nodes)
                if canonical not in seen_cycles:
                    seen_cycles.add(canonical)
                    cycles.append("dependency cycle detected: " + " -> ".join(cycle_nodes))
            elif neighbor_state == 0:
                dfs(neighbor)
        stack.pop()
        state[node] = 2

    for node in sorted(graph.keys()):
        if state.get(node, 0) == 0:
            dfs(node)

    return cycles


def check_dependency_dag_allowlist(architecture, workspace_members, parsed_manifests, waivers=None):
    """Impõe a allowlist DAG estrita por anel/camada substituindo a antiga blacklist de dependency_walls."""
    errors = []
    waivers = waivers or []
    walls = architecture.get("dependency_walls")
    if not isinstance(walls, dict):
        return [
            "dependency_walls must be a JSON object with mode 'strict-dag-allowlist' "
            "(legacy blacklist list format is forbidden)"
        ]
    if walls.get("mode") != "strict-dag-allowlist":
        errors.append(
            f"dependency_walls.mode must be 'strict-dag-allowlist', got {walls.get('mode')!r}"
        )
    if "forbids" in walls:
        errors.append("dependency_walls must not use legacy blacklist key 'forbids'")

    expected_order = [ring_id for ring_id, _ in CANONICAL_RINGS]
    if walls.get("ring_order") != expected_order:
        errors.append(
            f"dependency_walls.ring_order must equal {expected_order}, got {walls.get('ring_order')!r}"
        )

    layer_allowlist = walls.get("layer_allowlist")
    if not isinstance(layer_allowlist, dict) or not layer_allowlist:
        errors.append("dependency_walls.layer_allowlist must be a non-empty object")
        layer_allowlist = {}

    # Valida a coerência estrutural de layer_allowlist (nenhuma inversão declarada).
    for src_key, spec in sorted(layer_allowlist.items()):
        if ":" not in src_key or not isinstance(spec, dict):
            errors.append(f"invalid layer_allowlist entry for '{src_key}'")
            continue
        src_ring, _src_layer = src_key.split(":", 1)
        if src_ring not in CANONICAL_RING_RANKS:
            errors.append(f"layer_allowlist key '{src_key}' references unknown ring '{src_ring}'")
            continue
        src_rank = CANONICAL_RING_RANKS[src_ring]
        inner_layers = spec.get("inner_layers")
        same_ring_layers = spec.get("same_ring_layers")
        if not isinstance(inner_layers, list) or not isinstance(same_ring_layers, list):
            errors.append(
                f"layer_allowlist['{src_key}'] must declare list fields 'inner_layers' and 'same_ring_layers'"
            )
            continue
        for dst_key in inner_layers:
            if not isinstance(dst_key, str) or ":" not in dst_key:
                errors.append(f"invalid inner_layers target {dst_key!r} under '{src_key}'")
                continue
            dst_ring = dst_key.split(":", 1)[0]
            if dst_ring not in CANONICAL_RING_RANKS:
                errors.append(f"unknown target ring '{dst_ring}' in inner_layers of '{src_key}'")
            elif CANONICAL_RING_RANKS[dst_ring] >= src_rank:
                errors.append(
                    f"layer_allowlist['{src_key}'].inner_layers must only reference strictly inner rings, "
                    f"got '{dst_key}'"
                )
        for dst_key in same_ring_layers:
            if not isinstance(dst_key, str) or ":" not in dst_key:
                errors.append(f"invalid same_ring_layers target {dst_key!r} under '{src_key}'")
                continue
            dst_ring = dst_key.split(":", 1)[0]
            if dst_ring not in CANONICAL_RING_RANKS:
                errors.append(
                    f"unknown target ring '{dst_ring}' in same_ring_layers of '{src_key}'"
                )
            elif CANONICAL_RING_RANKS[dst_ring] != src_rank:
                errors.append(
                    f"layer_allowlist['{src_key}'].same_ring_layers must only reference same ring '{src_ring}', "
                    f"got '{dst_key}'"
                )

    raw_legacy = walls.get("legacy_ring_inversions", [])
    legacy_set: set[tuple[str, str, str]] = set()
    valid_groups = {"dependencies", "build-dependencies", "dev-dependencies"}
    if not isinstance(raw_legacy, list):
        errors.append("dependency_walls.legacy_ring_inversions must be a JSON list")
    else:
        for idx, item in enumerate(raw_legacy):
            if not isinstance(item, dict):
                errors.append(f"legacy_ring_inversions[{idx}] must be a JSON object")
                continue
            src_m = item.get("from")
            dst_pkg = item.get("to")
            grp = item.get("group")
            reason = item.get("reason")
            if (
                not isinstance(src_m, str)
                or not src_m
                or "*" in src_m
                or not isinstance(dst_pkg, str)
                or not dst_pkg
                or "*" in dst_pkg
                or grp not in valid_groups
                or not isinstance(reason, str)
                or not reason.strip()
            ):
                errors.append(
                    f"legacy_ring_inversions[{idx}] must declare exact non-wildcard 'from', 'to', valid 'group' and 'reason'"
                )
                continue
            legacy_set.add((src_m, dst_pkg, grp))

    components = architecture.get("components", [])
    pkg_to_member: dict[str, str] = {}
    member_meta: dict[str, tuple[str, int, str]] = {}
    for member in workspace_members:
        manifest = parsed_manifests.get(member)
        if manifest is not None and isinstance(manifest.get("package"), dict):
            pkg_name = manifest["package"].get("name")
            if isinstance(pkg_name, str) and pkg_name:
                pkg_to_member[pkg_name] = member
        comp = _resolve_member_component(member, components)
        if comp is None:
            errors.append(
                f"workspace member '{member}' is not mapped to any architecture component"
            )
            continue
        ring = comp.get("ring")
        layer = comp.get("layer")
        if ring not in CANONICAL_RING_RANKS or not isinstance(layer, str) or not layer:
            errors.append(f"workspace member '{member}' has invalid component ring/layer metadata")
            continue
        member_meta[member] = (ring, CANONICAL_RING_RANKS[ring], f"{ring}:{layer}")

    # Grafo de dependências de produção/build para detecção de ciclos.
    crate_graph: dict[str, set[str]] = {member: set() for member in workspace_members}
    all_groups = ("dependencies", "build-dependencies", "dev-dependencies")

    for member in workspace_members:
        manifest = parsed_manifests.get(member)
        if manifest is None or member not in member_meta:
            continue
        src_ring, src_rank, src_key = member_meta[member]
        allow_spec = layer_allowlist.get(src_key)

        for group in all_groups:
            group_deps = manifest.get(group, {})
            if not isinstance(group_deps, dict):
                continue
            for dep_name in sorted(group_deps.keys()):
                target_member = pkg_to_member.get(dep_name)
                if target_member is None:
                    continue
                if group in ("dependencies", "build-dependencies"):
                    crate_graph[member].add(target_member)
                if target_member not in member_meta:
                    continue
                dst_ring, dst_rank, dst_key = member_meta[target_member]

                if has_active_waiver(
                    waivers,
                    rule="dependency_wall",
                    path=f"{member}/Cargo.toml",
                    detail=dep_name,
                ):
                    continue

                if src_rank < dst_rank:
                    if (member, dep_name, group) not in legacy_set:
                        errors.append(
                            f"ring inversion: {member} ({src_ring}) -> {dep_name} "
                            f"({target_member}, {dst_ring}) in [{group}]"
                        )
                    continue

                if allow_spec is None:
                    errors.append(
                        f"missing layer_allowlist entry for '{src_key}' (required by {member})"
                    )
                    continue

                if src_rank == dst_rank:
                    allowed_same = allow_spec.get("same_ring_layers", [])
                    if dst_key not in allowed_same:
                        errors.append(
                            f"same-ring dependency not allowlisted: {member} ({src_key}) -> "
                            f"{dep_name} ({dst_key}) in [{group}]"
                        )
                else:
                    allowed_inner = allow_spec.get("inner_layers", [])
                    if dst_key not in allowed_inner:
                        errors.append(
                            f"inner-ring dependency not allowlisted: {member} ({src_key}) -> "
                            f"{dep_name} ({dst_key}) in [{group}]"
                        )

    errors.extend(_detect_crate_dependency_cycles(crate_graph))

    member_rules = walls.get("member_allowlist_rules", [])
    if not isinstance(member_rules, list) or not member_rules:
        errors.append("dependency_walls.member_allowlist_rules must be a non-empty list")
    else:
        for idx, rule in enumerate(member_rules):
            if not isinstance(rule, dict):
                errors.append(f"member_allowlist_rules[{idx}] must be a JSON object")
                continue
            rule_id = rule.get("id")
            allowed_targets = rule.get("allowed_targets")
            if not isinstance(rule_id, str) or not rule_id or not isinstance(allowed_targets, list):
                errors.append(
                    f"member_allowlist_rules[{idx}] must declare 'id' and list 'allowed_targets'"
                )
                continue
            if "forbids" in rule:
                errors.append(
                    f"member_allowlist_rules['{rule_id}'] must not use blacklist 'forbids'"
                )
                continue
            groups = rule.get("groups", list(all_groups))
            matched_members = [
                m
                for m in workspace_members
                if m in rule.get("from_members", [])
                or any(m.startswith(prefix) for prefix in rule.get("from_prefixes", []))
            ]
            if not matched_members:
                errors.append(f"member allowlist rule matches no crate: {rule_id}")
                continue
            exact_allowed = {
                t for t in allowed_targets if isinstance(t, str) and not t.endswith("*")
            }
            prefix_allowed = [
                t[:-1] for t in allowed_targets if isinstance(t, str) and t.endswith("*")
            ]
            for member in matched_members:
                manifest = parsed_manifests.get(member)
                if manifest is None:
                    continue
                for group in groups:
                    for dep_name in sorted(manifest.get(group, {}).keys()):
                        target_member = pkg_to_member.get(dep_name)
                        if target_member is None:
                            continue
                        if dep_name in exact_allowed or any(
                            target_member.startswith(pref) for pref in prefix_allowed
                        ):
                            continue
                        if has_active_waiver(
                            waivers,
                            rule="dependency_wall",
                            path=f"{member}/Cargo.toml",
                            detail=dep_name,
                        ):
                            continue
                        errors.append(
                            f"member allowlist '{rule_id}' violated: {member} -> "
                            f"{dep_name} ({target_member}) in [{group}]"
                        )

    return errors


def check_canonical_identity_kernel_boundary(root, architecture, workspace_members, waivers=None):
    """Garante que nenhum crate fora de kernel/ define tipos canônicos de identidade."""
    errors = []
    waivers = waivers or []
    root_path = Path(root)
    walls = architecture.get("dependency_walls", {})
    guard = walls.get("canonical_identity_guard") if isinstance(walls, dict) else None
    if not isinstance(guard, dict):
        return ["missing dependency_walls.canonical_identity_guard declaration"]
    authority_prefix = guard.get("authority_prefix")
    identity_types = guard.get("types")
    if authority_prefix != "kernel/" or not isinstance(identity_types, list) or not identity_types:
        return [
            "dependency_walls.canonical_identity_guard must declare authority_prefix='kernel/' and non-empty 'types'"
        ]

    patterns = [
        (type_name, re.compile(rf"\bpub\s+(?:struct|enum|type)\s+{re.escape(type_name)}\b"))
        for type_name in identity_types
        if isinstance(type_name, str) and type_name
    ]
    for member in workspace_members:
        if member.startswith(authority_prefix):
            continue
        src_dir = root_path / member / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in sorted(src_dir.rglob("*.rs")):
            rel_path = rs_file.relative_to(root_path).as_posix()
            code = _strip_rust_cfg_test_and_comments(rs_file.read_text(encoding="utf-8"))
            for type_name, pattern in patterns:
                if pattern.search(code):
                    if has_active_waiver(
                        waivers, rule="work_identity", path=rel_path, detail=type_name
                    ):
                        continue
                    errors.append(
                        f"canonical identity type '{type_name}' defined outside {authority_prefix}: {rel_path}"
                    )
    return errors


def check_packaging_verification_primitives(root, architecture, workspace_members):
    """Garante que nenhum crate em packaging/ redefine primitivas de verification/."""
    errors = []
    root_path = Path(root)
    walls = architecture.get("dependency_walls", {})
    guard = walls.get("packaging_verification_guard") if isinstance(walls, dict) else None
    if not isinstance(guard, dict):
        return ["missing dependency_walls.packaging_verification_guard declaration"]
    packaging_prefix = guard.get("packaging_prefix")
    primitives = guard.get("forbidden_primitives")
    if packaging_prefix != "packaging/" or not isinstance(primitives, list) or not primitives:
        return [
            "dependency_walls.packaging_verification_guard must declare packaging_prefix='packaging/' and non-empty 'forbidden_primitives'"
        ]

    patterns = [
        (
            prim,
            re.compile(
                rf"\bpub\s+(?:async\s+)?(?:struct|enum|fn|const|trait|type)\s+{re.escape(prim)}\b"
            ),
        )
        for prim in primitives
        if isinstance(prim, str) and prim
    ]
    for member in workspace_members:
        if not member.startswith(packaging_prefix):
            continue
        src_dir = root_path / member / "src"
        if not src_dir.is_dir():
            continue
        for rs_file in sorted(src_dir.rglob("*.rs")):
            rel_path = rs_file.relative_to(root_path).as_posix()
            code = _strip_rust_cfg_test_and_comments(rs_file.read_text(encoding="utf-8"))
            for prim, pattern in patterns:
                if pattern.search(code):
                    errors.append(
                        f"packaging/ crate redefines verification/ primitive '{prim}': {rel_path}"
                    )
    return errors


def check_policy_authority_gate_boundary(root, architecture, workspace_members):
    """Garante que contracts/ e kernel/arkhe-chain não atuam como autoridade de política sem ActionGate/ContainmentGate."""
    errors = []
    root_path = Path(root)
    walls = architecture.get("dependency_walls", {})
    guard = walls.get("policy_authority_guard") if isinstance(walls, dict) else None
    if not isinstance(guard, dict):
        return ["missing dependency_walls.policy_authority_guard declaration"]
    contracts_dir_rel = guard.get("contracts_dir")
    consensus_member = guard.get("consensus_member")
    gate_tokens = guard.get("required_gate_tokens")
    if (
        not isinstance(contracts_dir_rel, str)
        or not contracts_dir_rel
        or not isinstance(consensus_member, str)
        or not consensus_member
        or not isinstance(gate_tokens, list)
        or "ActionGate" not in gate_tokens
        or "ContainmentGate" not in gate_tokens
    ):
        return [
            "dependency_walls.policy_authority_guard must declare contracts_dir, consensus_member, and required_gate_tokens containing ActionGate and ContainmentGate"
        ]

    sol_policy_re = re.compile(
        r"\b(?:enum\s+PolicyVerdict|function\s+(?:decideEvent|authorizeAction|evaluatePolicy|approvePolicy))\b"
    )
    rs_policy_re = re.compile(
        r"\b(?:pub\s+enum\s+PolicyVerdict|PolicyVerdict::Allow|AuthorizationDecision::Allow|pub\s+fn\s+(?:decide_event|evaluate_policy|authorize_action))\b"
    )

    contracts_dir = root_path / contracts_dir_rel
    if contracts_dir.is_dir():
        for file_path in sorted(contracts_dir.rglob("*")):
            if not file_path.is_file():
                continue
            if any(
                part in {"target", "node_modules", "out", "cache", "lib"}
                for part in file_path.parts
            ):
                continue
            rel_path = file_path.relative_to(root_path).as_posix()
            if file_path.suffix == ".sol":
                code = _strip_solidity_comments(
                    file_path.read_text(encoding="utf-8", errors="ignore")
                )
                if sol_policy_re.search(code) and not any(tok in code for tok in gate_tokens):
                    errors.append(
                        f"contract acts as policy authority without ActionGate/ContainmentGate: {rel_path}"
                    )
            elif file_path.suffix == ".rs":
                code = _strip_rust_cfg_test_and_comments(
                    file_path.read_text(encoding="utf-8", errors="ignore")
                )
                if rs_policy_re.search(code) and not any(tok in code for tok in gate_tokens):
                    errors.append(
                        f"contract crate acts as policy authority without ActionGate/ContainmentGate: {rel_path}"
                    )

    if consensus_member in workspace_members:
        consensus_src = root_path / consensus_member / "src"
        if consensus_src.is_dir():
            for rs_file in sorted(consensus_src.rglob("*.rs")):
                rel_path = rs_file.relative_to(root_path).as_posix()
                code = _strip_rust_cfg_test_and_comments(
                    rs_file.read_text(encoding="utf-8", errors="ignore")
                )
                if rs_policy_re.search(code) and not any(tok in code for tok in gate_tokens):
                    errors.append(
                        f"consensus crate {consensus_member} acts as policy authority without ActionGate/ContainmentGate: {rel_path}"
                    )

    return errors


def main():
    architecture = strict_json_load_object(ROOT / "config/architecture.json")
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]
    errors = []
    waivers, waiver_errors = parse_boundary_waivers(architecture)
    errors.extend(waiver_errors)

    def check(ok, message):
        if not ok:
            errors.append(message)

    errors.extend(
        check_rust_members_against_registry(ROOT, architecture=architecture, workspace=workspace)
    )
    skeleton = architecture.get("skeleton_members", [])
    check(
        isinstance(skeleton, list) and len(skeleton) == len(set(skeleton)),
        "duplicate skeleton members",
    )
    for path in skeleton:
        check(
            path in workspace["members"], "skeleton member outside the unified workspace: " + path
        )
    from check_embedded_assets import audit_workspace

    asset_errors, _ = audit_workspace(ROOT)
    for asset_err in asset_errors:
        prefix, _, _rest = asset_err.partition(":")
        rel_asset_path = None
        try:
            rel_asset_path = Path(prefix).resolve().relative_to(ROOT.resolve()).as_posix()
        except ValueError:
            rel_asset_path = None
        if rel_asset_path and has_active_waiver(
            waivers, rule="embedded_assets", path=rel_asset_path
        ):
            continue
        errors.append(asset_err)
    names = []
    parsed_manifests = {}
    for member in workspace["members"]:
        file = ROOT / member / "Cargo.toml"
        if not file.is_file():
            errors.append("missing " + member)
            continue
        try:
            data = tomllib.loads(file.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as error:
            errors.append(f"invalid Cargo.toml in {member}: {error}")
            continue
        parsed_manifests[member] = data
        names.append(data["package"]["name"])
        check("workspace" not in data, "nested workspace in " + member)
        for group in ["dependencies", "dev-dependencies", "build-dependencies"]:
            for dep, value in data.get(group, {}).items():
                if isinstance(value, dict) and "path" in value:
                    target = (file.parent / value["path"]).resolve()
                    check(
                        target.is_relative_to(ROOT) and (target / "Cargo.toml").is_file(),
                        "invalid local dependency " + member + " -> " + dep,
                    )
    check(len(names) == len(set(names)), "duplicate active Rust package names")
    try:
        vendors = vendor_paths(ROOT, architecture, workspace["members"])
    except ValueError as error:
        errors.append(str(error))
        vendors = set()
    try:
        vendors |= independent_paths(ROOT, architecture, workspace["members"])
    except ValueError as error:
        errors.append(str(error))
    excluded_paths = {(ROOT / p).resolve() for p in workspace.get("exclude", [])}
    discovered_crates = discover_crates(
        ROOT,
        RUST_CRATE_ROOTS,
        vendors | excluded_paths,
    )
    unwaived_discovered = {
        crate
        for crate in discovered_crates
        if crate in workspace["members"]
        or not has_active_waiver(waivers, rule="workspace_membership", path=crate)
    }
    check(
        unwaived_discovered == set(workspace["members"]),
        "active Rust crate missing from the unified workspace",
    )
    for component in architecture["components"]:
        # Separate repositories are absent from a clean checkout; an absent path hides nothing.
        if component.get("status") == "independent-workspace":
            continue
        check((ROOT / component["path"]).exists(), "missing component " + component["id"])
    component_ids = {item["id"] for item in architecture["components"]}
    edges = architecture.get("edges", [])
    check(isinstance(edges, list) and edges, "architecture has no edges")
    releasing = [edge for edge in edges if edge.get("releases_effect") is True]
    check(
        releasing
        == [
            {
                "from": "barrier",
                "to": "world",
                "carries": "effect",
                "releases_effect": True,
                "status": "mediated",
            }
        ],
        "only the mediated barrier -> world edge may release an effect",
    )
    for edge in edges:
        check(
            edge.get("from") in component_ids,
            "edge leaves an unknown component: " + str(edge.get("from")),
        )
        check(
            edge.get("to") == "world" or edge.get("to") in component_ids,
            "edge enters an unknown component: " + str(edge.get("to")),
        )
        check(edge.get("releases_effect") in (True, False), "edge lacks a release flag")
    skeleton_names = set()
    for path in skeleton:
        data = parsed_manifests.get(path)
        if data is None:
            continue
        skeleton_names.add(data["package"]["name"])
        for group in ["dependencies", "dev-dependencies", "build-dependencies"]:
            check(
                "arkhe-kernel" not in data.get(group, {}),
                "skeleton crate depends on the live gate: " + path,
            )
    kernel_manifest = parsed_manifests.get("kernel/arkhe-kernel", {})
    for group in ["dependencies", "dev-dependencies", "build-dependencies"]:
        overlap = skeleton_names.intersection(kernel_manifest.get(group, {}))
        check(not overlap, "live gate depends on the skeleton: " + ", ".join(sorted(overlap)))

    errors.extend(validate_component_rings(architecture))
    errors.extend(
        check_dependency_dag_allowlist(
            architecture, workspace["members"], parsed_manifests, waivers=waivers
        )
    )
    errors.extend(
        check_canonical_identity_kernel_boundary(
            ROOT, architecture, workspace["members"], waivers=waivers
        )
    )
    errors.extend(check_packaging_verification_primitives(ROOT, architecture, workspace["members"]))
    errors.extend(check_policy_authority_gate_boundary(ROOT, architecture, workspace["members"]))
    check(
        not (ROOT / "models/pins/unpinned.toml").exists(),
        "models/pins/unpinned.toml must remain removed (INT-04)",
    )
    client = architecture["verified_model_pin"]
    pin = tomllib.loads((ROOT / client["path"]).read_text())
    for key in [
        "id",
        "model_version",
        "checkpoint_id",
        "weights_in_git",
        "may_sign",
        "authority",
        "holds_keys",
        "writes_evidence",
        "releases_effect",
    ]:
        check(pin.get(key) == client[key], "verified model pin drifted: " + key)
    check(
        bool(str(pin.get("snapshot", "")).strip())
        and len(str(pin.get("weights_sha256", ""))) == 64
        and len(str(pin.get("tokenizer_digest", ""))) == 64,
        "verified model pin missing cryptographic snapshot/digests",
    )
    task_spec = architecture["eval_task"]
    task = strict_json_load_object(ROOT / task_spec["path"])
    check(
        task.get("id") == task_spec["id"]
        and task.get("frozen") is task_spec["frozen"]
        and task.get("human_hours") == task_spec["human_hours"],
        "eval task drifted from architecture spec",
    )
    check(
        task.get("write_set_excludes") == task_spec["write_set_excludes"], "eval write set drifted"
    )
    for path in task_spec["write_set_excludes"]:
        check((ROOT / path).is_dir(), "eval write exclusion missing: " + path)
    proof = architecture["formal_proof"]
    check(
        proof["must_contain"] in (ROOT / proof["path"]).read_text(encoding="utf-8"),
        "formal proof file dropped the hardware bridge disclaimer",
    )
    receipt = architecture["receipt"]
    receipt_text = (ROOT / receipt["file"]).read_text(encoding="utf-8")
    body = function_body(receipt_text, receipt["function"])
    check(body is not None, "receipt function missing: " + receipt["function"])
    if body is not None:
        for token in receipt["forbids"]:
            check(token not in body, "receipt executes or reaches the skeleton: " + token)
    forbidden = architecture["unwired_sources"]["forbids"]
    for tree in architecture["unwired_sources"]["trees"]:
        for directory, dirs, files in os.walk(ROOT / tree):
            dirs[:] = [d for d in dirs if d not in ["target"]]
            for name in files:
                if not name.endswith(".rs"):
                    continue
                text = (Path(directory) / name).read_text(encoding="utf-8")
                for token in forbidden:
                    check(
                        token not in text,
                        "live source names the skeleton: "
                        + str((Path(directory) / name).relative_to(ROOT))
                        + " "
                        + token,
                    )
    launch = architecture["process_launch"]
    launch_hits = []
    for directory, dirs, files in os.walk(ROOT / launch["tree"]):
        dirs[:] = [d for d in dirs if d not in ["target"]]
        for name in files:
            if not name.endswith(".rs"):
                continue
            path = (Path(directory) / name).relative_to(ROOT).as_posix()
            if launch["token"] in (ROOT / path).read_text(encoding="utf-8"):
                launch_hits.append(path)
    check(
        sorted(launch_hits) == sorted(launch["allowed"]),
        "process launch moved outside the qualified preview: " + ", ".join(sorted(launch_hits)),
    )
    decision = architecture["event_decision"]
    decision_body = function_body(
        (ROOT / decision["file"]).read_text(encoding="utf-8"), decision["function"]
    )
    check(decision_body is not None, "event decision missing: " + decision["function"])
    if decision_body is not None:
        for token in decision["requires"]:
            check(token in decision_body, "event decision lost its fail-closed predicate: " + token)
    allow = architecture["authorization_allow"]
    allow_text = (ROOT / allow["file"]).read_text(encoding="utf-8")
    allow_body = function_body(allow_text, allow["function"])
    allow_ok = (
        allow_body is not None
        and allow_text.count(allow["construct"]) == 1
        and allow["construct"] in (allow_body or "")
    )
    check(
        allow_ok or has_active_waiver(waivers, rule="authorization_allow", path=allow["file"]),
        "authorization Allow is no longer a single checked construction",
    )
    stop = architecture["emergency_stop"]
    stop_text = (ROOT / stop["file"]).read_text(encoding="utf-8")
    if "forbid_setter" in stop:
        check(
            stop["field"] in stop_text and function_body(stop_text, stop["forbid_setter"]) is None,
            "emergency stop still exposes mutable in-process setter",
        )
    else:
        check(
            stop["field"] in stop_text and function_body(stop_text, stop["setter"]) is not None,
            "emergency stop is no longer a caller-set bool",
        )
    for directory, dirs, files in os.walk(ROOT / stop["tree"]):
        dirs[:] = [d for d in dirs if d not in ["target"]]
        for name in files:
            if not name.endswith(".rs"):
                continue
            text = (Path(directory) / name).read_text(encoding="utf-8")
            for token in stop["forbids"]:
                check(token not in text, "gate source preempts a process: " + token + " in " + name)
    producers = architecture["unsigned_producers"]
    for member in workspace["members"]:
        if not any(member.startswith(prefix) for prefix in producers["prefixes"]):
            continue
        source = ROOT / member / "src"
        if not source.is_dir():
            continue
        for directory, dirs, files in os.walk(source):
            dirs[:] = [d for d in dirs if d not in ["target"]]
            for name in files:
                if not name.endswith(".rs"):
                    continue
                path = Path(directory) / name
                check(
                    producers["token"] not in path.read_text(encoding="utf-8"),
                    "producer source holds a signing key: " + str(path.relative_to(ROOT)),
                )
    pure = architecture["pure_verifier"]
    pure_manifest = parsed_manifests.get(pure["member"], {})
    crossed = check_pure_verifier_dependencies(pure_manifest, pure["forbid_dependencies"])
    check(not crossed, "pure verifier gained an effect dependency: " + ", ".join(crossed))
    for directory, dirs, files in os.walk(ROOT / pure["member"] / "src"):
        dirs[:] = [d for d in dirs if d not in ["target"]]
        for name in files:
            if not name.endswith(".rs"):
                continue
            file_path = Path(directory) / name
            rel_pure_path = file_path.relative_to(ROOT).as_posix()
            text = file_path.read_text(encoding="utf-8")
            for token in pure["src_forbids"]:
                check(
                    token not in text
                    or has_active_waiver(
                        waivers, rule="pure_verifier", path=rel_pure_path, detail=token
                    ),
                    "pure verifier source left its boundary: " + token + " in " + name,
                )
    spec = architecture["formal_spec"]
    spec_text = (ROOT / spec["path"]).read_text(encoding="utf-8")
    for token in spec["requires"]:
        check(token in spec_text, "formal spec lost " + token)
    for token in spec["forbids"]:
        check(token not in spec_text, "formal spec gained a release step: " + token)
    for item in architecture.get("skeleton_texts", []):
        text = (ROOT / item["path"]).read_text(encoding="utf-8")
        for token in item.get("requires", []):
            check(token in text, "skeleton file lost " + token + " in " + item["path"])
        for token in item.get("forbids", []):
            check(token not in text, "skeleton file gained " + token + " in " + item["path"])
    client_file = architecture["model_client"]
    client_pin = tomllib.loads((ROOT / client_file["path"]).read_text())
    check(
        client_pin.get("pin") == client_file["pin"]
        and (ROOT / "models" / client_file["pin"]).is_file(),
        "model client lost its pin",
    )
    for key in ["holds_keys", "writes_evidence", "releases_effect"]:
        check(client_pin.get(key) is False, "model client gained authority: " + key)
    verifier = architecture["eval_verifier"]
    check(
        verifier["must_contain"] in (ROOT / verifier["path"]).read_text(encoding="utf-8"),
        "eval verifier no longer excludes the agent write set",
    )
    mmr = architecture["mmr_reexport"]
    authority_text = (ROOT / architecture["authorities"]["mmr_profile"]).read_text(encoding="utf-8")
    for token in mmr["defines"]:
        check(token in authority_text, "MMR authority lost " + token)
    reexport = (ROOT / mmr["reexport"]).read_text(encoding="utf-8")
    check(
        "pub use arkhe_verify_core::mmr::profile::" in reexport,
        "SQL no longer reexports the MMR profile",
    )
    for name in mmr["names"]:
        check(name in reexport, "SQL reexport dropped " + name)
    for directory, dirs, files in os.walk(ROOT / mmr["tree"]):
        dirs[:] = [d for d in dirs if d not in ["target"]]
        for name in files:
            if not name.endswith(".rs"):
                continue
            text = (Path(directory) / name).read_text(encoding="utf-8")
            for token in mmr["forbid_local"]:
                check(token not in text, "SQL redefined the MMR profile: " + token + " in " + name)
    scaffold = architecture["health_scaffold"]
    scaffold_text = (ROOT / scaffold["file"]).read_text(encoding="utf-8")
    for token in scaffold["requires"]:
        check(token in scaffold_text, "health scaffold lost " + token)
    for token in scaffold["forbids"]:
        check(token not in scaffold_text, "health scaffold gained authorization: " + token)
    identity = architecture["work_identity"]
    check(
        identity["canonical_marker"] in (ROOT / identity["canonical"]).read_text(encoding="utf-8"),
        "canonical encoding lost AKG-CBOR-v1",
    )
    check(
        architecture["authorities"]["work_identity"] == "kernel/arkhe-core",
        "work identity authority moved",
    )
    found = {}
    for member in workspace["members"]:
        source = ROOT / member / "src"
        if not source.is_dir():
            continue
        for directory, dirs, files in os.walk(source):
            dirs[:] = [d for d in dirs if d not in ["target"]]
            for name in files:
                if not name.endswith(".rs"):
                    continue
                text = (Path(directory) / name).read_text(encoding="utf-8")
                relative = (Path(directory) / name).relative_to(ROOT).as_posix()
                for type_name in identity["types"]:
                    if "pub struct " + type_name in text:
                        found.setdefault(type_name, []).append(relative)
    for type_name, path in identity["types"].items():
        actual_paths = found.get(type_name, [])
        unwaived_paths = [
            p
            for p in actual_paths
            if p == path
            or not has_active_waiver(waivers, rule="work_identity", path=p, detail=type_name)
        ]
        check(
            unwaived_paths == [path],
            "work identity type moved: " + type_name + " -> " + ", ".join(actual_paths),
        )
    for path in identity["operational"]:
        check((ROOT / path).is_file(), "operational authority missing: " + path)
    policy = architecture["policy_verdict"]
    check(
        architecture["authorities"]["policy"] == "governance/arkhe-governance",
        "policy authority moved",
    )
    policy_defs = []
    for member in workspace["members"]:
        source = ROOT / member / "src"
        if not source.is_dir():
            continue
        silent = any(member.startswith(prefix) for prefix in policy["silent_prefixes"])
        for directory, dirs, files in os.walk(source):
            dirs[:] = [d for d in dirs if d not in ["target"]]
            for name in files:
                if not name.endswith(".rs"):
                    continue
                text = (Path(directory) / name).read_text(encoding="utf-8")
                relative = (Path(directory) / name).relative_to(ROOT).as_posix()
                if "pub enum PolicyVerdict" in text:
                    policy_defs.append(relative)
                if silent:
                    check(
                        "PolicyVerdict::Allow" not in text,
                        "silent layer emitted a policy allow: " + relative,
                    )
    check(
        policy_defs == [policy["definition"]],
        "policy verdict type moved: " + ", ".join(policy_defs),
    )
    for path in ["storage/sql/Cargo.toml", "verification/Cargo.toml"]:
        check(not (ROOT / path).exists(), "obsolete nested workspace: " + path)
    excluded_node_packages = _pnpm_workspace_excluded_packages(ROOT)
    discovered_nodes = {
        p.parent.relative_to(ROOT).as_posix()
        for base in ["apps", "integrations"]
        for p in (ROOT / base).glob("*/package.json")
        if p.parent.relative_to(ROOT).as_posix() not in excluded_node_packages
    }
    check(
        discovered_nodes == set(architecture["node_packages"]),
        "Node workspace differs from architecture registry",
    )
    node_names = []
    for path in architecture["node_packages"]:
        node_names.append(strict_json_load_object(ROOT / path / "package.json")["name"])
    check(len(node_names) == len(set(node_names)), "duplicate active Node package names")
    for path in ["Cargo.lock", "pnpm-lock.yaml", "rust-toolchain.toml", "pnpm-workspace.yaml"]:
        check((ROOT / path).is_file(), "missing root authority " + path)
    for path in [
        "storage/sql/Cargo.lock",
        "verification/Cargo.lock",
        "apps/preflight/bun.lock",
        "apps/melodic-lab/bun.lock",
    ]:
        check(not (ROOT / path).exists(), "obsolete active lockfile " + path)
    migration_errors, total_migrations = check_migration_manifest(
        ROOT, ignored_roots=vendors, waivers=waivers
    )
    errors.extend(migration_errors)
    # Packaged plugin remains an isolated frozen artifact, not a root workspace dependency.
    for path in [
        "plugins/paybox/pnpm-lock.yaml",
        "plugins/paybox/pnpm-workspace.yaml",
        "plugins/paybox/starter-manifest.json",
    ]:
        check((ROOT / path).is_file(), "missing packaged plugin contract " + path)
    # Prevent old exported bundle paths from re-entering executable source/config.
    obsolete = ["arkhe_agi_environment", "arkhe_sql_phase1_postgres16_gates", "arkhe_verify_phase1"]
    for name in obsolete:
        check(not (ROOT / name).exists(), "legacy export root reappeared: " + name)
    for base in [
        "kernel",
        "cognition",
        "governance",
        "work",
        "evidence",
        "orchestration",
        "scripts",
        "ops/runtime",
        ".github",
    ]:
        for directory, dirs, files in os.walk(ROOT / base):
            dirs[:] = [
                d for d in dirs if d not in ["target", "node_modules", "__pycache__", "local"]
            ]
            for name in files:
                path = Path(directory) / name
                if (
                    path.suffix in [".rs", ".toml", ".py", ".yml", ".yaml"]
                    or path.name == "Dockerfile"
                ):
                    if path.name == "check_architecture.py":
                        continue
                    text = path.read_text(encoding="utf-8")
                    check(
                        not any(value in text for value in obsolete),
                        "obsolete source path in " + str(path.relative_to(ROOT)),
                    )
    errors.extend(check_container_rust_toolchain_parity(ROOT))
    errors.extend(check_preflight_verifier(ROOT))
    errors.extend(check_connector_blueprints(ROOT))
    errors.extend(check_slo_budgets_parity(ROOT))
    errors.extend(check_adr_catalog(ROOT))
    errors.extend(check_verify_wasm_strict_json_boundary(ROOT))
    errors.extend(check_root_topology(ROOT, architecture))
    errors.extend(check_root_files_allowlist(ROOT))
    if errors:
        for error in errors:
            print("FAIL " + error)
        raise SystemExit(1)
    print(
        f"PASS unified architecture: {len(names)} Rust crates, {len(node_names)} Node packages, {total_migrations} immutable migrations; historical and packaged boundaries preserved"
    )


ALLOWED_ROOT_FILES = frozenset(
    {
        ".dockerignore",
        ".env.example",
        ".git-blame-ignore-revs",
        ".gitattributes",
        ".gitignore",
        ".gitmodules",
        ".lighthouserc.json",
        ".npmrc",
        ".pre-commit-config.yaml",
        "AGENTS.md",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "Cargo.lock",
        "Cargo.toml",
        "LICENSE-APACHE",
        "LICENSE-MIT",
        "LICENSING.md",
        "MANIFEST.sha256",
        "Makefile",
        "README.md",
        "architecture-registry.toml",
        "arkhe-chain.properties",
        "deny.toml",
        "design.md",
        "docker-compose.yml",
        "dvc.yaml",
        "genesis.md",
        "golden-vectors-v1.json",
        "package.json",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
        "pyproject.toml",
        "rust-toolchain.toml",
        "uv.lock",
    }
)
FORBIDDEN_ROOT_EXTENSIONS = frozenset({".pdf", ".png", ".zip", ".py"})
DATED_ROOT_REPORT_RE = re.compile(r"(?:\b\d{4}-\d{2}-\d{2}\b|\b20\d{6}\b)")


def check_root_files_allowlist(root: Path = ROOT) -> list[str]:
    """Fail closed when loose files (.pdf, .png, .zip, .py, dated reports, or non-allowlisted files) appear in repo root."""
    root_path = Path(root)
    if not root_path.is_dir():
        return [f"root allowlist: diretório raiz inexistente: {root_path}"]

    errors: list[str] = []
    for entry in sorted(root_path.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        name = entry.name
        if name in ALLOWED_ROOT_FILES:
            continue
        suffix = entry.suffix.lower()
        if suffix == ".pdf":
            errors.append(
                f"root allowlist: documento .pdf avulso proibido na raiz '{name}' (mover para docs/audits/ ou docs/)"
            )
        elif suffix in {".png", ".zip"}:
            errors.append(
                f"root allowlist: artefato visual/bundle '{suffix}' avulso proibido na raiz '{name}' (mover para design/ ou docs/audits/)"
            )
        elif suffix == ".py":
            errors.append(
                f"root allowlist: script .py avulso proibido na raiz '{name}' (mover para scripts/)"
            )
        elif DATED_ROOT_REPORT_RE.search(name):
            errors.append(
                f"root allowlist: relatório datado avulso proibido na raiz '{name}' (mover para docs/audits/)"
            )
        else:
            errors.append(
                f"root allowlist: arquivo avulso não permitido na raiz '{name}' (mover para pasta canônica apropriada)"
            )
    return errors


def check_verify_wasm_strict_json_boundary(root: Path) -> list[str]:
    """Bloqueia chamadas diretas a serde_json::from_str/from_slice fora de #[cfg(test)] em arkhe-verify-wasm/src/ (F0.1)."""
    wasm_src = root / "verification" / "crates" / "arkhe-verify-wasm" / "src"
    if not wasm_src.is_dir():
        return [
            "verify-wasm F0.1 boundary: diretório ausente verification/crates/arkhe-verify-wasm/src"
        ]

    rs_files = sorted(wasm_src.rglob("*.rs"))
    if not rs_files:
        return [
            "verify-wasm F0.1 boundary: nenhum arquivo .rs encontrado em verification/crates/arkhe-verify-wasm/src"
        ]

    cfg_test_re = re.compile(r"^#\[cfg\([^]]*\btest\b[^]]*\)\]")
    forbidden_re = re.compile(
        r"\bserde_json::from_(?:str|slice)\b|\buse\s+serde_json::(?:\{[^}]*\bfrom_(?:str|slice)\b[^}]*\}|from_(?:str|slice)\b)"
    )

    errors: list[str] = []
    for file_path in rs_files:
        rel_path = file_path.relative_to(root).as_posix()
        pending_cfg_test = False
        test_brace_depth = 0

        for line_no, raw_line in enumerate(
            file_path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            code = raw_line.split("//", 1)[0]
            trimmed = code.strip()

            if test_brace_depth > 0:
                test_brace_depth = max(0, test_brace_depth + code.count("{") - code.count("}"))
                continue

            if cfg_test_re.match(trimmed):
                pending_cfg_test = True
                continue

            if pending_cfg_test:
                if "{" in code:
                    test_brace_depth = max(0, code.count("{") - code.count("}"))
                    pending_cfg_test = False
                    continue
                if trimmed.endswith(";"):
                    pending_cfg_test = False
                    continue
                continue

            if forbidden_re.search(code):
                errors.append(
                    f"verify-wasm F0.1 boundary: uso direto proibido de serde_json::from_str/from_slice fora de #[cfg(test)] em {rel_path}:{line_no}"
                )

    return errors


EPHEMERAL_ROOT_DIRS = frozenset(
    {
        "target",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        "out",
        "cache",
        "TestResults",
    }
)


def _pnpm_workspace_excluded_packages(root: Path) -> set[str]:
    """Extrai exclusões explícitas ('!caminho') de pnpm-workspace.yaml."""
    ws_file = root / "pnpm-workspace.yaml"
    if not ws_file.is_file():
        return set()
    excluded: set[str] = set()
    in_packages = False
    for raw_line in ws_file.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not raw_line[0].isspace():
            in_packages = stripped == "packages:"
            continue
        if in_packages and stripped.startswith("-"):
            item = stripped[1:].strip().strip('"').strip("'")
            if item.startswith("!"):
                excluded.add(item[1:].rstrip("/"))
    return excluded


def check_root_topology(root: Path, architecture: dict) -> list[str]:
    """Garante fail-closed que diretórios legados não reapareçam na raiz e que a topologia siga root_topology."""
    errors: list[str] = []
    topology = architecture.get("root_topology")
    if not isinstance(topology, dict):
        return ["root_topology ausente ou inválido em config/architecture.json"]

    canonical = topology.get("canonical_root_dirs")
    forbidden_dirs = topology.get("forbidden_root_dirs")
    forbidden_prefixes = topology.get("forbidden_root_prefixes")
    forbidden_legacy_paths = topology.get("forbidden_legacy_paths", [])

    if not isinstance(canonical, list) or not canonical:
        errors.append("root_topology.canonical_root_dirs deve ser uma lista não vazia")
        return errors
    if not isinstance(forbidden_dirs, list) or not isinstance(forbidden_prefixes, list):
        errors.append(
            "root_topology.forbidden_root_dirs e forbidden_root_prefixes devem ser listas"
        )
        return errors

    canonical_set = set(canonical)
    forbidden_set = set(forbidden_dirs)

    overlap = sorted(canonical_set & forbidden_set)
    if overlap:
        errors.append(
            "root_topology: diretórios simultaneamente canônicos e proibidos: " + ", ".join(overlap)
        )

    for name in sorted(forbidden_set):
        if (root / name).exists():
            errors.append(f"root_topology: diretório legado proibido presente na raiz: {name}/")

    for rel_path in forbidden_legacy_paths:
        if (root / rel_path).exists():
            errors.append(f"root_topology: caminho legado proibido presente: {rel_path}")

    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if not entry.is_dir():
            continue
        name = entry.name
        if name.startswith(".") or name in EPHEMERAL_ROOT_DIRS:
            continue
        if any(name.startswith(prefix) for prefix in forbidden_prefixes):
            errors.append(f"root_topology: diretório raiz com prefixo legado proibido: {name}/")
            continue
        if name not in forbidden_set and name not in canonical_set:
            errors.append(
                f"root_topology: diretório raiz fora da lista canônica em config/architecture.json: {name}/"
            )

    return errors


if __name__ == "__main__":
    main()
